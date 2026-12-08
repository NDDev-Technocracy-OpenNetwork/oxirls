//! Analyze PostgreSQL JSON execution plans under the application's RLS context.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{AssertSqlSafe, postgres::PgArguments, types::Json};
use thiserror::Error;

use crate::{ReadOnly, RlsError, RlsPools, RoleScope, Scope, TenantId, TenantTx};

/// Requirements applied to a PostgreSQL execution plan.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlanAuditOptions {
    /// Report sequential scans unless the relation is explicitly allowed.
    pub forbid_seq_scan: bool,
    /// Relation names as reported by EXPLAIN, without schema qualification.
    pub allowed_seq_scan_relations: Vec<String>,
    /// Require an index, index-only, or bitmap index scan anywhere in the plan.
    pub require_index_scan: bool,
    /// Maximum total execution time in milliseconds.
    pub max_execution_ms: Option<f64>,
    /// Maximum shared hit plus shared read blocks for the execution.
    pub max_shared_blocks: Option<u64>,
    /// Maximum rows removed by a filter at any node, as reported per loop.
    pub max_rows_removed_by_filter: Option<u64>,
}

impl Default for PlanAuditOptions {
    fn default() -> Self {
        Self {
            forbid_seq_scan: true,
            allowed_seq_scan_relations: Vec::new(),
            require_index_scan: false,
            max_execution_ms: None,
            max_shared_blocks: None,
            max_rows_removed_by_filter: None,
        }
    }
}

impl PlanAuditOptions {
    fn validate(&self) -> Result<(), PlanAuditError> {
        if self
            .max_execution_ms
            .is_some_and(|value| !value.is_finite() || value < 0.)
        {
            return Err(PlanAuditError::InvalidExecutionLimit);
        }
        Ok(())
    }
}

/// A rejected plan input or a completed plan with findings.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PlanAuditError {
    /// The statement was empty or contained an embedded semicolon or NUL byte.
    #[error("EXPLAIN requires a single SQL statement with at most one trailing semicolon")]
    InvalidStatement,
    /// The execution-time limit was negative or non-finite.
    #[error("the EXPLAIN execution-time limit must be finite and nonnegative")]
    InvalidExecutionLimit,
    /// The JSON did not describe the expected execution plan.
    #[error("invalid EXPLAIN JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    /// The JSON did not contain exactly one statement plan.
    #[error("EXPLAIN JSON must contain exactly one statement plan")]
    InvalidPlanCount,
    /// An execution-time requirement needs an ANALYZE result.
    #[error("EXPLAIN JSON is missing Execution Time")]
    MissingExecutionTime,
    /// The root shared buffer total did not fit in a u64.
    #[error("EXPLAIN shared buffer total overflowed")]
    SharedBlocksOverflow,
    /// A completed audit reported violations.
    #[error("plan audit reported {0} findings")]
    Findings(usize),
}

/// A scan node and its reported predicates and execution counters.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlanScan {
    /// PostgreSQL node type, for example "Index Scan".
    pub node_type: String,
    /// Whether the planner marked the scan parallel-aware.
    pub parallel_aware: bool,
    /// Relation name, if present.
    pub relation: Option<String>,
    /// Index name, if present.
    pub index: Option<String>,
    /// Filter expression, if present.
    pub filter: Option<String>,
    /// Index condition, if present.
    pub index_condition: Option<String>,
    /// Actual rows returned per loop, if reported.
    pub actual_rows: Option<f64>,
    /// Rows removed by a filter per loop, if reported.
    pub rows_removed_by_filter: Option<u64>,
}

/// One unmet plan requirement.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum PlanFinding {
    /// A sequential scan was not allowlisted.
    SequentialScan(PlanScan),
    /// The plan does not contain any of the recognized index scans.
    MissingIndexScan,
    /// Execution time exceeded the configured limit.
    ExecutionTimeExceeded {
        /// Observed milliseconds.
        actual: f64,
        /// Maximum permitted milliseconds.
        limit: f64,
    },
    /// Shared buffer use exceeded the configured limit.
    SharedBlocksExceeded {
        /// Observed shared hit and read blocks.
        actual: u64,
        /// Maximum permitted shared hit and read blocks.
        limit: u64,
    },
    /// A node removed more rows by filter than permitted.
    RowsRemovedExceeded {
        /// Maximum reported rows removed by a filter at any node.
        actual: u64,
        /// Maximum permitted rows removed by a filter per node.
        limit: u64,
    },
}

/// Summary of a single EXPLAIN result and the configured policy checks.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlanAuditReport {
    /// Sequential scans, including allowlisted ones.
    pub seq_scans: Vec<PlanScan>,
    /// Index, index-only, and bitmap index scans.
    pub index_scans: Vec<PlanScan>,
    /// Total planning milliseconds, if reported.
    pub planning_time_ms: Option<f64>,
    /// Total execution milliseconds, if reported.
    pub execution_time_ms: Option<f64>,
    /// Shared hit blocks at the root plan node.
    pub shared_hit_blocks: u64,
    /// Shared read blocks at the root plan node.
    pub shared_read_blocks: u64,
    /// Largest reported per-loop filter removal counter anywhere in the plan.
    pub max_rows_removed_by_filter: u64,
    /// Violations of the configured plan requirements.
    pub findings: Vec<PlanFinding>,
}

impl PlanAuditReport {
    /// Returns whether the plan met the configured requirements.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// Fails if the audit found violations. See the findings field for details.
    pub fn assert_clean(&self) -> Result<(), RlsError> {
        if self.is_clean() {
            Ok(())
        } else {
            Err(PlanAuditError::Findings(self.findings.len()).into())
        }
    }
}

#[derive(Deserialize)]
struct Explain {
    #[serde(rename = "Plan")]
    plan: Node,
    #[serde(rename = "Planning Time")]
    planning_time_ms: Option<f64>,
    #[serde(rename = "Execution Time")]
    execution_time_ms: Option<f64>,
}

#[derive(Deserialize)]
struct Node {
    #[serde(rename = "Node Type")]
    node_type: String,
    #[serde(rename = "Parallel Aware", default)]
    parallel_aware: bool,
    #[serde(rename = "Relation Name")]
    relation: Option<String>,
    #[serde(rename = "Index Name")]
    index: Option<String>,
    #[serde(rename = "Filter")]
    filter: Option<String>,
    #[serde(rename = "Index Cond")]
    index_condition: Option<String>,
    #[serde(rename = "Actual Rows")]
    actual_rows: Option<f64>,
    #[serde(rename = "Rows Removed by Filter")]
    rows_removed_by_filter: Option<u64>,
    #[serde(rename = "Shared Hit Blocks", default)]
    shared_hit_blocks: u64,
    #[serde(rename = "Shared Read Blocks", default)]
    shared_read_blocks: u64,
    #[serde(rename = "Plans", default)]
    children: Vec<Self>,
}

/// Audits a PostgreSQL JSON plan without connecting to a database.
///
/// Subplans, initplans and CTE definitions appear among a node's Plans
/// children. Execution buffer totals come from the root, which already includes
/// its descendants. Planning buffers are excluded.
pub fn analyze_explain_json(
    json: &Value,
    options: &PlanAuditOptions,
) -> Result<PlanAuditReport, RlsError> {
    options.validate()?;
    let statements = Vec::<Explain>::deserialize(json).map_err(PlanAuditError::InvalidJson)?;
    let [explain]: [Explain; 1] = statements
        .try_into()
        .map_err(|_| PlanAuditError::InvalidPlanCount)?;
    let mut report = PlanAuditReport {
        seq_scans: Vec::new(),
        index_scans: Vec::new(),
        planning_time_ms: explain.planning_time_ms,
        execution_time_ms: explain.execution_time_ms,
        shared_hit_blocks: explain.plan.shared_hit_blocks,
        shared_read_blocks: explain.plan.shared_read_blocks,
        max_rows_removed_by_filter: 0,
        findings: Vec::new(),
    };
    collect_scans(explain.plan, options, &mut report);
    check_thresholds(options, &mut report)?;
    Ok(report)
}

fn collect_scans(node: Node, options: &PlanAuditOptions, report: &mut PlanAuditReport) {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        let Node {
            node_type,
            parallel_aware,
            relation,
            index,
            filter,
            index_condition,
            actual_rows,
            rows_removed_by_filter,
            children,
            ..
        } = node;
        pending.extend(children.into_iter().rev());
        report.max_rows_removed_by_filter = report
            .max_rows_removed_by_filter
            .max(rows_removed_by_filter.unwrap_or_default());
        let sequential = matches!(node_type.as_str(), "Seq Scan" | "Parallel Seq Scan");
        let indexed = matches!(
            node_type.as_str(),
            "Index Scan" | "Index Only Scan" | "Bitmap Index Scan"
        );
        if sequential || indexed {
            let scan = PlanScan {
                node_type,
                parallel_aware,
                relation,
                index,
                filter,
                index_condition,
                actual_rows,
                rows_removed_by_filter,
            };
            if sequential {
                let allowed = scan
                    .relation
                    .as_ref()
                    .is_some_and(|relation| options.allowed_seq_scan_relations.contains(relation));
                if options.forbid_seq_scan && !allowed {
                    report
                        .findings
                        .push(PlanFinding::SequentialScan(scan.clone()));
                }
                report.seq_scans.push(scan);
            } else {
                report.index_scans.push(scan);
            }
        }
    }
}

fn check_thresholds(
    options: &PlanAuditOptions,
    report: &mut PlanAuditReport,
) -> Result<(), PlanAuditError> {
    if options.require_index_scan && report.index_scans.is_empty() {
        report.findings.push(PlanFinding::MissingIndexScan);
    }
    if let Some(limit) = options.max_execution_ms {
        let actual = report
            .execution_time_ms
            .ok_or(PlanAuditError::MissingExecutionTime)?;
        if actual > limit {
            report
                .findings
                .push(PlanFinding::ExecutionTimeExceeded { actual, limit });
        }
    }
    let shared_blocks = report
        .shared_hit_blocks
        .checked_add(report.shared_read_blocks)
        .ok_or(PlanAuditError::SharedBlocksOverflow)?;
    if let Some(limit) = options.max_shared_blocks
        && shared_blocks > limit
    {
        report.findings.push(PlanFinding::SharedBlocksExceeded {
            actual: shared_blocks,
            limit,
        });
    }
    let removed = report.max_rows_removed_by_filter;
    if let Some(limit) = options.max_rows_removed_by_filter
        && removed > limit
    {
        report.findings.push(PlanFinding::RowsRemovedExceeded {
            actual: removed,
            limit,
        });
    }
    Ok(())
}

/// Runs an unparameterized query in a fresh read-only tenant transaction.
///
/// Pass trusted application test SQL. EXPLAIN ANALYZE executes the statement.
/// The guard is rolled back even when PostgreSQL rejects the query.
pub async fn explain_query<T: TenantId + ?Sized>(
    pools: &RlsPools,
    tenant: &T,
    sql: &str,
    options: &PlanAuditOptions,
) -> Result<PlanAuditReport, RlsError> {
    explain_query_with(pools, tenant, sql, PgArguments::default(), options).await
}

/// Runs a query with bound parameters and the tenant's default scope.
///
/// Pass trusted application test SQL. Use placeholders for values. The SQL
/// may end in a semicolon and whitespace. Embedded semicolons are rejected,
/// including those in literals or comments.
///
/// ```no_run
/// use oxirls::{RlsError, RlsPools, audit::explain::{PlanAuditOptions, explain_query_with}};
/// use sqlx::{Arguments, postgres::PgArguments};
///
/// async fn check(pools: &RlsPools) -> Result<(), RlsError> {
///     let mut args = PgArguments::default();
///     args.add("paid").map_err(sqlx::Error::Encode)?;
///     let report = explain_query_with(
///         pools, &11_i64, "SELECT id FROM invoices WHERE status = $1", args,
///         &PlanAuditOptions { require_index_scan: true, ..Default::default() },
///     ).await?;
///     report.assert_clean()
/// }
/// ```
pub async fn explain_query_with<T: TenantId + ?Sized>(
    pools: &RlsPools,
    tenant: &T,
    sql: &str,
    arguments: PgArguments,
    options: &PlanAuditOptions,
) -> Result<PlanAuditReport, RlsError> {
    let statement = explain_statement(sql, options)?;
    let tx = pools.begin_tenant_read(tenant).await?;
    explain_in_tx(tx, statement, arguments, options).await
}

/// Runs a parameterized query as the selected room role.
///
/// The SQL and rollback contract are the same as for [`explain_query_with`].
pub async fn explain_role_query<S: RoleScope, T: TenantId + ?Sized>(
    pools: &RlsPools,
    scope: S,
    tenant: &T,
    sql: &str,
    arguments: PgArguments,
    options: &PlanAuditOptions,
) -> Result<PlanAuditReport, RlsError> {
    let statement = explain_statement(sql, options)?;
    let tx = pools.begin_role_read(scope, tenant).await?;
    explain_in_tx(tx, statement, arguments, options).await
}

/// Alias for the parameterized default-scope entry point.
pub use explain_query_with as explain_tenant_query;

fn explain_statement(sql: &str, options: &PlanAuditOptions) -> Result<String, PlanAuditError> {
    options.validate()?;
    let sql = sql.trim();
    let sql = sql.strip_suffix(';').unwrap_or(sql).trim_end();
    if sql.is_empty() || sql.contains([';', '\0']) {
        return Err(PlanAuditError::InvalidStatement);
    }
    Ok(format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {sql}"))
}

async fn explain_in_tx<S: Scope>(
    mut tx: TenantTx<'_, S, ReadOnly>,
    statement: String,
    arguments: PgArguments,
    options: &PlanAuditOptions,
) -> Result<PlanAuditReport, RlsError> {
    let result: Result<Json<Value>, _> =
        sqlx::query_scalar_with(AssertSqlSafe(statement), arguments)
            .persistent(false)
            .fetch_one(&mut tx)
            .await;
    tx.rollback().await?;
    analyze_explain_json(&result?.0, options)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn audits_nested_scans_and_uses_root_buffer_totals() {
        let plan = json!([{
            "Execution Time": 3.2, "Planning Time": 0.2,
            "Planning": {"Shared Hit Blocks": 100},
            "Plan": {"Node Type": "Append", "Shared Hit Blocks": 8, "Shared Read Blocks": 2,
                "Plans": [
                    {"Node Type": "Seq Scan", "Relation Name": "lookup", "Shared Hit Blocks": 2},
                    {"Node Type": "Parallel Seq Scan", "Relation Name": "orders", "Filter": "flag",
                     "Rows Removed by Filter": 10, "Shared Read Blocks": 2},
                    {"Node Type": "Seq Scan", "Parallel Aware": true, "Relation Name": "ledger"},
                    {"Node Type": "Index Scan", "Parent Relationship": "SubPlan", "Index Name": "orders_idx",
                     "Index Cond": "key = 1", "Actual Rows": 1.5},
                    {"Node Type": "Index Only Scan", "Parent Relationship": "InitPlan", "Plans": [
                        {"Node Type": "Bitmap Index Scan", "Subplan Name": "CTE nested"}
                    ]}
                ]}
        }]);
        let options = PlanAuditOptions {
            allowed_seq_scan_relations: vec!["lookup".into()],
            require_index_scan: true,
            max_execution_ms: Some(3.),
            max_shared_blocks: Some(9),
            max_rows_removed_by_filter: Some(9),
            ..Default::default()
        };
        let report = analyze_explain_json(&plan, &options).unwrap();
        assert_eq!(report.seq_scans.len(), 3);
        assert!(report.seq_scans[2].parallel_aware);
        assert_eq!(report.index_scans.len(), 3);
        assert_eq!(report.index_scans[0].actual_rows, Some(1.5));
        assert_eq!(
            report.index_scans[0].index_condition.as_deref(),
            Some("key = 1")
        );
        assert_eq!(report.seq_scans[1].filter.as_deref(), Some("flag"));
        assert_eq!(report.execution_time_ms, Some(3.2));
        assert_eq!(report.planning_time_ms, Some(0.2));
        assert_eq!(
            (report.shared_hit_blocks, report.shared_read_blocks),
            (8, 2)
        );
        assert_eq!(report.max_rows_removed_by_filter, 10);
        assert_eq!(
            report.findings,
            [
                PlanFinding::SequentialScan(report.seq_scans[1].clone()),
                PlanFinding::SequentialScan(report.seq_scans[2].clone()),
                PlanFinding::ExecutionTimeExceeded {
                    actual: 3.2,
                    limit: 3.
                },
                PlanFinding::SharedBlocksExceeded {
                    actual: 10,
                    limit: 9
                },
                PlanFinding::RowsRemovedExceeded {
                    actual: 10,
                    limit: 9
                }
            ]
        );
        assert!(report.assert_clean().is_err());
        let permissive = PlanAuditOptions {
            forbid_seq_scan: false,
            max_execution_ms: Some(3.2),
            max_shared_blocks: Some(10),
            max_rows_removed_by_filter: Some(10),
            ..options
        };
        analyze_explain_json(&plan, &permissive)
            .unwrap()
            .assert_clean()
            .unwrap();
    }

    #[test]
    fn rejects_malformed_plans_and_detects_missing_index() {
        let options = PlanAuditOptions {
            require_index_scan: true,
            ..Default::default()
        };
        for malformed in [
            json!(null),
            json!([]),
            json!([{}, {}]),
            json!([{"Plan": {}}]),
            json!([{"Plan": {"Node Type": "Result", "Plans": [{}]}}]),
            json!([{"Plan": {"Node Type": "Result", "Shared Hit Blocks": "wrong"}}]),
        ] {
            assert!(analyze_explain_json(&malformed, &options).is_err());
        }
        let plan = json!([{"Plan": {"Node Type": "Result"}}]);
        let report = analyze_explain_json(&plan, &options).unwrap();
        assert_eq!(report.findings, [PlanFinding::MissingIndexScan]);
        assert!(
            analyze_explain_json(
                &plan,
                &PlanAuditOptions {
                    max_execution_ms: Some(1.),
                    ..options
                }
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_multiple_statements_before_postgres() {
        let options = PlanAuditOptions::default();
        for sql in ["", " ; ", "SELECT 1; SELECT 2", "SELECT 1;;", "SELECT 1\0"] {
            assert!(matches!(
                explain_statement(sql, &options),
                Err(PlanAuditError::InvalidStatement)
            ));
        }
        assert_eq!(
            explain_statement("  SELECT $1; \n", &options).unwrap(),
            "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT $1"
        );
    }
}
