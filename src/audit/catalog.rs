//! Audit live PostgreSQL objects and roles against explicit RLS requirements.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgPool};
use thiserror::Error;

use crate::{RlsError, core::valid_identifier, validate_role_name};

/// Settings to check for one role in the current database.
///
/// Values are compared with the exact strings stored in PostgreSQL's catalog,
/// for example `"2s"`. A field set to `None` is skipped.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RoleTimeoutExpectation {
    /// Role receiving the database-specific settings.
    pub role: String,
    /// Expected `statement_timeout`.
    pub statement_timeout: Option<String>,
    /// Expected `lock_timeout`.
    pub lock_timeout: Option<String>,
    /// Expected `idle_in_transaction_session_timeout`.
    pub idle_in_transaction_session_timeout: Option<String>,
}

impl RoleTimeoutExpectation {
    fn settings(&self) -> [(&'static str, Option<&str>); 3] {
        [
            ("statement_timeout", self.statement_timeout.as_deref()),
            ("lock_timeout", self.lock_timeout.as_deref()),
            (
                "idle_in_transaction_session_timeout",
                self.idle_in_transaction_session_timeout.as_deref(),
            ),
        ]
    }
}

/// Scope and policy of a live catalog audit.
///
/// Names are unquoted lowercase PostgreSQL identifiers of up to 63 bytes.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogAuditConfig {
    /// At least one schema to inspect.
    pub schemas: Vec<String>,
    /// Expected owner of each audited table, if specified.
    pub expected_owner: Option<String>,
    /// Runtime roles that must enforce RLS and own no audited tables.
    pub runtime_roles: Vec<String>,
    /// Non-login room roles that must enforce RLS and own no audited tables.
    pub room_roles: Vec<String>,
    /// Intentional exceptions, written as `schema.relation`.
    pub excluded_relations: Vec<String>,
    /// Reject default partitions on audited parent tables. Enabled by default.
    pub forbid_default_partitions: bool,
    /// Report security-definer functions. Disabled by default.
    pub forbid_security_definer_functions: bool,
    /// Database-specific role timeouts to verify.
    pub required_role_timeouts: Vec<RoleTimeoutExpectation>,
}

impl Default for CatalogAuditConfig {
    fn default() -> Self {
        Self {
            schemas: Vec::new(),
            expected_owner: None,
            runtime_roles: Vec::new(),
            room_roles: Vec::new(),
            excluded_relations: Vec::new(),
            forbid_default_partitions: true,
            forbid_security_definer_functions: false,
            required_role_timeouts: Vec::new(),
        }
    }
}

impl CatalogAuditConfig {
    /// Rejects empty schema lists, invalid names, and unusable timeout values.
    pub fn validate(&self) -> Result<(), CatalogAuditError> {
        if self.schemas.is_empty() {
            return Err(CatalogAuditError::NoSchemas);
        }
        for name in &self.schemas {
            if !valid_identifier(name) {
                return Err(CatalogAuditError::InvalidName(name.clone()));
            }
        }
        for name in self.expected_owner.iter().chain(self.roles()) {
            if validate_role_name(name).is_err() {
                return Err(CatalogAuditError::InvalidName(name.clone()));
            }
        }
        for name in &self.excluded_relations {
            if !valid_qualified_relation(name) {
                return Err(CatalogAuditError::InvalidName(name.clone()));
            }
        }
        for expectation in &self.required_role_timeouts {
            for (setting, value) in expectation.settings() {
                if value.is_some_and(|value| value.trim().is_empty() || value.contains('\0')) {
                    return Err(CatalogAuditError::InvalidTimeout {
                        role: expectation.role.clone(),
                        setting,
                    });
                }
            }
        }
        Ok(())
    }

    fn roles(&self) -> impl Iterator<Item = &String> {
        self.runtime_roles
            .iter()
            .chain(&self.room_roles)
            .chain(self.required_role_timeouts.iter().map(|item| &item.role))
    }
}

pub(crate) fn valid_qualified_relation(name: &str) -> bool {
    name.split_once('.')
        .is_some_and(|(schema, relation)| valid_identifier(schema) && valid_identifier(relation))
}

/// A rejected audit configuration or a report containing findings.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[non_exhaustive]
pub enum CatalogAuditError {
    /// No target schemas were supplied.
    #[error("catalog audit requires at least one schema")]
    NoSchemas,
    /// A schema, role, or qualified relation name was invalid.
    #[error("invalid catalog audit name: {0:?}")]
    InvalidName(String),
    /// An expected timeout value was blank or contained a NUL.
    #[error("invalid catalog timeout expectation for role {role:?}, setting {setting}")]
    InvalidTimeout {
        /// Role being audited.
        role: String,
        /// Timeout setting.
        setting: &'static str,
    },
    /// A completed audit reported violations.
    #[error("catalog audit reported {0} findings")]
    Findings(usize),
}

/// One finding from a live catalog snapshot.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum CatalogFinding {
    /// A configured schema does not exist.
    MissingSchema(String),
    /// Row security is disabled on the named table.
    RlsDisabled(String),
    /// Row security is not forced on the named table.
    ForceRlsDisabled(String),
    /// The named non-partition table has no policies.
    MissingPolicy(String),
    /// The table owner differs from the configured owner.
    UnexpectedOwner {
        /// Qualified table name.
        table: String,
        /// Configured owner.
        expected: String,
        /// Catalog owner.
        actual: String,
    },
    /// A configured runtime or room role owns the table.
    RuntimeRoleOwnsTable {
        /// Qualified table name.
        table: String,
        /// Owning role.
        role: String,
    },
    /// The named view does not use invoker privileges.
    ViewMissingSecurityInvoker(String),
    /// The named materialized view is in an audited schema.
    MaterializedViewInTenantSchema(String),
    /// The named foreign table is in an audited schema.
    ForeignTableInTenantSchema(String),
    /// The configured role does not exist.
    MissingRole(String),
    /// The configured role is a superuser.
    RoleIsSuperuser(String),
    /// The configured role bypasses RLS.
    RoleBypassesRls(String),
    /// The room role can log in.
    RoomRoleCanLogin(String),
    /// The named parent table has a default partition.
    DefaultPartitionPresent(String),
    /// The named routine runs with its owner's privileges.
    SecurityDefinerFunction(String),
    /// The database-specific setting is absent or differs from the expectation.
    MissingRoleTimeout {
        /// Configured role name.
        role: String,
        /// Timeout setting name.
        setting: String,
        /// Expected catalog value.
        expected: String,
        /// Actual value, if set for the role in this database.
        actual: Option<String>,
    },
}

/// Counts and findings observed in one PostgreSQL catalog snapshot.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CatalogAuditReport {
    /// Ordinary and partitioned tables inspected, including leaf partitions.
    pub tables_checked: usize,
    /// Ordinary views inspected.
    pub views_checked: usize,
    /// Distinct configured roles checked for existence and applicable flags.
    pub roles_checked: usize,
    /// Policy violations in the snapshot.
    pub findings: Vec<CatalogFinding>,
}

impl CatalogAuditReport {
    /// Returns whether the audit found no violations.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// Fails if the audit found violations. See `findings` for details.
    pub fn assert_clean(&self) -> Result<(), RlsError> {
        if self.is_clean() {
            Ok(())
        } else {
            Err(CatalogAuditError::Findings(self.findings.len()).into())
        }
    }
}

/// Inspects the configured schemas and roles using a read-only catalog snapshot.
///
/// The caller needs access to the PostgreSQL catalogs queried, including
/// `pg_db_role_setting` when timeout checks are enabled. This checks catalog
/// properties. Exercise policy behavior with representative application queries.
///
/// ```no_run
/// use oxirls::{RlsError, audit::catalog::{CatalogAuditConfig, audit_catalog}};
///
/// async fn check(pool: &sqlx::PgPool) -> Result<(), RlsError> {
///     let config = CatalogAuditConfig {
///         schemas: vec!["billing".into()],
///         expected_owner: Some("migrator".into()),
///         runtime_roles: vec!["app_login".into()],
///         ..CatalogAuditConfig::default()
///     };
///     audit_catalog(pool, &config).await?.assert_clean()
/// }
/// ```
pub async fn audit_catalog(
    pool: &PgPool,
    config: &CatalogAuditConfig,
) -> Result<CatalogAuditReport, RlsError> {
    config.validate()?;
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    let mut report = CatalogAuditReport::default();
    let missing: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT target.name FROM pg_catalog.unnest($1::text[]) AS target(name)
         WHERE NOT EXISTS (
             SELECT 1 FROM pg_catalog.pg_namespace n WHERE n.nspname::text = target.name
         ) ORDER BY 1",
    )
    .bind(&config.schemas)
    .persistent(false)
    .fetch_all(&mut *tx)
    .await?;
    report
        .findings
        .extend(missing.into_iter().map(CatalogFinding::MissingSchema));
    audit_relations(&mut tx, config, &mut report).await?;
    audit_roles(&mut tx, config, &mut report).await?;
    if config.forbid_security_definer_functions {
        let routines: Vec<String> = sqlx::query_scalar(
            "SELECT pg_catalog.format('%I.%I(%s)', n.nspname, p.proname,
                         pg_catalog.pg_get_function_identity_arguments(p.oid))
             FROM pg_catalog.pg_proc p
             JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
             WHERE n.nspname::text = ANY($1) AND p.prosecdef ORDER BY 1",
        )
        .bind(&config.schemas)
        .persistent(false)
        .fetch_all(&mut *tx)
        .await?;
        report.findings.extend(
            routines
                .into_iter()
                .map(CatalogFinding::SecurityDefinerFunction),
        );
    }
    tx.commit().await?;
    Ok(report)
}

#[derive(sqlx::FromRow)]
struct Relation {
    name: String,
    kind: String,
    owner: String,
    rls: bool,
    force_rls: bool,
    policy: bool,
    reloptions: Option<Vec<String>>,
    default_partition: bool,
}

async fn audit_relations(
    connection: &mut PgConnection,
    config: &CatalogAuditConfig,
    report: &mut CatalogAuditReport,
) -> Result<(), sqlx::Error> {
    let relations: Vec<Relation> = sqlx::query_as(
        "SELECT n.nspname || '.' || c.relname AS name, c.relkind::text AS kind,
                pg_catalog.pg_get_userbyid(c.relowner)::text AS owner,
                c.relrowsecurity AS rls, c.relforcerowsecurity AS force_rls,
                (c.relispartition OR EXISTS (
                    SELECT 1 FROM pg_catalog.pg_policy p WHERE p.polrelid = c.oid
                )) AS policy,
                c.reloptions,
                COALESCE(pt.partdefid <> 0, false) AS default_partition
         FROM pg_catalog.pg_class c
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
         LEFT JOIN pg_catalog.pg_partitioned_table pt ON pt.partrelid = c.oid
         WHERE n.nspname::text = ANY($1) AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
           AND NOT (n.nspname || '.' || c.relname = ANY($2))
         ORDER BY 1",
    )
    .bind(&config.schemas)
    .bind(&config.excluded_relations)
    .persistent(false)
    .fetch_all(connection)
    .await?;

    for relation in relations {
        let findings = &mut report.findings;
        match relation.kind.as_str() {
            "r" | "p" => {
                report.tables_checked += 1;
                audit_table(relation, config, findings);
            }
            "v" => {
                report.views_checked += 1;
                if !has_security_invoker(relation.reloptions.as_deref().unwrap_or_default()) {
                    findings.push(CatalogFinding::ViewMissingSecurityInvoker(relation.name));
                }
            }
            "m" => findings.push(CatalogFinding::MaterializedViewInTenantSchema(
                relation.name,
            )),
            "f" => findings.push(CatalogFinding::ForeignTableInTenantSchema(relation.name)),
            _ => {}
        }
    }
    Ok(())
}

fn has_security_invoker(reloptions: &[String]) -> bool {
    reloptions
        .iter()
        .rev()
        .find_map(|option| option.strip_prefix("security_invoker="))
        .is_some_and(|value| {
            matches!(
                value
                    .trim_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c'])
                    .to_ascii_lowercase()
                    .as_str(),
                "t" | "tr" | "tru" | "true" | "y" | "ye" | "yes" | "on" | "1"
            )
        })
}

fn audit_table(
    relation: Relation,
    config: &CatalogAuditConfig,
    findings: &mut Vec<CatalogFinding>,
) {
    let Relation {
        name,
        owner,
        rls,
        force_rls,
        policy,
        default_partition,
        ..
    } = relation;
    if !rls {
        findings.push(CatalogFinding::RlsDisabled(name.clone()));
    }
    if !force_rls {
        findings.push(CatalogFinding::ForceRlsDisabled(name.clone()));
    }
    if !policy {
        findings.push(CatalogFinding::MissingPolicy(name.clone()));
    }
    if let Some(expected) = &config.expected_owner
        && expected != &owner
    {
        findings.push(CatalogFinding::UnexpectedOwner {
            table: name.clone(),
            expected: expected.clone(),
            actual: owner.clone(),
        });
    }
    if config.runtime_roles.contains(&owner) || config.room_roles.contains(&owner) {
        findings.push(CatalogFinding::RuntimeRoleOwnsTable {
            table: name.clone(),
            role: owner,
        });
    }
    if config.forbid_default_partitions && default_partition {
        findings.push(CatalogFinding::DefaultPartitionPresent(name));
    }
}

#[derive(sqlx::FromRow)]
struct Role {
    name: String,
    rolsuper: Option<bool>,
    rolbypassrls: Option<bool>,
    rolcanlogin: Option<bool>,
}

async fn audit_roles(
    connection: &mut PgConnection,
    config: &CatalogAuditConfig,
    report: &mut CatalogAuditReport,
) -> Result<(), sqlx::Error> {
    let names: Vec<_> = config
        .roles()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .cloned()
        .collect();
    let roles: Vec<Role> = sqlx::query_as(
        "SELECT target.name, r.rolsuper, r.rolbypassrls, r.rolcanlogin
         FROM pg_catalog.unnest($1::text[]) AS target(name)
         LEFT JOIN pg_catalog.pg_roles r ON r.rolname::text = target.name ORDER BY 1",
    )
    .bind(&names)
    .persistent(false)
    .fetch_all(&mut *connection)
    .await?;
    report.roles_checked = roles.len();
    for Role {
        name: role,
        rolsuper: superuser,
        rolbypassrls: bypasses,
        rolcanlogin: login,
    } in roles
    {
        if superuser.is_none() {
            report
                .findings
                .push(CatalogFinding::MissingRole(role.clone()));
        }
        if config.runtime_roles.contains(&role) || config.room_roles.contains(&role) {
            if superuser == Some(true) {
                report
                    .findings
                    .push(CatalogFinding::RoleIsSuperuser(role.clone()));
            }
            if bypasses == Some(true) {
                report
                    .findings
                    .push(CatalogFinding::RoleBypassesRls(role.clone()));
            }
        }
        if login == Some(true) && config.room_roles.contains(&role) {
            report.findings.push(CatalogFinding::RoomRoleCanLogin(role));
        }
    }
    for expected in &config.required_role_timeouts {
        let settings: Vec<String> = sqlx::query_scalar(
            "SELECT pg_catalog.unnest(s.setconfig) FROM pg_catalog.pg_db_role_setting s
             JOIN pg_catalog.pg_roles r ON r.oid = s.setrole
             JOIN pg_catalog.pg_database d ON d.oid = s.setdatabase
             WHERE r.rolname::text = $1 AND d.datname = current_database()",
        )
        .bind(&expected.role)
        .persistent(false)
        .fetch_all(&mut *connection)
        .await?;
        for (name, value) in expected.settings() {
            if let Some(value) = value {
                let actual = settings
                    .iter()
                    .filter_map(|item| item.split_once('='))
                    .find_map(|(key, value)| (key == name).then_some(value));
                if actual != Some(value) {
                    report.findings.push(CatalogFinding::MissingRoleTimeout {
                        role: expected.role.clone(),
                        setting: name.into(),
                        expected: value.into(),
                        actual: actual.map(str::to_owned),
                    });
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_postgresql_security_invoker_options() {
        for value in [
            "t",
            "tr",
            "tru",
            "true",
            "y",
            "ye",
            "yes",
            "on",
            "1",
            "TrUe",
            " \tYES\x0b",
        ] {
            assert!(
                has_security_invoker(&[format!("security_invoker={value}")]),
                "{value:?}"
            );
        }
        for value in ["", "0", "false", "off", "n", "o", " OFF ", "invalid"] {
            assert!(
                !has_security_invoker(&[format!("security_invoker={value}")]),
                "{value:?}"
            );
        }
        assert!(!has_security_invoker(&[]));
        assert!(!has_security_invoker(&["security_barrier=true".into()]));
        assert!(!has_security_invoker(&[
            "security_invoker_extra=true".into()
        ]));
    }

    #[test]
    fn validates_configuration_and_defaults() {
        let mut config = CatalogAuditConfig::default();
        assert!(config.forbid_default_partitions);
        assert!(!config.forbid_security_definer_functions);
        assert_eq!(config.validate(), Err(CatalogAuditError::NoSchemas));
        config.schemas = vec!["tenant_data".into()];
        config.runtime_roles = vec!["app_login".into()];
        config.excluded_relations = vec!["tenant_data.migrations".into()];
        assert_eq!(config.validate(), Ok(()));
        for invalid in ["name", "a.b.c", "a.", "a.B", "a.b;"] {
            config.excluded_relations = vec![invalid.into()];
            assert_eq!(
                config.validate(),
                Err(CatalogAuditError::InvalidName(invalid.into()))
            );
        }
        config.excluded_relations.clear();
        config.runtime_roles = vec!["none".into()];
        assert!(config.validate().is_err());
        config.runtime_roles.clear();
        config.required_role_timeouts.push(RoleTimeoutExpectation {
            role: "app_login".into(),
            lock_timeout: Some(" ".into()),
            ..RoleTimeoutExpectation::default()
        });
        assert!(matches!(
            config.validate(),
            Err(CatalogAuditError::InvalidTimeout { .. })
        ));
    }
}
