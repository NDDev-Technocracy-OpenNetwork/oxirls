//! Integration tests for live catalog, execution plan, and isolation probes.

#![cfg(feature = "testing")]

mod common;

use common::{TestResult, identifier_ddl, with_fixture};
use oxirls::{
    RlsError, RlsPools, RoleScope, Scope,
    audit::{
        catalog::{CatalogAuditConfig, CatalogFinding, RoleTimeoutExpectation, audit_catalog},
        explain::{
            PlanAuditError, PlanAuditOptions, PlanFinding, explain_query, explain_query_with,
            explain_role_query,
        },
    },
    testing::{
        IsolationError, IsolationScope, TableIsolationSpec, assert_pool_hygiene,
        assert_table_isolation,
    },
};
use sqlx::{
    Arguments,
    postgres::{PgArguments, PgPoolOptions},
};

const TENANT_A: i64 = 11;
const TENANT_B: i64 = 22;

struct Room(String);

impl Scope for Room {}
impl RoleScope for Room {
    fn role_name(&self) -> &str {
        &self.0
    }
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL server, run just test-pg"]
async fn catalog_finds_each_violation_and_passes_after_repairs() -> TestResult {
    with_fixture(|fixture| async move {
        let mut admin = fixture.admin_connection().await?;
        let catalog = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(fixture.admin.clone().database(&fixture.database))
            .await?;
        let owner: String = sqlx::query_scalar("SELECT current_user::text")
            .fetch_one(&mut admin)
            .await?;
        sqlx::raw_sql(
            "
            CREATE TABLE orders.no_force (tenant bigint);
            ALTER TABLE orders.no_force ENABLE ROW LEVEL SECURITY;
            CREATE POLICY no_force_policy ON orders.no_force USING (tenant = 11);

            CREATE TABLE orders.no_policy (tenant bigint);
            ALTER TABLE orders.no_policy ENABLE ROW LEVEL SECURITY;
            ALTER TABLE orders.no_policy FORCE ROW LEVEL SECURITY;

            CREATE TABLE orders.no_rls (tenant bigint);
            ALTER TABLE orders.no_rls FORCE ROW LEVEL SECURITY;
            CREATE POLICY no_rls_policy ON orders.no_rls USING (tenant = 11);
            CREATE TABLE orders.migrations (version integer);

            CREATE VIEW orders.invoice_view WITH (security_invoker = false) AS
                SELECT id FROM orders.entries;
            CREATE MATERIALIZED VIEW orders.invoice_cache AS SELECT id FROM orders.entries;
            CREATE FOREIGN DATA WRAPPER fixture_fdw NO HANDLER;
            CREATE SERVER fixture_server FOREIGN DATA WRAPPER fixture_fdw;
            CREATE FOREIGN TABLE orders.remote_invoice (id bigint) SERVER fixture_server;

            CREATE TABLE orders.partitioned (tenant bigint) PARTITION BY LIST (tenant);
            CREATE TABLE orders.partitioned_default PARTITION OF orders.partitioned DEFAULT;
            CREATE TABLE orders.partitioned_a PARTITION OF orders.partitioned FOR VALUES IN (11);
            ALTER TABLE orders.partitioned ENABLE ROW LEVEL SECURITY;
            ALTER TABLE orders.partitioned FORCE ROW LEVEL SECURITY;
            CREATE POLICY partition_policy ON orders.partitioned USING (tenant = 11);
            ALTER TABLE orders.partitioned_a ENABLE ROW LEVEL SECURITY;
            ALTER TABLE orders.partitioned_a FORCE ROW LEVEL SECURITY;
            ALTER TABLE orders.partitioned_default ENABLE ROW LEVEL SECURITY;
            ALTER TABLE orders.partitioned_default FORCE ROW LEVEL SECURITY;

            CREATE FUNCTION orders.visible_count() RETURNS bigint LANGUAGE sql SECURITY DEFINER
                AS 'SELECT count(*) FROM orders.entries';
        ",
        )
        .execute(&mut admin)
        .await?;
        identifier_ddl(
            &mut admin,
            "ALTER TABLE orders.no_force OWNER TO ",
            &fixture.orders,
            "",
        )
        .await?;
        identifier_ddl(&mut admin, "ALTER ROLE ", &fixture.bypass, " SUPERUSER").await?;
        let absent = format!("{}_absent", fixture.database);
        let mut config = CatalogAuditConfig {
            schemas: vec!["orders".into(), "absent_schema".into()],
            expected_owner: Some(owner.clone()),
            runtime_roles: vec![fixture.bypass.clone(), absent.clone()],
            room_roles: vec![fixture.single.clone(), fixture.orders.clone()],
            excluded_relations: vec!["orders.migrations".into()],
            forbid_security_definer_functions: true,
            required_role_timeouts: vec![RoleTimeoutExpectation {
                role: fixture.bypass.clone(),
                statement_timeout: Some("15s".into()),
                lock_timeout: Some("2s".into()),
                idle_in_transaction_session_timeout: Some("30s".into()),
            }],
            ..CatalogAuditConfig::default()
        };
        let timeout_ddl =
            |setting: &str| format!(" IN DATABASE {} SET {setting}", fixture.database);
        // A cluster-wide setting cannot satisfy a database-specific expectation.
        identifier_ddl(
            &mut admin,
            "ALTER ROLE ",
            &fixture.bypass,
            " SET statement_timeout = '15s'",
        )
        .await?;
        identifier_ddl(
            &mut admin,
            "ALTER ROLE ",
            &fixture.bypass,
            &timeout_ddl("lock_timeout = '3s'"),
        )
        .await?;

        let report = audit_catalog(&catalog, &config).await?;
        assert!(!report.is_clean());
        assert!(report.assert_clean().is_err());
        assert_eq!(
            (
                report.tables_checked,
                report.views_checked,
                report.roles_checked
            ),
            (7, 1, 4)
        );
        let mut expected = vec![
            CatalogFinding::MissingSchema("absent_schema".into()),
            CatalogFinding::RlsDisabled("orders.no_rls".into()),
            CatalogFinding::ForceRlsDisabled("orders.no_force".into()),
            CatalogFinding::MissingPolicy("orders.no_policy".into()),
            CatalogFinding::UnexpectedOwner {
                table: "orders.no_force".into(),
                expected: owner,
                actual: fixture.orders.clone(),
            },
            CatalogFinding::RuntimeRoleOwnsTable {
                table: "orders.no_force".into(),
                role: fixture.orders.clone(),
            },
            CatalogFinding::ViewMissingSecurityInvoker("orders.invoice_view".into()),
            CatalogFinding::MaterializedViewInTenantSchema("orders.invoice_cache".into()),
            CatalogFinding::ForeignTableInTenantSchema("orders.remote_invoice".into()),
            CatalogFinding::MissingRole(absent),
            CatalogFinding::RoleIsSuperuser(fixture.bypass.clone()),
            CatalogFinding::RoleBypassesRls(fixture.bypass.clone()),
            CatalogFinding::RoomRoleCanLogin(fixture.single.clone()),
            CatalogFinding::DefaultPartitionPresent("orders.partitioned".into()),
            CatalogFinding::SecurityDefinerFunction("orders.visible_count()".into()),
        ];
        for (setting, value, actual) in [
            ("statement_timeout", "15s", None),
            ("lock_timeout", "2s", Some("3s")),
            ("idle_in_transaction_session_timeout", "30s", None),
        ] {
            expected.push(CatalogFinding::MissingRoleTimeout {
                role: fixture.bypass.clone(),
                setting: setting.into(),
                expected: value.into(),
                actual: actual.map(str::to_owned),
            });
        }
        assert_eq!(
            report.findings.len(),
            expected.len(),
            "{:#?}",
            report.findings
        );
        for finding in expected {
            assert!(
                report.findings.contains(&finding),
                "missing {finding:?} from {:#?}",
                report.findings
            );
        }

        sqlx::raw_sql(
            "
            CREATE SCHEMA absent_schema;
            ALTER TABLE orders.no_force OWNER TO CURRENT_USER;
            ALTER TABLE orders.no_force FORCE ROW LEVEL SECURITY;
            ALTER TABLE orders.no_rls ENABLE ROW LEVEL SECURITY;
            CREATE POLICY no_policy ON orders.no_policy USING (tenant = 11);
            ALTER VIEW orders.invoice_view SET (security_invoker = 1);
            DROP MATERIALIZED VIEW orders.invoice_cache;
            DROP FOREIGN TABLE orders.remote_invoice;
            DROP TABLE orders.partitioned_default;
            ALTER FUNCTION orders.visible_count() SECURITY INVOKER;
        ",
        )
        .execute(&mut admin)
        .await?;
        identifier_ddl(
            &mut admin,
            "ALTER ROLE ",
            &fixture.bypass,
            " NOSUPERUSER NOBYPASSRLS",
        )
        .await?;
        identifier_ddl(&mut admin, "ALTER ROLE ", &fixture.single, " NOLOGIN").await?;
        for setting in [
            "statement_timeout = '15s'",
            "lock_timeout = '2s'",
            "idle_in_transaction_session_timeout = '30s'",
        ] {
            identifier_ddl(
                &mut admin,
                "ALTER ROLE ",
                &fixture.bypass,
                &timeout_ddl(setting),
            )
            .await?;
        }
        config.runtime_roles.pop();
        let report = audit_catalog(&catalog, &config).await?;
        assert!(report.is_clean(), "{:#?}", report.findings);
        report.assert_clean()?;
        sqlx::query("ALTER VIEW orders.invoice_view SET (security_invoker = 'TrUe')")
            .execute(&mut admin)
            .await?;
        let report = audit_catalog(&catalog, &config).await?;
        assert!(report.is_clean(), "{:#?}", report.findings);
        catalog.close().await;
        Ok(())
    })
    .await
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL server, run just test-pg"]
async fn explain_distinguishes_a_sequential_scan_from_a_bound_index_lookup() -> TestResult {
    with_fixture(|fixture| async move {
        let mut admin = fixture.admin_connection().await?;
        sqlx::raw_sql(
            "
            CREATE TABLE orders.lookup (tenant bigint, lookup_key bigint, note text);
            INSERT INTO orders.lookup
            SELECT CASE WHEN n % 2 = 0 THEN 11 ELSE 22 END, n, 'needle ' || n
                FROM generate_series(1, 5000) AS n;
            ALTER TABLE orders.lookup ENABLE ROW LEVEL SECURITY;
            ALTER TABLE orders.lookup FORCE ROW LEVEL SECURITY;
            CREATE POLICY tenant_lookup ON orders.lookup
                USING (tenant = nullif(current_setting('app.tenant_id', true), '')::bigint);
            ANALYZE orders.lookup;
        ",
        )
        .execute(&mut admin)
        .await?;
        identifier_ddl(
            &mut admin,
            "GRANT SELECT, UPDATE ON orders.lookup TO ",
            &fixture.orders,
            "",
        )
        .await?;
        let pools = RlsPools::new(fixture.pool(&fixture.login, 1).await?);
        let rule = PlanAuditOptions::default();
        let scan = explain_role_query(
            &pools,
            Room(fixture.orders.clone()),
            &TENANT_A,
            "SELECT lookup_key FROM orders.lookup WHERE note ILIKE '%needle%'",
            PgArguments::default(),
            &rule,
        )
        .await?;
        assert!(
            matches!(scan.findings.as_slice(), [PlanFinding::SequentialScan(node)] if
            node.relation.as_deref() == Some("lookup") && node.actual_rows == Some(2500.))
        );
        assert!(scan.assert_clean().is_err());

        sqlx::raw_sql(
            "
            CREATE INDEX lookup_tenant_key ON orders.lookup (tenant, lookup_key);
            ANALYZE orders.lookup;
        ",
        )
        .execute(&mut admin)
        .await?;
        let mut args = PgArguments::default();
        args.add(42_i64).map_err(sqlx::Error::Encode)?;
        let indexed = explain_role_query(
            &pools,
            Room(fixture.orders.clone()),
            &TENANT_A,
            "SELECT lookup_key FROM orders.lookup WHERE lookup_key = $1; \n",
            args,
            &PlanAuditOptions {
                require_index_scan: true,
                ..rule.clone()
            },
        )
        .await?;
        assert!(indexed.seq_scans.is_empty());
        assert!(indexed.index_scans.iter().any(|node| matches!(
            node.node_type.as_str(),
            "Index Scan" | "Index Only Scan"
        ) && node.index.as_deref()
            == Some("lookup_tenant_key")
            && node.actual_rows == Some(1.)));
        assert!(indexed.is_clean(), "{:#?}", indexed.findings);
        indexed.assert_clean()?;

        let error = explain_role_query(
            &pools,
            Room(fixture.orders.clone()),
            &TENANT_A,
            "UPDATE orders.lookup SET note = 'changed' WHERE lookup_key = 42",
            PgArguments::default(),
            &rule,
        )
        .await
        .unwrap_err();
        assert_eq!(error.sqlstate(), Some("25006"));
        let note: String =
            sqlx::query_scalar("SELECT note FROM orders.lookup WHERE lookup_key = 42")
                .fetch_one(&mut admin)
                .await?;
        assert_eq!(note, "needle 42");

        let error = explain_query(&pools, &TENANT_A, "SELECT 1; SELECT 2", &rule)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            RlsError::PlanAudit(PlanAuditError::InvalidStatement)
        ));
        let single = RlsPools::new(fixture.pool(&fixture.single, 1).await?);
        let mut args = PgArguments::default();
        args.add(TENANT_A).map_err(sqlx::Error::Encode)?;
        let report =
            explain_query_with(&single, &TENANT_A, "SELECT $1::bigint", args, &rule).await?;
        report.assert_clean()?;
        Ok(())
    })
    .await
}

fn entries(table: &str) -> TableIsolationSpec {
    TableIsolationSpec {
        table: table.into(),
        insert_sql: format!("INSERT INTO {table} VALUES ($2::bigint, $1::bigint, 'probe')"),
        select_tenants_sql: format!("SELECT tenant::text FROM {table}"),
        update_sql: format!("UPDATE {table} SET note = 'probe' WHERE tenant = $1::bigint"),
        move_tenant_sql: Some(format!("UPDATE {table} SET tenant = $1::bigint")),
        delete_sql: format!("DELETE FROM {table} WHERE tenant = $1::bigint"),
        append_only: false,
    }
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL server, run just test-pg"]
async fn isolation_and_pool_hygiene_cover_single_role_rooms_and_a_leaky_policy() -> TestResult {
    with_fixture(|fixture| async move {
        let single = RlsPools::new(fixture.pool(&fixture.single, 2).await?);
        let rooms = RlsPools::new(fixture.pool(&fixture.login, 2).await?);
        let orders = Room(fixture.orders.clone());
        let billing = Room(fixture.billing.clone());
        let room = IsolationScope::Room {
            role: &orders,
            other_room: Some(&billing),
        };

        for (pools, scope, table) in [
            (&single, IsolationScope::Default, "public.entries"),
            (&rooms, room, "orders.entries"),
        ] {
            assert_table_isolation(pools, scope, &entries(table), &TENANT_A, &TENANT_B, "301")
                .await?;
            assert_pool_hygiene(pools, scope, &TENANT_A, &TENANT_B).await?;
        }

        let mut no_op = entries("public.entries");
        no_op.insert_sql = "INSERT INTO public.entries
            SELECT $2::bigint, $1::bigint, 'probe'
            WHERE NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL"
            .into();
        let error = assert_table_isolation(
            &single,
            IsolationScope::Default,
            &no_op,
            &TENANT_A,
            &TENANT_B,
            "301",
        )
        .await
        .unwrap_err();
        assert!(matches!(error, RlsError::Isolation(IsolationError::Probe {
            operation: "INSERT", expected: "SQLSTATE 42501", observed, ..
        }) if observed == "a successful query with 0 affected rows"));

        let mut admin = fixture.admin_connection().await?;
        identifier_ddl(
            &mut admin,
            "REVOKE UPDATE, DELETE ON public.entries FROM ",
            &fixture.single,
            "",
        )
        .await?;
        let mut append_only = entries("public.entries");
        append_only.append_only = true;
        append_only.move_tenant_sql = None;
        assert_table_isolation(
            &single,
            IsolationScope::Default,
            &append_only,
            &TENANT_A,
            &TENANT_B,
            "301",
        )
        .await?;

        sqlx::query("ALTER POLICY tenant_entries ON orders.entries USING (true)")
            .execute(&mut admin)
            .await?;
        let error = assert_table_isolation(
            &rooms,
            room,
            &entries("orders.entries"),
            &TENANT_A,
            &TENANT_B,
            "301",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            error,
            RlsError::Isolation(IsolationError::Probe {
                operation: "tenant A visibility",
                ..
            })
        ));
        assert_pool_hygiene(&rooms, room, &TENANT_A, &TENANT_B).await?;
        Ok(())
    })
    .await
}
