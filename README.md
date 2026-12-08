# oxirls

Typed, tenant-scoped PostgreSQL transactions for SQLx. Use PostgreSQL
`FORCE ROW LEVEL SECURITY` on tenant tables and give each application query
helper the scope and transaction mode it needs.

## Single-role SaaS

Run this schema as a migration role. Grant the application login the table
privileges it needs and keep the table owned by the migration role.

```sql
CREATE TABLE invoices (
    id bigint PRIMARY KEY,
    tenant_id bigint NOT NULL,
    total_cents bigint NOT NULL
);
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_invoices ON invoices
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::bigint);
GRANT SELECT, INSERT, UPDATE, DELETE ON invoices TO app_login;
```

Build the pool with SQLx using the application's login. Enable its PostgreSQL
driver and an appropriate runtime and TLS provider. At startup, call
`pools.health_check().await?` and `pools.verify_runtime_role().await?`.

```rust
use std::num::NonZeroI64;
use oxirls::{DefaultScope, RlsError, RlsPools, TenantTx, TxMode};

async fn invoice_count<M: TxMode>(
    tx: &mut TenantTx<'_, DefaultScope, M>,
) -> Result<i64, RlsError> {
    Ok(sqlx::query_scalar("SELECT count(*) FROM invoices")
        .fetch_one(tx)
        .await?)
}

async fn count_for(pools: &RlsPools, tenant: NonZeroI64) -> Result<i64, RlsError> {
    let mut tx = pools.begin_tenant_read(&tenant).await?;
    let count = invoice_count(&mut tx).await?;
    tx.commit().await?;
    Ok(count)
}
```

Use `RlsPools::new(write).with_read_pool(read)` to route read-only transactions to a
separate endpoint. PostgreSQL enforces `BEGIN READ ONLY`. A write helper can
require `&mut TenantTx<'_, DefaultScope, ReadWrite>`.

## Modular monolith with room roles

Create separate roles for the rooms and give each role privileges only in its
own schema. Give the login membership that permits switching without inheriting
the room's privileges at login.

```sql
CREATE ROLE orders_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT orders_runtime TO app_login WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
GRANT USAGE ON SCHEMA orders TO orders_runtime;
GRANT SELECT ON orders.invoices TO orders_runtime;
```

Apply the tenant policy to `orders.invoices` as in the single-role example.

```rust
use std::num::NonZeroI64;
use oxirls::{RlsError, RlsPools, RoleScope, Scope};

struct Orders;
impl Scope for Orders {}
impl RoleScope for Orders {
    fn role_name(&self) -> &str { "orders_runtime" }
}

async fn count_orders(pools: &RlsPools, tenant: NonZeroI64) -> Result<i64, RlsError> {
    let mut tx = pools.begin_role_read(Orders, &tenant).await?;
    let count = sqlx::query_scalar("SELECT count(*) FROM orders.invoices")
        .fetch_one(&mut tx)
        .await?;
    tx.commit().await?;
    Ok(count)
}
```

Both guards implement SQLx's executor for mutable references, including
`query!`, `query_as!`, and `query_scalar!` with the caller's usual SQLx macro
configuration. A savepoint inherits its guard's bindings. Rolling back or
releasing a savepoint after a deliberate scope switch restores the outer
bindings.

## Security boundary

Guard types enforce which application helpers receive tenant-bound, system,
read-only, and room-scoped transactions. Your application authenticates
callers and chooses the authorized tenant and room. PostgreSQL enforces grants,
row policies, and read-only mode. Review the pool login, selected room roles,
their memberships, and RLS policies with those responsibilities in mind.
Startup verification checks the connected role for superuser and `BYPASSRLS`.
Review grants, policies, and other database roles separately.

Use `NULLIF(current_setting('app.tenant_id', true), '')` for policies that should
fail closed when a guard has no tenant. PostgreSQL can retain an empty custom
setting after a local value resets. Explicit system guards mask the configured
tenant setting with an empty value for their transaction.

Bindings are applied in one parameterized statement after `BEGIN`, with
transaction-local settings and an unnamed prepared statement. SQLx can make
a separate protocol trip to prepare the statement.
For PgBouncer in transaction pooling mode, configure prepared statement
support for application queries or disable persistence on those queries.

Audit uses of `switch_scope` and `as_raw_connection_mut`.
Only trusted application SQL should execute on a guard. SQL that resets
roles, changes tenant settings, or controls transactions can invalidate the
guard's assumptions.

## Audit a deployed schema and query plan

Enable `audit`. Run the catalog check with a connection that can read the
catalogs for the configured schemas and roles. Audit database-specific role
timeouts by supplying the exact values stored in PostgreSQL.

```rust
use oxirls::{RlsError, RlsPools};
use oxirls::audit::{
    catalog::{CatalogAuditConfig, audit_catalog},
    explain::{PlanAuditOptions, explain_query_with},
};
use sqlx::{Arguments, PgPool, postgres::PgArguments};

async fn audit(catalog: &PgPool, app: &RlsPools) -> Result<(), RlsError> {
    let report = audit_catalog(catalog, &CatalogAuditConfig {
        schemas: vec!["public".into()],
        runtime_roles: vec!["app_login".into()],
        ..Default::default()
    }).await?;
    report.assert_clean()?;

    let mut args = PgArguments::default();
    args.add(42_i64).map_err(sqlx::Error::Encode)?;
    let plan = explain_query_with(
        app, &11_i64, "SELECT total_cents FROM public.invoices WHERE id = $1",
        args, &PlanAuditOptions { require_index_scan: true, ..Default::default() },
    ).await?;
    plan.assert_clean()
}
```

Use `explain_role_query` for a room role and `analyze_explain_json` for saved
plans. The live runner executes trusted application test SQL in a fresh
read-only tenant guard and rolls it back. Pass values as parameters and omit
embedded semicolons. Plan reports may contain predicates and bound values.
Keep the live audit alongside your static migration or workspace linters. The
tools require no dependency on each other.

## Exercise isolation on a test database

Enable `testing` in your test build. Seed at least one invoice for each of two
tenants and use a fresh invoice ID for the insert probe. Use a direct PostgreSQL
test pool with at least two connections for the pool hygiene check.

```rust
use oxirls::{RlsError, RlsPools, testing::{
    IsolationScope, TableIsolationSpec, assert_pool_hygiene, assert_table_isolation,
}};

async fn check(pools: &RlsPools) -> Result<(), RlsError> {
    let spec = TableIsolationSpec {
        table: "public.invoices".into(),
        insert_sql: "INSERT INTO public.invoices VALUES ($2::bigint, $1::bigint, 0)".into(),
        select_tenants_sql: "SELECT tenant_id::text FROM public.invoices".into(),
        update_sql: "UPDATE public.invoices SET total_cents = 0 WHERE tenant_id = $1::bigint".into(),
        move_tenant_sql: Some("UPDATE public.invoices SET tenant_id = $1::bigint".into()),
        delete_sql: "DELETE FROM public.invoices WHERE tenant_id = $1::bigint".into(),
        append_only: false,
    };
    let scope = IsolationScope::Default;
    assert_table_isolation(pools, scope, &spec, &11_i64, &22, "999").await?;
    assert_pool_hygiene(pools, scope, &11_i64, &22).await
}
```

For a modular monolith, pass `IsolationScope::Room` with the table's authorized
role and, optionally, a different room role whose query should fail with
SQLSTATE `42501`. The harness rolls back fixture writes and checks role and tenant
state on the same PostgreSQL backend after transaction completion.

## Features

- `uuid` adds `TenantId` support for non-nil UUIDs and is enabled by default.
- `serde` adds serialization for tenant keys and configuration.
- `tracing` records mode and scope kind without recording tenant or role values.
- `audit` enables catalog and EXPLAIN plan reporting.
- `testing` enables `audit` and live isolation and pool hygiene checks.

## Development

Run `just setup`, `just check`, `just test`, and `just verify`. To exercise
the integration suite, set `OXIRLS_TEST_ADMIN_URL` to an admin connection to a
disposable PostgreSQL 18.7 or 19.0 service and run `just test-pg`. The suite
creates and removes its own database and roles.

## License and credit

Licensed under [Apache 2.0](LICENSE). See [NOTICE](NOTICE).
Built by NDDev. If you use oxirls, please credit [NDDev](https://nddev.ai)
and link to the [source repository](https://github.com/NDDev-Technocracy-OpenNetwork/oxirls).
