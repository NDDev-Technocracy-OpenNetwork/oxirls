//! Live isolation checks for disposable PostgreSQL fixtures.

use futures_util::future::try_join;
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgExecutor};
use thiserror::Error;

use crate::{RlsError, RlsPools, RoleScope, TenantId, audit::catalog::valid_qualified_relation};

/// Role selection for a fixture.
#[derive(Clone, Copy, Default)]
pub enum IsolationScope<'a> {
    /// Run tenant and system operations using the login role.
    #[default]
    Default,
    /// Run tenant and system operations as a room role.
    Room {
        /// Role authorized to access the fixture table.
        role: &'a dyn RoleScope,
        /// Optional room that must be denied access to the fixture table.
        other_room: Option<&'a dyn RoleScope>,
    },
}

impl<'a> IsolationScope<'a> {
    fn roles(self) -> (Option<&'a str>, Option<&'a str>) {
        match self {
            Self::Default => (None, None),
            Self::Room { role, other_room } => {
                (Some(role.role_name()), other_room.map(RoleScope::role_name))
            }
        }
    }
}

/// Trusted fixture SQL for a tenant table.
///
/// Bind values arrive as text, in the same encoding as the tenant GUC. Cast
/// placeholders in SQL as needed, for example `$1::bigint`. Use statements
/// that target the seeded rows and a new row key. The harness uses the table
/// name for diagnostics and executes the supplied statements as written.
#[derive(Clone, Debug)]
pub struct TableIsolationSpec {
    /// Qualified table name, using unquoted lowercase identifiers.
    pub table: String,
    /// Insert using the tenant value at $1 and the new row key at $2.
    pub insert_sql: String,
    /// Return the tenant column as text for all rows visible to the caller.
    pub select_tenants_sql: String,
    /// Update rows belonging to the tenant at $1.
    pub update_sql: String,
    /// Move at least one visible row to the tenant at $1. Required for mutable tables.
    pub move_tenant_sql: Option<String>,
    /// Delete rows belonging to the tenant at $1.
    pub delete_sql: String,
    /// Permit a PostgreSQL privilege denial on tenant-scoped UPDATE and DELETE.
    pub append_only: bool,
}

/// A failed fixture or isolation assertion.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum IsolationError {
    /// The fixture table name is not schema-qualified or is invalid.
    #[error("invalid isolation fixture table: {0:?}")]
    InvalidTable(String),
    /// The two tenants must have different GUC values.
    #[error("isolation probes require two distinct tenant values")]
    IdenticalTenants,
    /// A cross-room test requires two different roles.
    #[error("a cross-room isolation probe requires two distinct roles")]
    IdenticalRoles,
    /// A mutable fixture did not supply a tenant-reassignment statement.
    #[error("mutable fixture {0} requires a tenant-reassignment statement")]
    MissingMoveStatement(String),
    /// The database returned a result that violates the fixture's expectations.
    #[error("{table}: {operation} expected {expected}, observed {observed}")]
    Probe {
        /// Qualified fixture table.
        table: String,
        /// Fixture operation that failed.
        operation: &'static str,
        /// Expected behavior.
        expected: &'static str,
        /// Observed behavior with tenant values omitted.
        observed: String,
    },
    /// A pooled connection did not restore the expected session state.
    #[error("pool hygiene check failed {phase}: {reason}")]
    PoolState {
        /// Transaction phase being checked.
        phase: &'static str,
        /// Failed backend invariant.
        reason: &'static str,
    },
}

impl TableIsolationSpec {
    fn unexpected(
        &self,
        operation: &'static str,
        expected: &'static str,
        observed: impl Into<String>,
    ) -> RlsError {
        IsolationError::Probe {
            table: self.table.clone(),
            operation,
            expected,
            observed: observed.into(),
        }
        .into()
    }
}

/// Proves tenant and optional room isolation against live fixture rows.
///
/// Seed at least one row for each tenant before calling. Supply a fresh row key
/// that neither tenant has used. The statements run on a checked-out write
/// backend and are rolled back, including statements that unexpectedly succeed.
/// Use a direct PostgreSQL fixture with trusted statements. Checking the exact
/// backend PID requires that the connection stay attached to the same server
/// backend between transactions.
///
/// ```no_run
/// use oxirls::{RlsError, RlsPools, testing::{
///     IsolationScope, TableIsolationSpec, assert_table_isolation,
/// }};
///
/// async fn check(pools: &RlsPools, spec: &TableIsolationSpec) -> Result<(), RlsError> {
///     assert_table_isolation(pools, IsolationScope::Default, spec, &11_i64, &22, "999").await
/// }
/// ```
pub async fn assert_table_isolation<T: TenantId + ?Sized>(
    pools: &RlsPools,
    scope: IsolationScope<'_>,
    spec: &TableIsolationSpec,
    tenant_a: &T,
    tenant_b: &T,
    new_row_key: &str,
) -> Result<(), RlsError> {
    if !valid_qualified_relation(&spec.table) {
        return Err(IsolationError::InvalidTable(spec.table.clone()).into());
    }
    if !spec.append_only && spec.move_tenant_sql.is_none() {
        return Err(IsolationError::MissingMoveStatement(spec.table.clone()).into());
    }
    let tenants = distinct_tenants(tenant_a, tenant_b)?;
    let (role, other_room) = scope.roles();
    if other_room.is_some() && other_room == role {
        return Err(IsolationError::IdenticalRoles.into());
    }

    let config = pools.config();
    let mut conn = pools.write_pool().acquire().await?;
    let baseline = backend_state(&mut *conn, config).await?;
    baseline.assert_clean(&baseline, "before isolation probes")?;

    let mut a = pools
        .begin_probe_tenant(&mut conn, role, &tenants[0])
        .await?;
    let result = async {
        backend_state(&mut a, config)
            .await?
            .assert_scoped(&baseline, role, Some(&tenants[0]))?;
        assert_visible(spec, &mut a, &tenants[0], "tenant A visibility").await?;
        let connection = a.as_raw_connection_mut();
        assert_hidden_writes(spec, connection, &tenants[1], spec.append_only).await?;
        if let Some(sql) = &spec.move_tenant_sql {
            assert_write(
                spec,
                connection,
                WriteProbe {
                    operation: "cross-tenant reassignment",
                    sql,
                    tenant: &tenants[1],
                    key: None,
                    expectation: WriteExpectation::Denied,
                },
            )
            .await?;
        }
        assert_insert(
            spec,
            connection,
            &tenants[1],
            new_row_key,
            WriteExpectation::Denied,
        )
        .await
    }
    .await;
    a.rollback().await?;
    result?;
    backend_state(&mut *conn, config)
        .await?
        .assert_clean(&baseline, "after tenant A rollback")?;

    let mut system = pools.begin_probe_system(&mut conn, role).await?;
    let result = async {
        backend_state(&mut system, config)
            .await?
            .assert_scoped(&baseline, role, None)?;
        let connection = system.as_raw_connection_mut();
        let mut savepoint = connection.begin().await?;
        let rows = visible(spec, &mut *savepoint).await;
        savepoint.rollback().await?;
        match rows {
            Ok(rows) if rows.is_empty() => {}
            Err(error) if error.sqlstate() == Some("42501") => {}
            Ok(rows) => {
                return Err(spec.unexpected(
                    "system visibility",
                    "zero visible rows or SQLSTATE 42501",
                    format!("{} visible rows", rows.len()),
                ));
            }
            Err(error) => return Err(error),
        }
        for tenant in &tenants {
            assert_hidden_writes(spec, connection, tenant, true).await?;
            assert_insert(
                spec,
                connection,
                tenant,
                new_row_key,
                WriteExpectation::Hidden { allow_denied: true },
            )
            .await?;
        }
        Ok::<(), RlsError>(())
    }
    .await;
    system.rollback().await?;
    result?;
    backend_state(&mut *conn, config)
        .await?
        .assert_clean(&baseline, "after system rollback")?;

    if let Some(other) = other_room {
        let mut room = pools
            .begin_probe_tenant(&mut conn, Some(other), &tenants[0])
            .await?;
        let rows = visible(spec, &mut room).await;
        room.rollback().await?;
        match rows {
            Err(error) if error.sqlstate() == Some("42501") => {}
            Ok(rows) => {
                return Err(spec.unexpected(
                    "cross-room SELECT",
                    "SQLSTATE 42501",
                    format!("a successful query with {} rows", rows.len()),
                ));
            }
            Err(error) => return Err(error),
        }
        backend_state(&mut *conn, config)
            .await?
            .assert_clean(&baseline, "after other room rollback")?;
    }

    let mut b = pools
        .begin_probe_tenant(&mut conn, role, &tenants[1])
        .await?;
    let result = assert_visible(spec, &mut b, &tenants[1], "tenant B visibility").await;
    b.rollback().await?;
    result?;
    backend_state(&mut *conn, config)
        .await?
        .assert_clean(&baseline, "after tenant B rollback")
}

fn distinct_tenants<'a, T: TenantId + ?Sized>(
    a: &'a T,
    b: &'a T,
) -> Result<[std::borrow::Cow<'a, str>; 2], RlsError> {
    let a = a.as_rls_value()?;
    let b = b.as_rls_value()?;
    crate::core::validate_tenant_value(&a)?;
    crate::core::validate_tenant_value(&b)?;
    if a == b {
        return Err(IsolationError::IdenticalTenants.into());
    }
    Ok([a, b])
}

async fn visible<'e>(
    spec: &TableIsolationSpec,
    executor: impl PgExecutor<'e>,
) -> Result<Vec<String>, RlsError> {
    Ok(
        sqlx::query_scalar(AssertSqlSafe(spec.select_tenants_sql.as_str()))
            .persistent(false)
            .fetch_all(executor)
            .await?,
    )
}

async fn assert_visible<'e>(
    spec: &TableIsolationSpec,
    executor: impl PgExecutor<'e>,
    tenant: &str,
    operation: &'static str,
) -> Result<(), RlsError> {
    let rows = visible(spec, executor).await?;
    let own = rows.iter().filter(|value| *value == tenant).count();
    if rows.is_empty() || own != rows.len() {
        return Err(spec.unexpected(
            operation,
            "one or more rows belonging only to the active tenant",
            format!("{own} own rows and {} other rows", rows.len() - own),
        ));
    }
    Ok(())
}

enum WriteExpectation {
    Hidden { allow_denied: bool },
    Denied,
}

struct WriteProbe<'a> {
    operation: &'static str,
    sql: &'a str,
    tenant: &'a str,
    key: Option<&'a str>,
    expectation: WriteExpectation,
}

async fn assert_write(
    spec: &TableIsolationSpec,
    connection: &mut PgConnection,
    probe: WriteProbe<'_>,
) -> Result<(), RlsError> {
    let mut savepoint = connection.begin().await?;
    let mut query = sqlx::query(AssertSqlSafe(probe.sql))
        .bind(probe.tenant)
        .persistent(false);
    if let Some(key) = probe.key {
        query = query.bind(key);
    }
    let result = query.execute(&mut *savepoint).await.map_err(RlsError::from);
    savepoint.rollback().await?;

    let expected = match probe.expectation {
        WriteExpectation::Hidden { allow_denied: true } => "zero affected rows or SQLSTATE 42501",
        WriteExpectation::Hidden {
            allow_denied: false,
        } => "zero affected rows",
        WriteExpectation::Denied => "SQLSTATE 42501",
    };
    match result {
        Ok(rows)
            if rows.rows_affected() == 0
                && matches!(probe.expectation, WriteExpectation::Hidden { .. }) =>
        {
            Ok(())
        }
        Ok(rows) => Err(spec.unexpected(
            probe.operation,
            expected,
            format!(
                "a successful query with {} affected rows",
                rows.rows_affected()
            ),
        )),
        Err(error) if error.sqlstate() == Some("42501") => {
            if matches!(
                probe.expectation,
                WriteExpectation::Hidden {
                    allow_denied: false
                }
            ) {
                Err(spec.unexpected(probe.operation, expected, "SQLSTATE 42501"))
            } else {
                Ok(())
            }
        }
        Err(error) => Err(error),
    }
}

async fn assert_hidden_writes(
    spec: &TableIsolationSpec,
    connection: &mut PgConnection,
    tenant: &str,
    allow_denied: bool,
) -> Result<(), RlsError> {
    for (operation, sql) in [("UPDATE", &spec.update_sql), ("DELETE", &spec.delete_sql)] {
        assert_write(
            spec,
            connection,
            WriteProbe {
                operation,
                sql,
                tenant,
                key: None,
                expectation: WriteExpectation::Hidden { allow_denied },
            },
        )
        .await?;
    }
    Ok(())
}

async fn assert_insert(
    spec: &TableIsolationSpec,
    connection: &mut PgConnection,
    tenant: &str,
    key: &str,
    expectation: WriteExpectation,
) -> Result<(), RlsError> {
    assert_write(
        spec,
        connection,
        WriteProbe {
            operation: "INSERT",
            sql: &spec.insert_sql,
            tenant,
            key: Some(key),
            expectation,
        },
    )
    .await
}

/// Checks transaction bindings and cleanup on two in-flight pool connections.
///
/// Uses the write pool, which must allow at least two simultaneous connections.
/// Holds both connections so the backend checked after each finish is the one
/// that ran that transaction. With two room roles, each transaction uses a
/// different role. This check needs a direct PostgreSQL test endpoint where
/// backend PIDs are stable for each checkout.
pub async fn assert_pool_hygiene<T: TenantId + ?Sized>(
    pools: &RlsPools,
    scope: IsolationScope<'_>,
    tenant_a: &T,
    tenant_b: &T,
) -> Result<(), RlsError> {
    let tenants = distinct_tenants(tenant_a, tenant_b)?;
    let (role_a, other_room) = scope.roles();
    let role_b = other_room.or(role_a);
    let pool = pools.write_pool();
    if pool.options().get_max_connections() < 2 {
        return Err(pool_failure(
            "before concurrency",
            "the pool must permit two checkouts",
        ));
    }

    let (mut left, mut right) = try_join(pool.acquire(), pool.acquire()).await?;
    let config = pools.config();
    let (left_state, right_state) = try_join(
        backend_state(&mut *left, config),
        backend_state(&mut *right, config),
    )
    .await?;
    if left_state.pid == right_state.pid {
        return Err(pool_failure(
            "before concurrency",
            "both checkouts used the same backend",
        ));
    }
    left_state.assert_clean(&left_state, "before starting the first transaction")?;
    right_state.assert_clean(&right_state, "before starting the second transaction")?;

    let (mut a, mut b) = try_join(
        pools.begin_probe_tenant(&mut left, role_a, &tenants[0]),
        pools.begin_probe_tenant(&mut right, role_b, &tenants[1]),
    )
    .await?;
    let (state_a, state_b) =
        try_join(backend_state(&mut a, config), backend_state(&mut b, config)).await?;
    state_a.assert_scoped(&left_state, role_a, Some(&tenants[0]))?;
    state_b.assert_scoped(&right_state, role_b, Some(&tenants[1]))?;
    a.commit().await?;
    backend_state(&mut *left, config)
        .await?
        .assert_clean(&left_state, "after COMMIT")?;
    backend_state(&mut b, config)
        .await?
        .assert_scoped(&right_state, role_b, Some(&tenants[1]))?;
    b.rollback().await?;
    backend_state(&mut *right, config)
        .await?
        .assert_clean(&right_state, "after ROLLBACK")
}

#[derive(sqlx::FromRow)]
struct BackendState {
    pid: i32,
    login: String,
    current_user: String,
    role: String,
    tenant: Option<String>,
}

impl BackendState {
    fn assert_clean(&self, baseline: &Self, phase: &'static str) -> Result<(), RlsError> {
        if self.pid != baseline.pid || self.login != baseline.login {
            return Err(pool_failure(
                phase,
                "the original login/backend was not observed",
            ));
        }
        if self.current_user != self.login || self.role != "none" || self.tenant.is_some() {
            return Err(pool_failure(
                phase,
                "the backend retained a role or tenant setting",
            ));
        }
        Ok(())
    }

    fn assert_scoped(
        &self,
        baseline: &Self,
        role: Option<&str>,
        tenant: Option<&str>,
    ) -> Result<(), RlsError> {
        if self.pid != baseline.pid
            || self.login != baseline.login
            || self.current_user != role.unwrap_or(&self.login)
            || self.role != role.unwrap_or("none")
            || self.tenant.as_deref() != tenant
        {
            return Err(pool_failure(
                "inside a scoped transaction",
                "backend role or tenant differed from the requested context",
            ));
        }
        Ok(())
    }
}

fn pool_failure(phase: &'static str, reason: &'static str) -> RlsError {
    IsolationError::PoolState { phase, reason }.into()
}

async fn backend_state<'e>(
    executor: impl PgExecutor<'e>,
    config: &crate::RlsConfig,
) -> Result<BackendState, RlsError> {
    Ok(sqlx::query_as(
        "SELECT pg_catalog.pg_backend_pid() AS pid, session_user::text AS login,
                current_user::text AS current_user, pg_catalog.current_setting('role') AS role,
                NULLIF(pg_catalog.current_setting($1, true), '') AS tenant",
    )
    .bind(config.tenant_guc().as_str())
    .persistent(false)
    .fetch_one(executor)
    .await?)
}
