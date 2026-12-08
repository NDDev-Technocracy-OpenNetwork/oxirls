use std::sync::Arc;

use sqlx::{PgPool, Postgres, Transaction};

use crate::core::{
    DefaultScope, ReadOnly, ReadWrite, RlsConfig, RoleScope, Scope, TenantId, TxMode,
};

use super::{RlsError, SystemTx, TenantTx, prologue};

/// PostgreSQL identities checked at the configured endpoints.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeRoleStatus {
    /// Current role on the write endpoint.
    pub write_role: String,
    /// Current role on the read endpoint.
    pub read_role: String,
}

/// Routes read and write guards to their configured SQLx pools.
///
/// Configure these endpoints for PostgreSQL roles that enforce the intended row
/// security policies. Use [`Self::verify_runtime_role`] during startup to reject
/// login roles with superuser or `BYPASSRLS` privileges.
#[derive(Clone, Debug)]
pub struct RlsPools {
    write: PgPool,
    read: Option<PgPool>,
    config: Arc<RlsConfig>,
}

impl RlsPools {
    /// Uses one pool for both read and write guards.
    pub fn new(write: PgPool) -> Self {
        Self {
            write,
            read: None,
            config: Arc::new(RlsConfig::default()),
        }
    }

    /// Routes read-only guards through a separate pool.
    pub fn with_read_pool(mut self, read: PgPool) -> Self {
        self.read = Some(read);
        self
    }

    /// Replaces the transaction configuration.
    pub fn with_config(mut self, config: RlsConfig) -> Self {
        self.config = Arc::new(config);
        self
    }

    /// Returns the write pool.
    pub fn write_pool(&self) -> &PgPool {
        &self.write
    }

    /// Returns the read pool.
    pub fn read_pool(&self) -> &PgPool {
        self.read.as_ref().unwrap_or(&self.write)
    }

    /// Returns the transaction configuration.
    pub fn config(&self) -> &RlsConfig {
        &self.config
    }

    /// Checks that each endpoint can execute a query.
    pub async fn health_check(&self) -> Result<(), RlsError> {
        check_pool("write", &self.write).await?;
        if let Some(read) = &self.read {
            check_pool("read", read).await?;
        }
        Ok(())
    }

    /// Rejects endpoints whose current PostgreSQL role is superuser or has `BYPASSRLS`.
    ///
    /// Call at startup for both routed endpoints. Role grants and RLS policies
    /// for tables and any roles selected with `SET ROLE` require separate review.
    pub async fn verify_runtime_role(&self) -> Result<RuntimeRoleStatus, RlsError> {
        let write_role = verify_role(&self.write).await?;
        let read_role = match &self.read {
            Some(read) => verify_role(read).await?,
            None => write_role.clone(),
        };
        Ok(RuntimeRoleStatus {
            write_role,
            read_role,
        })
    }

    /// Opens a read-write tenant transaction on the write pool.
    pub async fn begin_tenant_write<T: TenantId + ?Sized>(
        &self,
        tenant: &T,
    ) -> Result<TenantTx<'static, DefaultScope, ReadWrite>, RlsError> {
        self.begin_tenant_with_scope(DefaultScope, tenant).await
    }

    /// Opens a read-only tenant transaction on the read pool.
    pub async fn begin_tenant_read<T: TenantId + ?Sized>(
        &self,
        tenant: &T,
    ) -> Result<TenantTx<'static, DefaultScope, ReadOnly>, RlsError> {
        self.begin_tenant_read_with_scope(DefaultScope, tenant)
            .await
    }

    /// Opens a read-write tenant guard with an application scope and the login role.
    pub async fn begin_tenant_with_scope<S: Scope, T: TenantId + ?Sized>(
        &self,
        scope: S,
        tenant: &T,
    ) -> Result<TenantTx<'static, S, ReadWrite>, RlsError> {
        let (inner, value) = self.begin_tenant::<ReadWrite, _>(tenant, None).await?;
        Ok(TenantTx::new(inner, scope, value, self.config.clone()))
    }

    /// Opens a read-only tenant guard with an application scope and the login role.
    pub async fn begin_tenant_read_with_scope<S: Scope, T: TenantId + ?Sized>(
        &self,
        scope: S,
        tenant: &T,
    ) -> Result<TenantTx<'static, S, ReadOnly>, RlsError> {
        let (inner, value) = self.begin_tenant::<ReadOnly, _>(tenant, None).await?;
        Ok(TenantTx::new(inner, scope, value, self.config.clone()))
    }

    /// Opens a read-write tenant transaction that selects the scope's role.
    pub async fn begin_role_write<S: RoleScope, T: TenantId + ?Sized>(
        &self,
        scope: S,
        tenant: &T,
    ) -> Result<TenantTx<'static, S, ReadWrite>, RlsError> {
        let (inner, value) = self
            .begin_tenant::<ReadWrite, _>(tenant, Some(scope.role_name()))
            .await?;
        Ok(TenantTx::new(inner, scope, value, self.config.clone()))
    }

    /// Opens a read-only tenant transaction that selects the scope's role.
    pub async fn begin_role_read<S: RoleScope, T: TenantId + ?Sized>(
        &self,
        scope: S,
        tenant: &T,
    ) -> Result<TenantTx<'static, S, ReadOnly>, RlsError> {
        let (inner, value) = self
            .begin_tenant::<ReadOnly, _>(tenant, Some(scope.role_name()))
            .await?;
        Ok(TenantTx::new(inner, scope, value, self.config.clone()))
    }

    /// Opens a read-write transaction with no tenant, using the login role.
    pub async fn begin_system_write(
        &self,
    ) -> Result<SystemTx<'static, DefaultScope, ReadWrite>, RlsError> {
        let inner = self.begin::<ReadWrite>(None, None).await?;
        Ok(SystemTx::new(inner, DefaultScope, self.config.clone()))
    }

    /// Opens a read-only transaction with no tenant, using the login role.
    pub async fn begin_system_read(
        &self,
    ) -> Result<SystemTx<'static, DefaultScope, ReadOnly>, RlsError> {
        let inner = self.begin::<ReadOnly>(None, None).await?;
        Ok(SystemTx::new(inner, DefaultScope, self.config.clone()))
    }

    /// Opens a read-write transaction with no tenant, selecting the scope's role.
    pub async fn begin_system_role_write<S: RoleScope>(
        &self,
        scope: S,
    ) -> Result<SystemTx<'static, S, ReadWrite>, RlsError> {
        let inner = self
            .begin::<ReadWrite>(Some(scope.role_name()), None)
            .await?;
        Ok(SystemTx::new(inner, scope, self.config.clone()))
    }

    /// Opens a read-only transaction with no tenant, selecting the scope's role.
    pub async fn begin_system_role_read<S: RoleScope>(
        &self,
        scope: S,
    ) -> Result<SystemTx<'static, S, ReadOnly>, RlsError> {
        let inner = self
            .begin::<ReadOnly>(Some(scope.role_name()), None)
            .await?;
        Ok(SystemTx::new(inner, scope, self.config.clone()))
    }

    async fn begin_tenant<M: TxMode, T: TenantId + ?Sized>(
        &self,
        tenant: &T,
        role: Option<&str>,
    ) -> Result<(Transaction<'static, Postgres>, String), RlsError> {
        let value = prologue::tenant_value(tenant)?;
        let inner = self.begin::<M>(role, Some(&value)).await?;
        Ok((inner, value))
    }

    #[cfg(feature = "testing")]
    pub(crate) async fn begin_probe_tenant<'c>(
        &self,
        connection: &'c mut sqlx::PgConnection,
        role: Option<&str>,
        tenant: &str,
    ) -> Result<TenantTx<'c, ProbeScope, ReadWrite>, RlsError> {
        use sqlx::Connection;

        let tenant = prologue::tenant_value(tenant)?;
        let scope = ProbeScope(role.map(str::to_owned));
        let inner = self
            .begin_bound(
                connection.begin_with(ReadWrite::BEGIN_SQL),
                scope.0.as_deref(),
                Some(&tenant),
            )
            .await?;
        Ok(TenantTx::new(inner, scope, tenant, self.config.clone()))
    }

    #[cfg(feature = "testing")]
    pub(crate) async fn begin_probe_system<'c>(
        &self,
        connection: &'c mut sqlx::PgConnection,
        role: Option<&str>,
    ) -> Result<SystemTx<'c, ProbeScope, ReadWrite>, RlsError> {
        use sqlx::Connection;

        let scope = ProbeScope(role.map(str::to_owned));
        let inner = self
            .begin_bound(
                connection.begin_with(ReadWrite::BEGIN_SQL),
                scope.0.as_deref(),
                None,
            )
            .await?;
        Ok(SystemTx::new(inner, scope, self.config.clone()))
    }

    #[cfg_attr(feature = "tracing", tracing::instrument(
        name = "oxirls.begin",
        skip_all,
        fields(read_only = M::IS_READ_ONLY, role_scoped = role.is_some(), tenant_scoped = tenant.is_some())
    ))]
    async fn begin<M: TxMode>(
        &self,
        role: Option<&str>,
        tenant: Option<&str>,
    ) -> Result<Transaction<'static, Postgres>, RlsError> {
        let pool = if M::IS_READ_ONLY {
            self.read_pool()
        } else {
            self.write_pool()
        };
        self.begin_bound(pool.begin_with(M::BEGIN_SQL), role, tenant)
            .await
    }

    async fn begin_bound<'c>(
        &self,
        begin: impl Future<Output = Result<Transaction<'c, Postgres>, sqlx::Error>>,
        role: Option<&str>,
        tenant: Option<&str>,
    ) -> Result<Transaction<'c, Postgres>, RlsError> {
        prologue::validate(&self.config, role)?;
        let mut inner = begin.await?;
        prologue::apply(&mut inner, &self.config, role, tenant).await?;
        Ok(inner)
    }
}

#[cfg(feature = "testing")]
pub(crate) struct ProbeScope(Option<String>);

#[cfg(feature = "testing")]
impl Scope for ProbeScope {}

async fn check_pool(name: &'static str, pool: &PgPool) -> Result<(), RlsError> {
    sqlx::query("SELECT 1")
        .persistent(false)
        .execute(pool)
        .await
        .map_err(|source| RlsError::HealthCheckFailed { pool: name, source })?;
    Ok(())
}

async fn verify_role(pool: &PgPool) -> Result<String, RlsError> {
    let (role, is_superuser, bypasses_rls): (String, bool, bool) = sqlx::query_as(concat!(
        "SELECT current_user::text, rolsuper, rolbypassrls ",
        "FROM pg_catalog.pg_roles WHERE rolname = current_user",
    ))
    .persistent(false)
    .fetch_one(pool)
    .await?;
    if is_superuser || bypasses_rls {
        return Err(RlsError::UnsafeRole {
            role,
            is_superuser,
            bypasses_rls,
        });
    }
    Ok(role)
}
