use std::{fmt, marker::PhantomData, sync::Arc};

use futures_util::{future::BoxFuture, stream::BoxStream};
use sqlx::{
    Acquire, Describe, Either, Execute, Executor, PgConnection, Postgres, SqlStr, Transaction,
    postgres::{PgQueryResult, PgRow, PgStatement, PgTypeInfo},
};

use crate::core::{RlsConfig, RoleScope, Scope, TenantId, TxMode};

use super::{RlsError, prologue};

type ResultStream<'e> = BoxStream<'e, Result<Either<PgQueryResult, PgRow>, sqlx::Error>>;

struct ScopedTx<'c, S, M> {
    inner: Transaction<'c, Postgres>,
    scope: Arc<S>,
    config: Arc<RlsConfig>,
    tenant_value: Option<Arc<str>>,
    restore: RestoreContext,
    mode: PhantomData<M>,
}

enum RestoreContext {
    Transaction,
    Savepoint,
    Switched {
        role: String,
        tenant: Option<Arc<str>>,
    },
}

impl<'c, S, M> ScopedTx<'c, S, M> {
    fn new(
        inner: Transaction<'c, Postgres>,
        scope: S,
        tenant_value: Option<Arc<str>>,
        config: Arc<RlsConfig>,
    ) -> Self {
        Self {
            inner,
            scope: Arc::new(scope),
            config,
            tenant_value,
            restore: RestoreContext::Transaction,
            mode: PhantomData,
        }
    }

    async fn savepoint(&mut self) -> Result<ScopedTx<'_, S, M>, sqlx::Error> {
        Ok(ScopedTx {
            inner: self.inner.begin().await?,
            scope: self.scope.clone(),
            config: self.config.clone(),
            tenant_value: self.tenant_value.clone(),
            restore: RestoreContext::Savepoint,
            mode: PhantomData,
        })
    }

    async fn switch_scope<S2: RoleScope>(
        mut self,
        scope: S2,
        tenant_value: Option<Arc<str>>,
    ) -> Result<ScopedTx<'c, S2, M>, RlsError> {
        let role = scope.role_name();
        prologue::validate(&self.config, Some(role))?;
        if matches!(self.restore, RestoreContext::Savepoint) {
            let role = sqlx::query_scalar("SELECT current_setting('role')")
                .persistent(false)
                .fetch_one(&mut *self.inner)
                .await?;
            self.restore = RestoreContext::Switched {
                role,
                tenant: self.tenant_value,
            };
        }
        prologue::apply(
            &mut self.inner,
            &self.config,
            Some(role),
            tenant_value.as_deref(),
        )
        .await?;
        Ok(ScopedTx {
            inner: self.inner,
            scope: Arc::new(scope),
            config: self.config,
            tenant_value,
            restore: self.restore,
            mode: PhantomData,
        })
    }

    async fn commit(mut self) -> Result<(), RlsError> {
        if let RestoreContext::Switched { role, tenant } = self.restore {
            // RELEASE SAVEPOINT retains SET LOCAL changes unless they are restored first.
            prologue::apply(
                &mut self.inner,
                &self.config,
                Some(&role),
                tenant.as_deref(),
            )
            .await?;
        }
        Ok(self.inner.commit().await?)
    }
}

/// A SQLx transaction bound to a validated tenant and application scope.
///
/// Use `&mut guard` as a SQLx executor. Write helpers can require `ReadWrite`,
/// while generic read helpers can accept any [`TxMode`].
///
/// A helper that requires a tenant guard cannot be called with any of these
/// unbound SQLx inputs.
///
/// ```compile_fail,E0308
/// # use oxirls::{DefaultScope, ReadWrite, TenantTx};
/// # fn write(_: &mut TenantTx<'_, DefaultScope, ReadWrite>) {}
/// fn wrong(pool: &sqlx::PgPool) { write(pool); }
/// ```
///
/// ```compile_fail,E0308
/// # use oxirls::{DefaultScope, ReadWrite, TenantTx};
/// # fn write(_: &mut TenantTx<'_, DefaultScope, ReadWrite>) {}
/// fn wrong(connection: &mut sqlx::PgConnection) { write(connection); }
/// ```
///
/// ```compile_fail,E0308
/// # use oxirls::{DefaultScope, ReadWrite, TenantTx};
/// # fn write(_: &mut TenantTx<'_, DefaultScope, ReadWrite>) {}
/// fn wrong(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) { write(tx); }
/// ```
///
/// A system guard also cannot be used where a tenant is required.
///
/// ```compile_fail,E0308
/// # use oxirls::{DefaultScope, ReadWrite, SystemTx, TenantTx};
/// # fn write(_: &mut TenantTx<'_, DefaultScope, ReadWrite>) {}
/// fn wrong(tx: &mut SystemTx<'_, DefaultScope, ReadWrite>) { write(tx); }
/// ```
///
/// Distinct scopes and transaction modes are checked independently.
///
/// ```compile_fail,E0308
/// # use oxirls::{ReadWrite, Scope, TenantTx};
/// # struct OrdersScope;
/// # impl Scope for OrdersScope {}
/// # struct BillingScope;
/// # impl Scope for BillingScope {}
/// # fn write(_: &mut TenantTx<'_, OrdersScope, ReadWrite>) {}
/// fn wrong(tx: &mut TenantTx<'_, BillingScope, ReadWrite>) { write(tx); }
/// ```
///
/// ```compile_fail,E0308
/// # use oxirls::{ReadOnly, ReadWrite, Scope, TenantTx};
/// # struct OrdersScope;
/// # impl Scope for OrdersScope {}
/// # fn write(_: &mut TenantTx<'_, OrdersScope, ReadWrite>) {}
/// fn wrong(tx: &mut TenantTx<'_, OrdersScope, ReadOnly>) { write(tx); }
/// ```
pub struct TenantTx<'c, S: Scope, M: TxMode> {
    tx: ScopedTx<'c, S, M>,
}

impl<'c, S: Scope, M: TxMode> TenantTx<'c, S, M> {
    pub(super) fn new(
        inner: Transaction<'c, Postgres>,
        scope: S,
        tenant_value: String,
        config: Arc<RlsConfig>,
    ) -> Self {
        Self {
            tx: ScopedTx::new(inner, scope, Some(tenant_value.into()), config),
        }
    }

    /// Returns the scope selected for this guard.
    pub fn scope(&self) -> &S {
        &self.tx.scope
    }

    /// Commits the transaction or releases its savepoint.
    ///
    /// Releasing a savepoint restores the outer role and tenant if switched.
    pub async fn commit(self) -> Result<(), RlsError> {
        self.tx.commit().await
    }

    /// Rolls back the transaction or reverts changes since its savepoint.
    pub async fn rollback(self) -> Result<(), RlsError> {
        Ok(self.tx.inner.rollback().await?)
    }

    /// Creates a savepoint that inherits the current tenant and role settings.
    pub async fn savepoint(&mut self) -> Result<TenantTx<'_, S, M>, RlsError> {
        Ok(TenantTx {
            tx: self.tx.savepoint().await?,
        })
    }

    /// Selects a new role and tenant within the same transaction.
    ///
    /// Audit callers for cross-tenant and cross-room access. A failed switch
    /// consumes and rolls back the guard. Roll back a switched savepoint to
    /// restore its outer context.
    #[cfg_attr(feature = "tracing", tracing::instrument(
        name = "oxirls.switch_scope", skip_all, fields(read_only = M::IS_READ_ONLY, tenant_scoped = true)
    ))]
    pub async fn switch_role_scope<S2: RoleScope, T: TenantId + ?Sized>(
        self,
        next_scope: S2,
        next_tenant: &T,
    ) -> Result<TenantTx<'c, S2, M>, RlsError> {
        let tenant = prologue::tenant_value(next_tenant)?;
        let tx = self
            .tx
            .switch_scope(next_scope, Some(tenant.into()))
            .await?;
        Ok(TenantTx { tx })
    }

    /// Selects a new role and tenant. See [`Self::switch_role_scope`].
    pub async fn switch_scope<S2: RoleScope, T: TenantId + ?Sized>(
        self,
        next_scope: S2,
        next_tenant: &T,
    ) -> Result<TenantTx<'c, S2, M>, RlsError> {
        self.switch_role_scope(next_scope, next_tenant).await
    }

    /// Returns the connection for audited low-level PostgreSQL APIs such as COPY.
    ///
    /// The caller must preserve the role, tenant settings, and transaction
    /// state. Use the guard directly for ordinary queries.
    pub fn as_raw_connection_mut(&mut self) -> &mut PgConnection {
        &mut self.tx.inner
    }
}

impl<S: Scope, M: TxMode> fmt::Debug for TenantTx<'_, S, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantTx").finish_non_exhaustive()
    }
}

/// An explicitly unscoped transaction that clears the tenant setting locally.
///
/// Use it for operations that have been reviewed to run without a tenant.
pub struct SystemTx<'c, S: Scope, M: TxMode> {
    tx: ScopedTx<'c, S, M>,
}

impl<'c, S: Scope, M: TxMode> SystemTx<'c, S, M> {
    pub(super) fn new(inner: Transaction<'c, Postgres>, scope: S, config: Arc<RlsConfig>) -> Self {
        Self {
            tx: ScopedTx::new(inner, scope, None, config),
        }
    }

    /// Returns the scope selected for this guard.
    pub fn scope(&self) -> &S {
        &self.tx.scope
    }

    /// Commits the transaction or releases its savepoint.
    ///
    /// Releasing a savepoint restores the outer role if switched.
    pub async fn commit(self) -> Result<(), RlsError> {
        self.tx.commit().await
    }

    /// Rolls back the transaction or reverts changes since its savepoint.
    pub async fn rollback(self) -> Result<(), RlsError> {
        Ok(self.tx.inner.rollback().await?)
    }

    /// Creates a savepoint with the same role and no tenant.
    pub async fn savepoint(&mut self) -> Result<SystemTx<'_, S, M>, RlsError> {
        Ok(SystemTx {
            tx: self.tx.savepoint().await?,
        })
    }

    /// Selects a new role in the same transaction while keeping it unscoped.
    ///
    /// Audit callers for cross-room access. A failed switch consumes and rolls
    /// back the guard. Roll back a switched savepoint to restore the outer role.
    #[cfg_attr(feature = "tracing", tracing::instrument(
        name = "oxirls.switch_scope", skip_all, fields(read_only = M::IS_READ_ONLY, tenant_scoped = false)
    ))]
    pub async fn switch_scope<S2: RoleScope>(
        self,
        next_scope: S2,
    ) -> Result<SystemTx<'c, S2, M>, RlsError> {
        Ok(SystemTx {
            tx: self.tx.switch_scope(next_scope, None).await?,
        })
    }

    /// Returns the connection for audited low-level PostgreSQL APIs.
    ///
    /// The caller must preserve the role, tenant settings, and transaction state.
    pub fn as_raw_connection_mut(&mut self) -> &mut PgConnection {
        &mut self.tx.inner
    }
}

impl<S: Scope, M: TxMode> fmt::Debug for SystemTx<'_, S, M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemTx").finish_non_exhaustive()
    }
}

macro_rules! impl_executor {
    ($guard:ident) => {
        impl<'c, S: Scope, M: TxMode> Executor<'c> for &'c mut $guard<'_, S, M> {
            type Database = Postgres;

            fn fetch_many<'e, 'q: 'e, E>(self, query: E) -> ResultStream<'e>
            where
                'c: 'e,
                E: 'q + Execute<'q, Postgres>,
            {
                (&mut *self.tx.inner).fetch_many(query)
            }

            fn fetch_optional<'e, 'q: 'e, E>(
                self,
                query: E,
            ) -> BoxFuture<'e, Result<Option<PgRow>, sqlx::Error>>
            where
                'c: 'e,
                E: 'q + Execute<'q, Postgres>,
            {
                (&mut *self.tx.inner).fetch_optional(query)
            }

            fn prepare_with<'e>(
                self,
                sql: SqlStr,
                parameters: &'e [PgTypeInfo],
            ) -> BoxFuture<'e, Result<PgStatement, sqlx::Error>>
            where
                'c: 'e,
            {
                (&mut *self.tx.inner).prepare_with(sql, parameters)
            }

            fn describe<'e>(
                self,
                sql: SqlStr,
            ) -> BoxFuture<'e, Result<Describe<Postgres>, sqlx::Error>>
            where
                'c: 'e,
            {
                (&mut *self.tx.inner).describe(sql)
            }
        }
    };
}

impl_executor!(TenantTx);
impl_executor!(SystemTx);
