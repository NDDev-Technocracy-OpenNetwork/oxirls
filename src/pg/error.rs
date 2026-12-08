use sqlx::postgres::PgDatabaseError;
use thiserror::Error;

use crate::core::ValidationError;

/// Failure to create or operate on a PostgreSQL transaction guard.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RlsError {
    /// Invalid tenant identity, role name, or configuration.
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// SQLx returned an error.
    #[error(transparent)]
    Sqlx(#[from] sqlx::Error),
    /// The connected runtime role can bypass PostgreSQL row security.
    #[error(
        "role {role} can bypass row security (superuser: {is_superuser}, bypass RLS: {bypasses_rls})"
    )]
    UnsafeRole {
        /// Name returned by PostgreSQL.
        role: String,
        /// PostgreSQL reported `rolsuper`.
        is_superuser: bool,
        /// PostgreSQL reported `rolbypassrls`.
        bypasses_rls: bool,
    },
    /// A catalog audit rejected its configuration or found violations.
    #[cfg(feature = "audit")]
    #[error(transparent)]
    CatalogAudit(#[from] crate::audit::catalog::CatalogAuditError),
    /// A plan audit rejected its input or found violations.
    #[cfg(feature = "audit")]
    #[error(transparent)]
    PlanAudit(#[from] crate::audit::explain::PlanAuditError),
    /// A live isolation or pool hygiene assertion failed.
    #[cfg(feature = "testing")]
    #[error(transparent)]
    Isolation(#[from] crate::testing::IsolationError),
    /// A pool could not complete its health check.
    #[error("{pool} pool health check failed")]
    HealthCheckFailed {
        /// The pool checked, either `read` or `write`.
        pool: &'static str,
        /// The error returned while checking the connection.
        #[source]
        source: sqlx::Error,
    },
}

impl RlsError {
    /// Returns the PostgreSQL SQLSTATE, when the server supplied one.
    pub fn sqlstate(&self) -> Option<&str> {
        let error = match self {
            Self::Sqlx(error) | Self::HealthCheckFailed { source: error, .. } => error,
            _ => return None,
        };
        error
            .as_database_error()?
            .try_downcast_ref::<PgDatabaseError>()
            .map(PgDatabaseError::code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_without_a_postgres_diagnostic_have_no_sqlstate() {
        assert_eq!(
            RlsError::from(ValidationError::InvalidRoleName).sqlstate(),
            None
        );
        assert_eq!(RlsError::from(sqlx::Error::PoolClosed).sqlstate(), None);
        assert_eq!(
            RlsError::HealthCheckFailed {
                pool: "read",
                source: sqlx::Error::PoolTimedOut
            }
            .sqlstate(),
            None
        );
    }
}
