use thiserror::Error;

/// Invalid tenant identity or transaction configuration.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
#[non_exhaustive]
pub enum ValidationError {
    /// A custom configuration name must have exactly two valid identifier segments.
    #[error("invalid custom PostgreSQL configuration name")]
    InvalidGucName,
    /// A configuration value contained a NUL byte.
    #[error("PostgreSQL configuration values must be NUL-free")]
    InvalidSettingValue,
    /// An extra setting repeated the tenant setting or another extra setting.
    #[error("transaction configuration contains a duplicate setting name")]
    DuplicateSetting,
    /// A role name was invalid or denotes PostgreSQL's role reset value.
    #[error("invalid PostgreSQL role name")]
    InvalidRoleName,
    /// The nil UUID is reserved and cannot identify a tenant.
    #[error("nil UUID cannot identify a tenant")]
    NilTenantId,
    /// The numeric tenant ID was zero.
    #[error("zero cannot identify a tenant")]
    ZeroTenantId,
    /// A tenant key was empty, whitespace-only, or contained a NUL byte.
    #[error("tenant keys must be non-blank and NUL-free")]
    InvalidTenantKey,
}
