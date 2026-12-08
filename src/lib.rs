//! Typed PostgreSQL transactions with transaction-local tenant and role settings.
//!
//! PostgreSQL enforces row security. These guards carry the selected scope and
//! transaction mode into the type signatures of application queries.

#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod core;
pub mod pg;

pub use core::{
    DefaultScope, ExtraSetting, GucName, ReadOnly, ReadWrite, RlsConfig, RoleScope, Scope,
    TenantId, TenantKey, TxMode, ValidationError, validate_role_name,
};
pub use pg::{RlsError, RlsPools, RuntimeRoleStatus, SystemTx, TenantTx};
