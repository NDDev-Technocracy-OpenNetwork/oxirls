//! Validated tenant values, scopes, and configuration shared by database drivers.

mod config;
mod error;
mod guc;
mod mode;
mod scope;
mod tenant;

pub use config::RlsConfig;
pub use error::ValidationError;
pub use guc::{ExtraSetting, GucName};
pub use mode::{ReadOnly, ReadWrite, TxMode};
pub use scope::{DefaultScope, RoleScope, Scope, validate_role_name};
pub use tenant::{TenantId, TenantKey};

pub(crate) use tenant::validate_tenant_value;

pub(crate) fn valid_identifier(identifier: &str) -> bool {
    if identifier.len() > 63 {
        return false;
    }
    let mut bytes = identifier.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z' | b'_'))
        && bytes.all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}
