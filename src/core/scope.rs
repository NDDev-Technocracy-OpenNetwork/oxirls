use super::{ValidationError, valid_identifier};

/// Marker identifying the application scope a transaction serves.
pub trait Scope: Send + Sync + 'static {}

/// Single-role scope for applications that query as the pool login role.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DefaultScope;

impl Scope for DefaultScope {}

/// Scope that selects a PostgreSQL role at the start of a transaction.
pub trait RoleScope: Scope {
    /// Returns the role to select. It must pass [`validate_role_name`].
    fn role_name(&self) -> &str;
}

/// Validates an unquoted lowercase PostgreSQL role name of at most 63 bytes.
///
/// PostgreSQL treats `none` as a request to reset the active role.
pub fn validate_role_name(role: &str) -> Result<(), ValidationError> {
    if valid_identifier(role) && role != "none" {
        Ok(())
    } else {
        Err(ValidationError::InvalidRoleName)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn rejects_invalid_roles() {
        for role in [
            "", "none", "NONE", "1reader", "a.b", "a\0b", "'a'", "\"a\"", "a b",
        ] {
            assert_eq!(
                validate_role_name(role),
                Err(ValidationError::InvalidRoleName)
            );
        }
    }

    proptest! {
        #[test]
        fn checks_role_identifier_length(role in "[a-z_][a-z0-9_]{0,62}") {
            prop_assume!(role != "none");
            prop_assert_eq!(validate_role_name(&role), Ok(()));
            let too_long = format!("{role:0<64}");
            prop_assert!(validate_role_name(&too_long).is_err());
        }
    }
}
