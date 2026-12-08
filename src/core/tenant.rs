use std::{
    borrow::Cow,
    num::{NonZeroI64, NonZeroU64},
};

use super::ValidationError;

/// Converts a tenant identity into a transaction-local PostgreSQL setting.
///
/// The returned string must be nonblank and NUL-free. A policy should interpret
/// it using the same encoding and type as the application that issued it.
pub trait TenantId {
    /// Returns the value to bind or a validation error.
    fn as_rls_value(&self) -> Result<Cow<'_, str>, ValidationError>;
}

#[cfg(feature = "uuid")]
impl TenantId for uuid::Uuid {
    fn as_rls_value(&self) -> Result<Cow<'_, str>, ValidationError> {
        if self.is_nil() {
            return Err(ValidationError::NilTenantId);
        }
        Ok(Cow::Owned(self.hyphenated().to_string()))
    }
}

impl TenantId for NonZeroI64 {
    fn as_rls_value(&self) -> Result<Cow<'_, str>, ValidationError> {
        Ok(Cow::Owned(self.to_string()))
    }
}

impl TenantId for NonZeroU64 {
    fn as_rls_value(&self) -> Result<Cow<'_, str>, ValidationError> {
        Ok(Cow::Owned(self.to_string()))
    }
}

impl TenantId for i64 {
    fn as_rls_value(&self) -> Result<Cow<'_, str>, ValidationError> {
        let id = NonZeroI64::new(*self).ok_or(ValidationError::ZeroTenantId)?;
        Ok(Cow::Owned(id.to_string()))
    }
}

impl TenantId for str {
    fn as_rls_value(&self) -> Result<Cow<'_, str>, ValidationError> {
        validate_tenant_value(self)?;
        Ok(Cow::Borrowed(self))
    }
}

impl TenantId for String {
    fn as_rls_value(&self) -> Result<Cow<'_, str>, ValidationError> {
        self.as_str().as_rls_value()
    }
}

/// A validated string tenant key with its original spelling preserved.
#[derive(Clone, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(try_from = "String"))]
pub struct TenantKey(String);

impl TenantKey {
    /// Stores a nonblank, NUL-free tenant key.
    pub fn new(key: impl Into<String>) -> Result<Self, ValidationError> {
        let key = key.into();
        validate_tenant_value(&key)?;
        Ok(Self(key))
    }

    /// Returns the validated key without formatting or trimming.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for TenantKey {
    type Error = ValidationError;

    fn try_from(key: String) -> Result<Self, Self::Error> {
        Self::new(key)
    }
}

impl std::fmt::Debug for TenantKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantKey").finish_non_exhaustive()
    }
}

impl TenantId for TenantKey {
    fn as_rls_value(&self) -> Result<Cow<'_, str>, ValidationError> {
        Ok(Cow::Borrowed(self.as_str()))
    }
}

pub(crate) fn validate_tenant_value(value: &str) -> Result<(), ValidationError> {
    if value.trim().is_empty() || value.contains('\0') {
        Err(ValidationError::InvalidTenantKey)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn rejects_unusable_tenants() {
        for invalid in ["", " \t\n", "\u{2003}", "a\0b"] {
            assert_eq!(
                TenantKey::new(invalid),
                Err(ValidationError::InvalidTenantKey)
            );
            assert_eq!(
                invalid.as_rls_value(),
                Err(ValidationError::InvalidTenantKey)
            );
        }
        assert_eq!(0_i64.as_rls_value(), Err(ValidationError::ZeroTenantId));
    }

    #[cfg(feature = "uuid")]
    #[test]
    fn uuid_uses_canonical_spelling_and_rejects_nil() {
        let id = uuid::Uuid::parse_str("A29A4EEA-A5BC-4D2F-A810-C1C719AAF74E").unwrap();
        assert_eq!(
            id.as_rls_value().unwrap(),
            "a29a4eea-a5bc-4d2f-a810-c1c719aaf74e"
        );
        assert_eq!(
            uuid::Uuid::nil().as_rls_value(),
            Err(ValidationError::NilTenantId)
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn deserialization_requires_a_valid_key() {
        use serde::{
            Deserialize,
            de::value::{Error, StrDeserializer},
        };

        let valid = TenantKey::deserialize(StrDeserializer::<Error>::new("north office")).unwrap();
        assert_eq!(valid.as_str(), "north office");
        assert!(TenantKey::deserialize(StrDeserializer::<Error>::new(" ")).is_err());
    }

    proptest! {
        #[test]
        fn valid_keys_keep_exact_bytes(key in any::<String>()) {
            match TenantKey::new(&key) {
                Ok(validated) => prop_assert_eq!(validated.as_rls_value().unwrap(), key),
                Err(error) => {
                    prop_assert_eq!(error, ValidationError::InvalidTenantKey);
                    prop_assert!(key.trim().is_empty() || key.contains('\0'));
                }
            }
        }

        #[test]
        fn nonzero_integers_round_trip(signed in any::<i64>(), unsigned in any::<u64>()) {
            if let Some(value) = NonZeroI64::new(signed) {
                prop_assert_eq!(value.as_rls_value().unwrap().parse::<i64>().unwrap(), signed);
            }
            if let Some(value) = NonZeroU64::new(unsigned) {
                prop_assert_eq!(value.as_rls_value().unwrap().parse::<u64>().unwrap(), unsigned);
            }
        }
    }
}
