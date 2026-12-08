use std::borrow::Cow;

use super::{ValidationError, valid_identifier};

/// A custom PostgreSQL configuration parameter, such as `app.tenant_id`.
///
/// Both segments must be 1 to 63 bytes long. They start with a lowercase ASCII
/// letter or underscore and can also contain ASCII digits after the first byte.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(try_from = "String"))]
pub struct GucName(Cow<'static, str>);

impl GucName {
    /// The tenant setting used by default.
    pub const DEFAULT_TENANT: Self = Self(Cow::Borrowed("app.tenant_id"));

    /// Validates and stores a custom configuration name.
    pub fn new(name: impl Into<String>) -> Result<Self, ValidationError> {
        let name = name.into();
        validate_guc_name(&name)?;
        Ok(Self(Cow::Owned(name)))
    }

    /// Validates a static name without allocating.
    pub fn from_static(name: &'static str) -> Result<Self, ValidationError> {
        validate_guc_name(name)?;
        Ok(Self(Cow::Borrowed(name)))
    }

    /// Returns the name passed to PostgreSQL.
    pub fn as_str(&self) -> &str {
        self.0.as_ref()
    }
}

impl TryFrom<String> for GucName {
    type Error = ValidationError;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        Self::new(name)
    }
}

fn validate_guc_name(name: &str) -> Result<(), ValidationError> {
    if name
        .split_once('.')
        .is_some_and(|(prefix, key)| valid_identifier(prefix) && valid_identifier(key))
    {
        Ok(())
    } else {
        Err(ValidationError::InvalidGucName)
    }
}

/// One additional setting applied for the duration of a transaction.
#[derive(Clone, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "serde", serde(try_from = "UncheckedExtraSetting"))]
pub struct ExtraSetting {
    name: GucName,
    value: String,
}

impl ExtraSetting {
    /// Validates a setting value and pairs it with its validated name.
    pub fn new(name: GucName, value: impl Into<String>) -> Result<Self, ValidationError> {
        let value = value.into();
        if value.contains('\0') {
            return Err(ValidationError::InvalidSettingValue);
        }
        Ok(Self { name, value })
    }

    /// Returns the configuration name.
    pub fn name(&self) -> &GucName {
        &self.name
    }

    /// Returns the value passed to PostgreSQL.
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl std::fmt::Debug for ExtraSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtraSetting")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
struct UncheckedExtraSetting {
    name: GucName,
    value: String,
}

#[cfg(feature = "serde")]
impl TryFrom<UncheckedExtraSetting> for ExtraSetting {
    type Error = ValidationError;

    fn try_from(setting: UncheckedExtraSetting) -> Result<Self, Self::Error> {
        Self::new(setting.name, setting.value)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn rejects_invalid_guc_names_and_nul_values() {
        for name in [
            "role",
            "session_authorization",
            "",
            ".name",
            "app.",
            "app.foo.bar",
            "app.1foo",
            "App.name",
            "app.bad-name",
            "app. name",
            "app.\"key\"",
            "app.'key'",
            "app.n\0ame",
        ] {
            assert_eq!(GucName::new(name), Err(ValidationError::InvalidGucName));
        }
        assert_eq!(GucName::DEFAULT_TENANT.as_str(), "app.tenant_id");
        assert_eq!(
            ExtraSetting::new(GucName::DEFAULT_TENANT, "a\0b"),
            Err(ValidationError::InvalidSettingValue)
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn deserialization_requires_a_valid_name() {
        use serde::{
            Deserialize,
            de::value::{Error, StrDeserializer},
        };

        let valid = GucName::deserialize(StrDeserializer::<Error>::new("app.workspace")).unwrap();
        assert_eq!(valid.as_str(), "app.workspace");
        assert!(GucName::deserialize(StrDeserializer::<Error>::new("role")).is_err());
    }

    proptest! {
        #[test]
        fn accepts_exactly_two_valid_segments(
            prefix in "[a-z_][a-z0-9_]{0,62}",
            key in "[a-z_][a-z0-9_]{0,62}",
        ) {
            let name = format!("{prefix}.{key}");
            let validated = GucName::new(&name).unwrap();
            prop_assert_eq!(validated.as_str(), name.as_str());
            let third_segment = format!("{name}.{key}");
            let long_prefix = format!("{:0<64}.{key}", "a");
            let long_key = format!("{prefix}.{:0<64}", "a");
            prop_assert!(GucName::new(third_segment).is_err());
            prop_assert!(GucName::new(long_prefix).is_err());
            prop_assert!(GucName::new(long_key).is_err());
        }
    }
}
