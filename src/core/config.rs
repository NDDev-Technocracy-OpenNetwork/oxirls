use std::collections::HashSet;

use super::{ExtraSetting, GucName, ValidationError};

/// Settings applied transaction-locally before issuing application queries.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub struct RlsConfig {
    tenant_guc: GucName,
    extra_settings: Vec<ExtraSetting>,
}

impl Default for RlsConfig {
    fn default() -> Self {
        Self {
            tenant_guc: GucName::DEFAULT_TENANT,
            extra_settings: Vec::new(),
        }
    }
}

impl RlsConfig {
    /// Uses `app.tenant_id` and no additional settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the setting that carries the validated tenant identity.
    pub fn with_tenant_guc(mut self, name: GucName) -> Self {
        self.tenant_guc = name;
        self
    }

    /// Adds a transaction-local setting. Names must be unique across the configuration.
    pub fn with_extra_setting(mut self, setting: ExtraSetting) -> Self {
        self.extra_settings.push(setting);
        self
    }

    /// Returns the name that carries the current tenant identity.
    pub fn tenant_guc(&self) -> &GucName {
        &self.tenant_guc
    }

    /// Returns the extra settings in configuration order.
    pub fn extra_settings(&self) -> &[ExtraSetting] {
        &self.extra_settings
    }

    /// Rejects duplicate names, including attempts to override the tenant value.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.extra_settings.is_empty() {
            return Ok(());
        }

        let mut names = HashSet::with_capacity(self.extra_settings.len() + 1);
        names.insert(&self.tenant_guc);
        if self
            .extra_settings
            .iter()
            .all(|setting| names.insert(setting.name()))
        {
            Ok(())
        } else {
            Err(ValidationError::DuplicateSetting)
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn rejects_repeated_extra_settings() {
        let name = GucName::from_static("app.region").unwrap();
        let setting = ExtraSetting::new(name, "west").unwrap();
        let config = RlsConfig::new().with_extra_setting(setting.clone());
        assert_eq!(config.validate(), Ok(()));
        assert_eq!(
            config.with_extra_setting(setting).validate(),
            Err(ValidationError::DuplicateSetting)
        );
    }

    proptest! {
        #[test]
        fn refuses_to_override_configured_tenant(key in "[a-z_][a-z0-9_]{0,62}") {
            let name = GucName::new(format!("tenant.{key}")).unwrap();
            let config = RlsConfig::new()
                .with_extra_setting(ExtraSetting::new(name.clone(), "other").unwrap())
                .with_tenant_guc(name);
            prop_assert_eq!(config.validate(), Err(ValidationError::DuplicateSetting));
        }
    }
}
