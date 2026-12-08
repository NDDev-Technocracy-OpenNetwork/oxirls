use sqlx::PgConnection;

use crate::core::{RlsConfig, TenantId, validate_role_name, validate_tenant_value};

use super::RlsError;

const TENANT: &str = "SELECT set_config($1, $2, true)";
const ROLE_AND_TENANT: &str = "SELECT set_config('role', $1, true), set_config($2, $3, true)";
const SETTINGS: &str = "SELECT set_config(k, v, true)                         FROM unnest($1::text[], $2::text[]) AS t(k, v)";

pub(super) fn tenant_value(tenant: &(impl TenantId + ?Sized)) -> Result<String, RlsError> {
    let value = tenant.as_rls_value()?;
    validate_tenant_value(&value)?;
    Ok(value.into_owned())
}

pub(super) fn validate(config: &RlsConfig, role: Option<&str>) -> Result<(), RlsError> {
    config.validate()?;
    if let Some(role) = role {
        validate_role_name(role)?;
    }
    Ok(())
}

pub(super) async fn apply(
    connection: &mut PgConnection,
    config: &RlsConfig,
    role: Option<&str>,
    tenant: Option<&str>,
) -> Result<(), RlsError> {
    let tenant_name = config.tenant_guc().as_str();
    // An explicit empty value masks any session default for system guards.
    let tenant = tenant.unwrap_or_default();

    let query = if config.extra_settings().is_empty() {
        match role {
            None => sqlx::query(TENANT).bind(tenant_name).bind(tenant),
            Some(role) => sqlx::query(ROLE_AND_TENANT)
                .bind(role)
                .bind(tenant_name)
                .bind(tenant),
        }
    } else {
        let capacity = config.extra_settings().len() + 1 + usize::from(role.is_some());
        let mut names = Vec::with_capacity(capacity);
        let mut values = Vec::with_capacity(capacity);
        if let Some(role) = role {
            names.push("role");
            values.push(role);
        }
        names.push(tenant_name);
        values.push(tenant);
        for setting in config.extra_settings() {
            names.push(setting.name().as_str());
            values.push(setting.value());
        }
        sqlx::query(SETTINGS).bind(names).bind(values)
    };

    query.persistent(false).execute(connection).await?;
    Ok(())
}
