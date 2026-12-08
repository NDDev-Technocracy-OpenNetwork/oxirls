//! Integration tests against a dedicated PostgreSQL service.

mod common;

use std::borrow::Cow;

use common::{Fixture, TestResult, with_fixture};

use oxirls::{
    ExtraSetting, GucName, RlsConfig, RlsError, RlsPools, RoleScope, Scope, TenantId, TenantKey,
    ValidationError,
};
use sqlx::{PgPool, postgres::PgPoolOptions};
const TENANT_A: i64 = 11;
const TENANT_B: i64 = 22;

struct Orders(String);
struct Billing(String);
struct TestRole(String);

impl Scope for Orders {}
impl Scope for Billing {}
impl Scope for TestRole {}

impl RoleScope for Orders {
    fn role_name(&self) -> &str {
        &self.0
    }
}

impl RoleScope for Billing {
    fn role_name(&self) -> &str {
        &self.0
    }
}

impl RoleScope for TestRole {
    fn role_name(&self) -> &str {
        &self.0
    }
}

impl Fixture {
    fn orders(&self) -> Orders {
        Orders(self.orders.clone())
    }

    fn billing(&self) -> Billing {
        Billing(self.billing.clone())
    }
}

fn state(error: impl Into<RlsError>, code: &str) {
    let error = error.into();
    assert_eq!(error.sqlstate(), Some(code), "{error:?}");
}

async fn context<'e>(
    executor: impl sqlx::PgExecutor<'e>,
) -> TestResult<(i32, String, String, Option<String>)> {
    Ok(sqlx::query_as(
        "SELECT pg_backend_pid(), current_user::text, current_setting('role'),          NULLIF(current_setting('app.tenant_id', true), '')",
    )
    .persistent(false)
    .fetch_one(executor)
    .await?)
}

async fn assert_clean(pool: &PgPool, login: &str, pid: i32) -> TestResult {
    assert_eq!(
        context(pool).await?,
        (pid, login.into(), "none".into(), None)
    );
    Ok(())
}

async fn only_tenant_rows<'e>(executor: impl sqlx::PgExecutor<'e>) -> TestResult<Vec<i64>> {
    Ok(
        sqlx::query_scalar("SELECT DISTINCT tenant FROM public.entries ORDER BY tenant")
            .fetch_all(executor)
            .await?,
    )
}

async fn single_role(fixture: &Fixture) -> TestResult {
    let pool = fixture.pool(&fixture.single, 1).await?;
    let pools = RlsPools::new(pool);
    let mut a = pools.begin_tenant_write(&TENANT_A).await?;
    let pid = context(&mut a).await?.0;
    assert_eq!(only_tenant_rows(&mut a).await?, [TENANT_A]);
    struct CheckedRow {
        answer: i32,
    }
    let check = sqlx::query_scalar!("SELECT 42 AS \"answer!\"")
        .fetch_one(&mut a)
        .await?;
    let row = sqlx::query!("SELECT 42 AS \"answer!\"")
        .fetch_one(&mut a)
        .await?;
    let mapped = sqlx::query_as!(CheckedRow, "SELECT 42 AS \"answer!\"")
        .fetch_one(&mut a)
        .await?;
    assert_eq!((check, row.answer, mapped.answer), (42, 42, 42));

    sqlx::query("INSERT INTO public.entries VALUES (101, $1, 'new')")
        .bind(TENANT_A)
        .execute(&mut a)
        .await?;
    assert_eq!(
        sqlx::query("UPDATE public.entries SET note = 'changed' WHERE id = 101 OR tenant = $1")
            .bind(TENANT_B)
            .execute(&mut a)
            .await?
            .rows_affected(),
        1
    );
    assert_eq!(
        sqlx::query("DELETE FROM public.entries WHERE id = 101 OR tenant = $1")
            .bind(TENANT_B)
            .execute(&mut a)
            .await?
            .rows_affected(),
        1
    );
    for statement in [
        "INSERT INTO public.entries VALUES (102, 22, 'forbidden')",
        "UPDATE public.entries SET tenant = 22 WHERE tenant = 11",
    ] {
        let mut savepoint = a.savepoint().await?;
        state(
            sqlx::query(statement)
                .execute(&mut savepoint)
                .await
                .unwrap_err(),
            "42501",
        );
        savepoint.rollback().await?;
    }
    a.commit().await?;
    assert_clean(pools.write_pool(), &fixture.single, pid).await?;

    let mut b = pools.begin_tenant_read(&TENANT_B).await?;
    assert_eq!(only_tenant_rows(&mut b).await?, [TENANT_B]);
    let (note,): (String,) = sqlx::query_as("SELECT note FROM public.entries WHERE tenant = 22")
        .fetch_one(&mut b)
        .await?;
    assert_eq!(note, "tenant b");
    b.rollback().await?;
    assert_clean(pools.read_pool(), &fixture.single, pid).await?;

    sqlx::query("SELECT set_config('app.tenant_id', '22', false)")
        .execute(pools.write_pool())
        .await?;
    let mut system = pools.begin_system_read().await?;
    assert!(only_tenant_rows(&mut system).await?.is_empty());
    system.commit().await?;
    assert_eq!(context(pools.write_pool()).await?.3.as_deref(), Some("22"));

    let mut system = pools.begin_system_write().await?;
    assert!(only_tenant_rows(&mut system).await?.is_empty());
    system.rollback().await?;
    sqlx::query("RESET app.tenant_id")
        .execute(pools.write_pool())
        .await?;
    assert_clean(pools.write_pool(), &fixture.single, pid).await?;
    Ok(())
}

async fn room_roles_and_savepoints(fixture: &Fixture) -> TestResult {
    let pools = RlsPools::new(fixture.pool(&fixture.login, 1).await?);
    let mut orders = pools.begin_role_write(fixture.orders(), &TENANT_A).await?;
    let pid = context(&mut orders).await?.0;
    let outer = (
        pid,
        fixture.orders.clone(),
        fixture.orders.clone(),
        Some("11".into()),
    );

    assert_eq!(context(&mut orders).await?, outer);
    let tenants: Vec<i64> = sqlx::query_scalar("SELECT tenant FROM orders.entries ORDER BY tenant")
        .fetch_all(&mut orders)
        .await?;
    assert_eq!(tenants, [TENANT_A]);

    for query in [
        "SELECT * FROM billing.entries",
        "INSERT INTO orders.entries VALUES (102, 22, 'forbidden')",
        "UPDATE orders.entries SET tenant = 22 WHERE tenant = 11",
    ] {
        let mut savepoint = orders.savepoint().await?;
        state(
            sqlx::query(query)
                .execute(&mut savepoint)
                .await
                .unwrap_err(),
            "42501",
        );
        savepoint.rollback().await?;
        assert_eq!(context(&mut orders).await?, outer);
    }

    let changed = orders
        .savepoint()
        .await?
        .switch_scope(fixture.billing(), &TENANT_B)
        .await?;
    let mut nested = changed;
    assert_eq!(
        context(&mut nested).await?,
        (
            pid,
            fixture.billing.clone(),
            fixture.billing.clone(),
            Some("22".into())
        )
    );
    let mut deeper = nested.savepoint().await?;
    assert_eq!(context(&mut deeper).await?.3.as_deref(), Some("22"));
    deeper.rollback().await?;
    nested.rollback().await?;
    assert_eq!(context(&mut orders).await?, outer);

    let mut billing = orders
        .savepoint()
        .await?
        .switch_scope(fixture.billing(), &TENANT_B)
        .await?;
    sqlx::query("INSERT INTO billing.entries VALUES (103, 22, 'saved')")
        .execute(&mut billing)
        .await?;
    billing.commit().await?;
    assert_eq!(context(&mut orders).await?, outer);
    orders.commit().await?;
    assert_clean(pools.write_pool(), &fixture.login, pid).await?;

    let mut billing = pools.begin_role_read(fixture.billing(), &TENANT_B).await?;
    let note: String = sqlx::query_scalar("SELECT note FROM billing.entries WHERE id = 103")
        .fetch_one(&mut billing)
        .await?;
    assert_eq!(note, "saved");
    billing.rollback().await?;
    assert_clean(pools.read_pool(), &fixture.login, pid).await?;

    let mut default = pools.begin_tenant_write(&TENANT_A).await?;
    let default_context = (
        pid,
        fixture.login.clone(),
        "none".into(),
        Some(TENANT_A.to_string()),
    );
    assert_eq!(context(&mut default).await?, default_context);
    let mut switched = default
        .savepoint()
        .await?
        .switch_scope(fixture.billing(), &TENANT_B)
        .await?;
    assert_eq!(
        context(&mut switched).await?,
        (
            pid,
            fixture.billing.clone(),
            fixture.billing.clone(),
            Some(TENANT_B.to_string()),
        ),
    );
    switched.commit().await?;
    assert_eq!(context(&mut default).await?, default_context);
    default.rollback().await?;

    let mut system = pools.begin_system_role_write(fixture.orders()).await?;
    assert_eq!(context(&mut system).await?.3, None);
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM orders.entries")
        .fetch_one(&mut system)
        .await?;
    assert_eq!(count, 0);
    let mut savepoint = system.savepoint().await?;
    state(
        sqlx::query("INSERT INTO orders.entries VALUES (103, 11, 'missing tenant')")
            .execute(&mut savepoint)
            .await
            .unwrap_err(),
        "42501",
    );
    savepoint.rollback().await?;
    let mut billing = system
        .savepoint()
        .await?
        .switch_scope(fixture.billing())
        .await?;
    assert_eq!(context(&mut billing).await?.1, fixture.billing);
    billing.commit().await?;
    assert_eq!(context(&mut system).await?.1, fixture.orders);
    system.rollback().await?;
    assert_clean(pools.write_pool(), &fixture.login, pid).await?;
    Ok(())
}

async fn denied_roles_and_atomic_settings(fixture: &Fixture) -> TestResult {
    let pool = fixture.pool(&fixture.login, 1).await?;
    let pid = context(&pool).await?.0;
    let custom_name = GucName::from_static("test.account")?;
    let config = RlsConfig::new()
        .with_tenant_guc(custom_name)
        .with_extra_setting(ExtraSetting::new(
            GucName::from_static("test.region")?,
            "north",
        )?)
        .with_extra_setting(ExtraSetting::new(
            GucName::from_static("test.note")?,
            "quote ' test",
        )?);
    let pools = RlsPools::new(pool).with_config(config);

    let mut good = pools.begin_role_write(fixture.orders(), &TENANT_A).await?;
    let settings: (String, String, String) = sqlx::query_as(
        "SELECT current_setting('test.account'), current_setting('test.region'), current_setting('test.note')",
    )
    .fetch_one(&mut good)
    .await?;
    assert_eq!(
        settings,
        ("11".into(), "north".into(), "quote ' test".into())
    );
    good.commit().await?;
    assert_clean(pools.write_pool(), &fixture.login, pid).await?;
    assert_no_extra_settings(pools.write_pool()).await?;

    let missing = TestRole(format!("{}_absent", fixture.database));
    state(
        pools
            .begin_role_write(missing, &TENANT_A)
            .await
            .unwrap_err(),
        "22023",
    );
    assert_clean(pools.write_pool(), &fixture.login, pid).await?;
    assert_no_extra_settings(pools.write_pool()).await?;

    // Observe PostgreSQL's aborted state before the guard would roll the transaction back.
    let mut sqlx_tx = pools.write_pool().begin().await?;
    state(
        sqlx::query("SELECT set_config(k, v, true) FROM unnest($1::text[], $2::text[]) AS t(k, v)")
            .bind(["test.account", "role", "test.region"])
            .bind(["11", "nonexistent_fixture_role", "north"])
            .execute(&mut *sqlx_tx)
            .await
            .unwrap_err(),
        "22023",
    );
    state(
        sqlx::query("SELECT 1")
            .execute(&mut *sqlx_tx)
            .await
            .unwrap_err(),
        "25P02",
    );
    sqlx_tx.rollback().await?;
    assert_clean(pools.write_pool(), &fixture.login, pid).await?;
    assert_no_extra_settings(pools.write_pool()).await?;

    let blocked = RlsPools::new(fixture.pool(&fixture.blocked, 1).await?);
    state(
        blocked
            .begin_role_write(fixture.orders(), &TENANT_A)
            .await
            .unwrap_err(),
        "42501",
    );
    Ok(())
}

async fn assert_no_extra_settings(pool: &PgPool) -> TestResult {
    let cleared: bool = sqlx::query_scalar(
        "SELECT coalesce(current_setting('test.account', true), '') = ''          AND coalesce(current_setting('test.region', true), '') = ''          AND coalesce(current_setting('test.note', true), '') = ''",
    )
    .fetch_one(pool)
    .await?;
    assert!(cleared);
    Ok(())
}

async fn read_routing_and_runtime_role(fixture: &Fixture) -> TestResult {
    let write = fixture.pool(&fixture.single, 1).await?;
    let read = fixture.pool(&fixture.reader, 1).await?;
    let pools = RlsPools::new(write.clone()).with_read_pool(read);
    pools.health_check().await?;
    let status = pools.verify_runtime_role().await?;
    assert_eq!(status.write_role, fixture.single);
    assert_eq!(status.read_role, fixture.reader);

    let mut tx = pools.begin_tenant_read(&TENANT_A).await?;
    assert_eq!(context(&mut tx).await?.1, fixture.reader);
    for query in [
        "INSERT INTO public.entries VALUES (104, 11, 'read only')",
        "UPDATE public.entries SET note = 'read only' WHERE id = 1",
        "DELETE FROM public.entries WHERE id = 1",
    ] {
        let mut savepoint = tx.savepoint().await?;
        state(
            sqlx::query(query)
                .execute(&mut savepoint)
                .await
                .unwrap_err(),
            "25006",
        );
        savepoint.rollback().await?;
    }
    tx.rollback().await?;

    let superuser = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(fixture.admin.clone().database(&fixture.database))
        .await?;
    assert!(matches!(
        RlsPools::new(superuser).verify_runtime_role().await,
        Err(RlsError::UnsafeRole {
            is_superuser: true,
            ..
        })
    ));

    let bypass = fixture.pool(&fixture.bypass, 1).await?;
    assert!(matches!(
        RlsPools::new(write)
            .with_read_pool(bypass)
            .verify_runtime_role()
            .await,
        Err(RlsError::UnsafeRole {
            is_superuser: false,
            bypasses_rls: true,
            ..
        })
    ));
    Ok(())
}

async fn session_role_and_concurrency(fixture: &Fixture) -> TestResult {
    let pools = RlsPools::new(fixture.pool(&fixture.login, 2).await?);
    let (orders, billing) = tokio::try_join!(
        pools.begin_role_write(fixture.orders(), &TENANT_A),
        pools.begin_role_write(fixture.billing(), &TENANT_B),
    )?;
    let (mut orders, mut billing) = (orders, billing);
    let (a, b) = tokio::try_join!(context(&mut orders), context(&mut billing))?;
    assert_ne!(a.0, b.0);
    assert_eq!((&a.1, a.3.as_deref()), (&fixture.orders, Some("11")));
    assert_eq!((&b.1, b.3.as_deref()), (&fixture.billing, Some("22")));

    for use_set_config in [true, false] {
        let mut savepoint = orders.savepoint().await?;
        state(
            sqlx::query("SELECT public.fixture_set_role($1, $2)")
                .bind(use_set_config)
                .bind(&fixture.billing)
                .execute(&mut savepoint)
                .await
                .unwrap_err(),
            "42501",
        );
        savepoint.rollback().await?;
    }

    let mut savepoint = orders.savepoint().await?;
    sqlx::query("RESET ROLE").execute(&mut savepoint).await?;
    assert_eq!(context(&mut savepoint).await?.1, fixture.login);
    state(
        sqlx::query("SELECT * FROM orders.entries")
            .execute(&mut savepoint)
            .await
            .unwrap_err(),
        "42501",
    );
    savepoint.rollback().await?;
    assert_eq!(context(&mut orders).await?, a);
    assert_eq!(context(&mut billing).await?, b);
    tokio::try_join!(orders.commit(), billing.commit())?;

    let mut first = pools.write_pool().acquire().await?;
    let mut second = pools.write_pool().acquire().await?;
    let (first_context, second_context) =
        tokio::try_join!(context(&mut *first), context(&mut *second))?;
    let mut reused = [first_context.0, second_context.0];
    let mut original = [a.0, b.0];
    reused.sort_unstable();
    original.sort_unstable();
    assert_eq!(reused, original);
    for (_, role, current_role, tenant) in [first_context, second_context] {
        assert_eq!(
            (role, current_role, tenant),
            (fixture.login.clone(), "none".into(), None)
        );
    }
    Ok(())
}

struct InvalidTenant;

impl TenantId for InvalidTenant {
    fn as_rls_value(&self) -> Result<Cow<'_, str>, ValidationError> {
        Ok(Cow::Borrowed("bad\0id"))
    }
}

#[tokio::test]
async fn validation_runs_before_pool_acquisition() -> TestResult {
    let pool = PgPoolOptions::new().connect_lazy("postgres://fixture@127.0.0.1/fixture")?;
    pool.close().await;
    let pools = RlsPools::new(pool);
    assert!(matches!(
        pools.begin_tenant_write(&TENANT_A).await,
        Err(RlsError::Sqlx(sqlx::Error::PoolClosed))
    ));
    for key in ["", " \t"] {
        assert_eq!(TenantKey::new(key), Err(ValidationError::InvalidTenantKey));
        assert!(matches!(
            pools.begin_tenant_write(key).await,
            Err(RlsError::Validation(ValidationError::InvalidTenantKey))
        ));
    }
    assert!(matches!(
        pools.begin_tenant_read(&InvalidTenant).await,
        Err(RlsError::Validation(ValidationError::InvalidTenantKey))
    ));
    #[cfg(feature = "uuid")]
    assert!(matches!(
        pools.begin_tenant_read(&uuid::Uuid::nil()).await,
        Err(RlsError::Validation(ValidationError::NilTenantId))
    ));
    assert!(matches!(
        pools
            .begin_role_write(TestRole("none".into()), &TENANT_A)
            .await,
        Err(RlsError::Validation(ValidationError::InvalidRoleName))
    ));
    let duplicated = ExtraSetting::new(GucName::DEFAULT_TENANT, "other")?;
    let pools = pools.with_config(RlsConfig::new().with_extra_setting(duplicated));
    assert!(matches!(
        pools.begin_system_read().await,
        Err(RlsError::Validation(ValidationError::DuplicateSetting))
    ));
    Ok(())
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL server, run just test-pg"]
async fn postgres_rls_on_real_server() -> TestResult {
    with_fixture(|fixture| async move {
        single_role(&fixture).await?;
        room_roles_and_savepoints(&fixture).await?;
        denied_roles_and_atomic_settings(&fixture).await?;
        read_routing_and_runtime_role(&fixture).await?;
        session_role_and_concurrency(&fixture).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL server, run just test-pg"]
async fn nested_switched_savepoints_restore_their_immediate_parent() -> TestResult {
    with_fixture(|fixture| async move {
        let pools = RlsPools::new(fixture.pool(&fixture.login, 1).await?);
        let mut outer = pools.begin_role_write(fixture.orders(), &TENANT_A).await?;
        let original = context(&mut outer).await?;
        let mut first = outer
            .savepoint()
            .await?
            .switch_scope(fixture.billing(), &TENANT_B)
            .await?;
        let first_context = context(&mut first).await?;
        assert_eq!(
            (&first_context.1, first_context.3.as_deref()),
            (&fixture.billing, Some("22"))
        );
        let mut second = first
            .savepoint()
            .await?
            .switch_scope(fixture.orders(), &33_i64)
            .await?;
        let second_context = context(&mut second).await?;
        assert_eq!(
            (&second_context.1, second_context.3.as_deref()),
            (&fixture.orders, Some("33"))
        );
        assert_eq!(second_context.0, original.0);
        second.commit().await?;
        assert_eq!(context(&mut first).await?, first_context);
        first.commit().await?;
        assert_eq!(context(&mut outer).await?, original);
        outer.commit().await?;
        assert_clean(pools.write_pool(), &fixture.login, original.0).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL server, run just test-pg"]
async fn repeated_switches_restore_the_original_savepoint_parent() -> TestResult {
    with_fixture(|fixture| async move {
        let pools = RlsPools::new(fixture.pool(&fixture.login, 1).await?);
        let mut outer = pools.begin_tenant_write(&TENANT_A).await?;
        let original = context(&mut outer).await?;
        let mut changed = outer
            .savepoint()
            .await?
            .switch_scope(fixture.billing(), &TENANT_B)
            .await?;
        let switched = context(&mut changed).await?;
        assert_eq!(
            (&switched.1, switched.3.as_deref()),
            (&fixture.billing, Some("22"))
        );
        let mut changed = changed.switch_scope(fixture.orders(), &33_i64).await?;
        let switched = context(&mut changed).await?;
        assert_eq!(
            (&switched.1, switched.3.as_deref()),
            (&fixture.orders, Some("33"))
        );
        assert_eq!(switched.0, original.0);
        changed.commit().await?;
        assert_eq!(context(&mut outer).await?, original);
        outer.rollback().await?;
        assert_clean(pools.write_pool(), &fixture.login, original.0).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL server, run just test-pg"]
async fn failed_switch_discards_prior_savepoint_and_transaction_writes() -> TestResult {
    with_fixture(|fixture| async move {
        let pools = RlsPools::new(fixture.pool(&fixture.login, 1).await?);
        let mut outer = pools.begin_role_write(fixture.orders(), &TENANT_A).await?;
        let original = context(&mut outer).await?;
        let mut changed = outer.savepoint().await?;
        sqlx::query("INSERT INTO orders.entries VALUES (201, 11, 'before switch')")
            .execute(&mut changed)
            .await?;
        let missing = || TestRole(format!("{}_absent", fixture.database));
        state(
            changed
                .switch_scope(missing(), &TENANT_B)
                .await
                .unwrap_err(),
            "22023",
        );
        assert_eq!(context(&mut outer).await?, original);
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM orders.entries WHERE id = 201")
            .fetch_one(&mut outer)
            .await?;
        assert_eq!(count, 0);

        sqlx::query("INSERT INTO orders.entries VALUES (202, 11, 'before root switch')")
            .execute(&mut outer)
            .await?;
        state(
            outer.switch_scope(missing(), &TENANT_B).await.unwrap_err(),
            "22023",
        );
        assert_clean(pools.write_pool(), &fixture.login, original.0).await?;

        let mut fresh = pools.begin_role_read(fixture.orders(), &TENANT_A).await?;
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM orders.entries WHERE id IN (201, 202)")
                .fetch_one(&mut fresh)
                .await?;
        assert_eq!(count, 0);
        fresh.rollback().await?;
        assert_clean(pools.write_pool(), &fixture.login, original.0).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires a disposable PostgreSQL server, run just test-pg"]
async fn denied_role_restoration_rolls_back_before_savepoint_release() -> TestResult {
    with_fixture(|fixture| async move {
        let pools = RlsPools::new(fixture.pool(&fixture.login, 1).await?);
        let mut outer = pools.begin_role_write(fixture.orders(), &TENANT_A).await?;
        let original = context(&mut outer).await?;
        let mut switched = outer
            .savepoint()
            .await?
            .switch_scope(fixture.billing(), &TENANT_B)
            .await?;
        sqlx::query("INSERT INTO billing.entries VALUES (203, 22, 'before restore')")
            .execute(&mut switched)
            .await?;

        let mut admin = fixture.admin_connection().await?;
        oxirls::validate_role_name(&fixture.login)?;
        let revoke_from = format!(" FROM {}", fixture.login);
        common::identifier_ddl(
            &mut admin,
            "REVOKE SET OPTION FOR ",
            &fixture.orders,
            &revoke_from,
        )
        .await?;
        // Touch the catalog on the active backend to consume membership invalidations.
        let can_restore: bool = sqlx::query_scalar(
            "SELECT pg_has_role(session_user, rolname, 'SET')
             FROM pg_catalog.pg_roles WHERE rolname::text = $1",
        )
        .bind(&fixture.orders)
        .persistent(false)
        .fetch_one(&mut switched)
        .await?;
        assert!(!can_restore);
        state(switched.commit().await.unwrap_err(), "42501");
        assert_eq!(context(&mut outer).await?, original);
        // Commit the outer transaction to prove the failed savepoint was rolled back.
        outer.commit().await?;
        assert_clean(pools.write_pool(), &fixture.login, original.0).await?;

        let mut fresh = pools.begin_role_read(fixture.billing(), &TENANT_B).await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM billing.entries WHERE id = 203")
            .fetch_one(&mut fresh)
            .await?;
        assert_eq!(count, 0);
        fresh.rollback().await?;
        assert_clean(pools.write_pool(), &fixture.login, original.0).await
    })
    .await
}
