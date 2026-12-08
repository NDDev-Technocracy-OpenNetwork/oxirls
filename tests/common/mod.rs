use std::{
    error::Error,
    future::Future,
    str::FromStr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use sqlx::{
    Connection, PgConnection, PgPool, Postgres, QueryBuilder,
    postgres::{PgConnectOptions, PgPoolOptions},
};

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

/// Disposable roles and databases receive names unique to the test run.
pub(crate) struct Fixture {
    pub(crate) admin: PgConnectOptions,
    password: String,
    pub(crate) database: String,
    pub(crate) single: String,
    pub(crate) reader: String,
    pub(crate) login: String,
    pub(crate) orders: String,
    pub(crate) billing: String,
    pub(crate) blocked: String,
    pub(crate) bypass: String,
}

impl Fixture {
    async fn new(admin: PgConnectOptions) -> TestResult<Self> {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let prefix = format!("oxr_{:x}_{nonce:x}", std::process::id());
        let mut connection = PgConnection::connect_with(&admin).await?;
        let password: String = sqlx::query_scalar("SELECT pg_catalog.gen_random_uuid()::text")
            .fetch_one(&mut connection)
            .await?;
        Ok(Self {
            admin,
            password,
            database: prefix.clone(),
            single: format!("{prefix}_single"),
            reader: format!("{prefix}_reader"),
            login: format!("{prefix}_login"),
            orders: format!("{prefix}_orders"),
            billing: format!("{prefix}_billing"),
            blocked: format!("{prefix}_blocked"),
            bypass: format!("{prefix}_bypass"),
        })
    }

    pub(crate) async fn admin_connection(&self) -> TestResult<PgConnection> {
        Ok(PgConnection::connect_with(&self.admin.clone().database(&self.database)).await?)
    }

    async fn create_database(&self) -> TestResult {
        let mut admin = PgConnection::connect_with(&self.admin).await?;
        let version: String = sqlx::query_scalar("SHOW server_version")
            .fetch_one(&mut admin)
            .await?;
        eprintln!("PostgreSQL server: {version}");
        if let Ok(expected) = std::env::var("OXIRLS_TEST_PG_VERSION") {
            assert_eq!(version.split_whitespace().next(), Some(expected.as_str()));
        }
        identifier_ddl(&mut admin, "CREATE DATABASE ", &self.database, "").await
    }

    async fn install_schema(&self) -> TestResult {
        let mut admin = self.admin_connection().await?;
        let mut tx = admin.begin().await?;
        let login_options = format!(
            " LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '{}'",
            self.password,
        );
        for role in [
            &self.single,
            &self.reader,
            &self.login,
            &self.blocked,
            &self.bypass,
        ] {
            identifier_ddl(&mut tx, "CREATE ROLE ", role, &login_options).await?;
        }
        identifier_ddl(&mut tx, "ALTER ROLE ", &self.bypass, " BYPASSRLS").await?;
        for role in [&self.orders, &self.billing] {
            identifier_ddl(
                &mut tx,
                "CREATE ROLE ",
                role,
                " NOLOGIN NOSUPERUSER NOBYPASSRLS",
            )
            .await?;
            membership(
                &mut tx,
                role,
                &self.login,
                " WITH INHERIT FALSE, SET TRUE, ADMIN FALSE",
            )
            .await?;
        }
        membership(
            &mut tx,
            &self.orders,
            &self.blocked,
            " WITH INHERIT FALSE, SET FALSE, ADMIN FALSE",
        )
        .await?;

        sqlx::raw_sql(include_str!("../postgres_schema.sql"))
            .execute(&mut *tx)
            .await?;

        for (command, role) in [
            ("GRANT USAGE ON SCHEMA orders TO ", &self.orders),
            ("GRANT USAGE ON SCHEMA billing TO ", &self.billing),
            (
                "GRANT SELECT, INSERT, UPDATE, DELETE ON orders.entries TO ",
                &self.orders,
            ),
            (
                "GRANT SELECT, INSERT, UPDATE, DELETE ON billing.entries TO ",
                &self.billing,
            ),
            (
                "GRANT SELECT, INSERT, UPDATE, DELETE ON public.entries TO ",
                &self.single,
            ),
            (
                "GRANT SELECT, INSERT, UPDATE, DELETE ON public.entries TO ",
                &self.reader,
            ),
        ] {
            identifier_ddl(&mut tx, command, role, "").await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn cleanup(&self, roles_installed: bool) -> TestResult {
        let mut admin = PgConnection::connect_with(&self.admin).await?;
        identifier_ddl(
            &mut admin,
            "DROP DATABASE ",
            &self.database,
            " WITH (FORCE)",
        )
        .await?;
        if roles_installed {
            let mut tx = admin.begin().await?;
            for role in [
                &self.single,
                &self.reader,
                &self.login,
                &self.blocked,
                &self.bypass,
                &self.orders,
                &self.billing,
            ] {
                identifier_ddl(&mut tx, "DROP ROLE ", role, "").await?;
            }
            tx.commit().await?;
        }
        Ok(())
    }

    pub(crate) async fn pool(&self, role: &str, max_connections: u32) -> TestResult<PgPool> {
        Ok(PgPoolOptions::new()
            .max_connections(max_connections)
            .connect_with(
                self.admin
                    .clone()
                    .database(&self.database)
                    .username(role)
                    .password(&self.password),
            )
            .await?)
    }
}

pub(crate) async fn identifier_ddl(
    connection: &mut PgConnection,
    prefix: &'static str,
    name: &str,
    suffix: &str,
) -> TestResult {
    // DDL identifiers cannot be parameters. Only fixture-generated identifiers enter here.
    oxirls::validate_role_name(name)?;
    let mut query = QueryBuilder::<Postgres>::new(prefix);
    query.push(name).push(suffix);
    query.build().execute(connection).await?;
    Ok(())
}

async fn membership(
    connection: &mut PgConnection,
    role: &str,
    member: &str,
    options: &'static str,
) -> TestResult {
    oxirls::validate_role_name(role)?;
    oxirls::validate_role_name(member)?;
    let mut query = QueryBuilder::<Postgres>::new("GRANT ");
    query.push(role).push(" TO ").push(member).push(options);
    query.build().execute(connection).await?;
    Ok(())
}

pub(crate) async fn with_fixture<F, Fut>(run: F) -> TestResult
where
    F: FnOnce(Arc<Fixture>) -> Fut + Send + 'static,
    Fut: Future<Output = TestResult> + Send + 'static,
{
    let admin_url = std::env::var("OXIRLS_TEST_ADMIN_URL")?;
    let fixture = Arc::new(Fixture::new(PgConnectOptions::from_str(&admin_url)?).await?);
    fixture.create_database().await?;
    if let Err(error) = fixture.install_schema().await {
        fixture.cleanup(false).await?;
        return Err(error);
    }

    let test_fixture = fixture.clone();
    let run = tokio::spawn(async move { run(test_fixture).await }).await;
    let cleanup = fixture.cleanup(true).await;
    match run {
        Ok(result) => {
            result?;
            cleanup
        }
        Err(join) if join.is_panic() => {
            if let Err(error) = cleanup {
                eprintln!("fixture cleanup failed: {error}");
            }
            std::panic::resume_unwind(join.into_panic());
        }
        Err(join) => Err(join.into()),
    }
}
