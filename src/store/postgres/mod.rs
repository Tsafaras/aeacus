//! PostgreSQL: the store on the `auth` schema's tables, the schema itself, and the claims hook as a
//! function of the host application's. [`PgStore`] implements the core's store traits and each sign-in
//! method's, a file to each; every statement takes its parameters bound, and none is built from a
//! request's text.

use std::str::FromStr;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgDatabaseError, PgPoolOptions};
use sqlx::{AssertSqlSafe, PgPool};
use uuid::Uuid;

use crate::core::error::{DatabaseError, StoreError};

mod audit;
mod email_code;
mod expiry;
mod hook;
mod logins;
mod magic_link;
mod one_time_tokens;
mod sessions;

pub use hook::PgFunctionHook;

/// The one instance: the `instance_id` of every row it writes.
const INSTANCE: Uuid = Uuid::nil();

/// The store on the `auth` schema's tables.
#[derive(Debug, Clone)]
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn failed(error: sqlx::Error) -> StoreError {
    let Some(database) = error.as_database_error() else {
        return StoreError::Other(error.to_string());
    };
    let postgres = database.try_downcast_ref::<PgDatabaseError>();
    StoreError::Database(DatabaseError {
        code: database.code().unwrap_or_default().into_owned(),
        message: database.message().to_owned(),
        detail: postgres.and_then(PgDatabaseError::detail).map(str::to_owned),
        hint: postgres.and_then(PgDatabaseError::hint).map(str::to_owned),
    })
}

/// The schema the tables are in, which every connection looks in first.
pub const SCHEMA: &str = "auth";

/// A pool whose connections find the tables in [`SCHEMA`], whatever the role's own search path.
pub async fn connect(url: &str, max_connections: u32) -> Result<PgPool, sqlx::Error> {
    let options = PgConnectOptions::from_str(url)?.options([("search_path", SCHEMA)]);
    PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options)
        .await
}

/// Makes the schema (`schema/schema.sql`) in one transaction when the database doesn't have it yet,
/// and does nothing when it does: safe at every start. Returns whether it made it.
pub async fn migrate(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let mut connection = pool.acquire().await?;
    // One migrator at a time, should two servers start together.
    sqlx::query("SELECT pg_advisory_lock(hashtext('aeacus migrations'))")
        .execute(&mut *connection)
        .await?;
    let made = apply(&mut connection).await;
    sqlx::query("SELECT pg_advisory_unlock(hashtext('aeacus migrations'))")
        .execute(&mut *connection)
        .await?;
    made
}

async fn apply(connection: &mut sqlx::PgConnection) -> Result<bool, sqlx::Error> {
    let users: Option<String> = sqlx::query_scalar("SELECT to_regclass($1)::text")
        .bind(format!("{SCHEMA}.users"))
        .fetch_one(&mut *connection)
        .await?;
    if users.is_some() {
        return Ok(false);
    }
    let mut tx = sqlx::Connection::begin(&mut *connection).await?;
    // Made only when missing: IF NOT EXISTS still needs CREATE on the database, which the schema's owner
    // may not have.
    let schema: Option<i32> = sqlx::query_scalar("SELECT 1 FROM pg_namespace WHERE nspname = $1")
        .bind(SCHEMA)
        .fetch_optional(&mut *tx)
        .await?;
    if schema.is_none() {
        sqlx::raw_sql(AssertSqlSafe(format!("CREATE SCHEMA {SCHEMA}")))
            .execute(&mut *tx)
            .await?;
    }
    sqlx::raw_sql(include_str!("../../../schema/schema.sql"))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    tracing::info!("schema made");
    Ok(true)
}
