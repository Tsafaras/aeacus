//! PostgreSQL: the store on the `auth` schema's tables, the migrations that make them, and the claims
//! hook as a function of the host application's. [`PgStore`] implements the core's store traits and each sign-in
//! method's, a file to each; every statement takes its parameters bound, and none is built from a
//! request's text.

use std::collections::HashMap;
use std::str::FromStr;
use std::time::Duration;

use jiff::Timestamp;
use sqlx::postgres::{PgConnectOptions, PgDatabaseError, PgPoolOptions, PgRow};
use sqlx::{AssertSqlSafe, PgPool, Row};

use crate::core::error::{DatabaseError, StoreError};
use crate::store::{Migrations, trace, unanswered};

mod audit;
#[cfg(feature = "clients")]
mod clients;
mod email_code;
mod expiry;
mod hook;
mod identities;
mod magic_link;
#[cfg(feature = "oidc")]
mod oidc;
#[cfg(feature = "passkeys")]
mod passkeys;
mod sessions;
#[cfg(feature = "totp")]
mod totp;
mod users;

pub use hook::PgFunctionHook;

/// The store on the `auth` schema's tables.
#[derive(Debug, Clone)]
pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    /// A store on this pool. The tables are made by [`migrate`].
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// The errors by which a server says that it can't be asked now (PostgreSQL's "Error Codes"):
/// `too_many_connections`, `admin_shutdown`, `crash_shutdown` and `cannot_connect_now`.
const UNAVAILABLE: [&str; 4] = ["53300", "57P01", "57P02", "57P03"];

fn failed(error: sqlx::Error) -> StoreError {
    let Some(database) = error.as_database_error() else {
        return unanswered(&error);
    };
    if database.code().is_some_and(|code| UNAVAILABLE.contains(&code.as_ref())) {
        return StoreError::Unavailable(error.to_string());
    }
    let postgres = database.try_downcast_ref::<PgDatabaseError>();
    StoreError::Database(DatabaseError {
        code: database.code().unwrap_or_default().into_owned(),
        message: database.message().to_owned(),
        detail: postgres.and_then(PgDatabaseError::detail).map(str::to_owned),
        hint: postgres.and_then(PgDatabaseError::hint).map(str::to_owned),
    })
}

fn at(row: &PgRow, column: &str) -> Result<Timestamp, sqlx::Error> {
    Ok(row.try_get::<jiff_sqlx::Timestamp, _>(column)?.to_jiff())
}

fn at_or_never(row: &PgRow, column: &str) -> Result<Option<Timestamp>, sqlx::Error> {
    let at: Option<jiff_sqlx::Timestamp> = row.try_get(column)?;
    Ok(at.map(jiff_sqlx::Timestamp::to_jiff))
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

/// The core's tables: always applied.
pub const CORE: Migrations = Migrations {
    owner: "core",
    steps: &[
        include_str!("../../../migrations/postgres/core/0001_core.sql"),
        include_str!("../../../migrations/postgres/core/0002_last_time.sql"),
    ],
};

/// The tables of e-mailed codes ([`crate::methods::email_code`]).
pub const EMAIL_CODE: Migrations = Migrations {
    owner: crate::methods::email_code::NAME,
    steps: &[
        include_str!("../../../migrations/postgres/email_code/0001_email_codes.sql"),
        include_str!("../../../migrations/postgres/email_code/0002_requests.sql"),
    ],
};

/// The tables of magic links ([`crate::methods::magic_link`]).
pub const MAGIC_LINK: Migrations = Migrations {
    owner: crate::methods::magic_link::NAME,
    steps: &[
        include_str!("../../../migrations/postgres/magic_link/0001_magic_links.sql"),
        include_str!("../../../migrations/postgres/magic_link/0002_side_by_side.sql"),
    ],
};

/// The tables of the second step by an authenticator app ([`crate::methods::totp`]).
#[cfg(feature = "totp")]
pub const TOTP: Migrations = Migrations {
    owner: crate::methods::totp::NAME,
    steps: &[include_str!("../../../migrations/postgres/totp/0001_totp.sql")],
};

/// The tables of passkeys ([`crate::methods::passkeys`]).
#[cfg(feature = "passkeys")]
pub const PASSKEYS: Migrations = Migrations {
    owner: crate::methods::passkeys::NAME,
    steps: &[
        include_str!("../../../migrations/postgres/passkeys/0001_passkeys.sql"),
        include_str!("../../../migrations/postgres/passkeys/0002_own_records.sql"),
    ],
};

/// The tables of users' clients ([`crate::methods::clients`]).
#[cfg(feature = "clients")]
pub const CLIENTS: Migrations = Migrations {
    owner: crate::methods::clients::NAME,
    steps: &[
        include_str!("../../../migrations/postgres/clients/0001_clients.sql"),
        include_str!("../../../migrations/postgres/clients/0002_last_time.sql"),
    ],
};

/// The table of signing in with a provider ([`crate::methods::oidc`]).
#[cfg(feature = "oidc")]
pub const OIDC: Migrations = Migrations {
    owner: crate::methods::oidc::NAME,
    steps: &[include_str!("../../../migrations/postgres/oidc/0001_oidc_flows.sql")],
};

/// Brings the schema up to date: the core's steps ([`CORE`]) and those of each set given (the methods
/// the host uses, the crate's or its own), each in order, each step that is not recorded yet applied in
/// a transaction of its own together with its record in `migrations`. Safe at every start, and at two
/// starts at once: one migrator runs at a time. Returns how many steps it applied.
///
/// Refuses, changing nothing: a schema that has a step of a set given recorded that this build does not
/// know (it was migrated by a newer one), and a schema that has tables but no record of migrations (it is
/// not this crate's).
#[tracing::instrument(skip_all)]
pub async fn migrate(pool: &PgPool, methods: &[Migrations]) -> Result<usize, StoreError> {
    let mut connection = trace::acquire(pool).await.map_err(failed)?;
    // A session's advisory lock lasts as long as its connection, and sqlx returns a connection to the
    // pool as it is: were this future dropped while the lock is held, the pooled connection would keep
    // it, and the next migrate wait for ever. Closed when dropped instead, the connection takes the lock
    // with it, whenever this ends.
    connection.close_on_drop();
    // One migrator at a time, should two servers start together.
    trace::query("SELECT pg_advisory_lock(hashtext('aeacus migrations'))")
        .execute(&mut *connection)
        .await
        .map_err(failed)?;
    apply(&mut connection, methods).await
}

async fn apply(connection: &mut sqlx::PgConnection, methods: &[Migrations]) -> Result<usize, StoreError> {
    let sets: Vec<&Migrations> = std::iter::once(&CORE).chain(methods).collect();
    let recorded = recorded(connection).await?;
    // Every refusal before the first change.
    for set in &sets {
        let done = recorded.get(set.owner).copied().unwrap_or(0);
        if done > set.steps.len() {
            return Err(StoreError::Other(format!(
                "the {SCHEMA} schema has step {done} of {} recorded, and this build knows {}: it was migrated by a \
                 newer one",
                set.owner,
                set.steps.len()
            )));
        }
    }
    // Made only when missing: IF NOT EXISTS still needs CREATE on the database, which the schema's owner
    // may not have.
    let schema: Option<i32> = trace::query_scalar("SELECT 1 FROM pg_namespace WHERE nspname = $1")
        .bind(SCHEMA)
        .fetch_optional(&mut *connection)
        .await
        .map_err(failed)?;
    if schema.is_none() {
        trace::script(AssertSqlSafe(format!("CREATE SCHEMA {SCHEMA}")), &mut *connection)
            .await
            .map_err(failed)?;
    }
    let mut applied = 0;
    for set in sets {
        let done = recorded.get(set.owner).copied().unwrap_or(0);
        for (number, step) in set.steps.iter().enumerate().skip(done) {
            // The step and its record commit together, or neither does.
            let mut tx = trace::begin_on(&mut *connection).await.map_err(failed)?;
            trace::script(*step, &mut *tx).await.map_err(failed)?;
            trace::query("INSERT INTO auth.migrations (owner, step) VALUES ($1, $2)")
                .bind(set.owner)
                .bind(i32::try_from(number + 1).unwrap_or(i32::MAX))
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
            trace::commit(tx).await.map_err(failed)?;
            tracing::info!(owner = set.owner, step = number + 1, "migration applied");
            applied += 1;
        }
    }
    Ok(applied)
}

/// The last step recorded of each owner; none when the schema has no tables yet.
async fn recorded(connection: &mut sqlx::PgConnection) -> Result<HashMap<String, usize>, StoreError> {
    let record: Option<String> = trace::query_scalar("SELECT to_regclass($1)::text")
        .bind("auth.migrations")
        .fetch_one(&mut *connection)
        .await
        .map_err(failed)?;
    if record.is_none() {
        let tables: i64 = trace::query_scalar("SELECT count(*) FROM pg_tables WHERE schemaname = $1")
            .bind(SCHEMA)
            .fetch_one(&mut *connection)
            .await
            .map_err(failed)?;
        if tables > 0 {
            return Err(StoreError::Other(format!(
                "the {SCHEMA} schema has tables but no record of migrations: it is not this crate's, and \
                 is left as it is"
            )));
        }
        return Ok(HashMap::new());
    }
    let rows: Vec<(String, i32)> = trace::query_as("SELECT owner, max(step) FROM auth.migrations GROUP BY owner")
        .fetch_all(&mut *connection)
        .await
        .map_err(failed)?;
    Ok(rows
        .into_iter()
        .map(|(owner, step)| (owner, usize::try_from(step).unwrap_or(0)))
        .collect())
}
