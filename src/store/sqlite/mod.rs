//! SQLite: the store on tables named `auth_`, in a file the host may share with its own tables, and
//! the migrations that make them. [`SqliteStore`] implements the core's store traits and each sign-in
//! method's, a file to each; every statement takes its parameters bound, and none is built from a
//! request's text.
//!
//! SQLite has one writer at a time and no row locks. A step that is one statement is atomic as it is;
//! a step of several is a transaction that takes the write lock at its start (`BEGIN IMMEDIATE`), so
//! what it reads holds until it ends. Dropped before its commit, a transaction changes nothing.
//!
//! A store's writers wait for each other in the store, in the order they came, and one at a time asks
//! SQLite for the lock. SQLite alone has no such order: a writer that finds the lock taken sleeps and
//! looks again, up to 100 ms later, so of several that keep coming one can find it taken every time
//! until [`connect`]'s busy timeout fails it. That wait is left for what the store can't see: another
//! process on the file, or the host's own writes.
//!
//! A time is kept as the microseconds since the epoch, in UTC: an integer, which sorts and compares
//! as the time does, whatever the host's time zone, and is as fine as PostgreSQL's. An id is a UUID's
//! 16 bytes, and JSON is text. The claims hook is a [`crate::core::ports::ClaimsHook`] the host writes
//! in Rust.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow};
use sqlx::{Row, Sqlite, SqlitePool, Transaction};
use tokio::sync::{Mutex, MutexGuard};

use crate::core::error::{DatabaseError, StoreError};
use crate::store::{Migrations, trace, unanswered};

mod audit;
#[cfg(feature = "clients")]
mod clients;
mod email_code;
mod expiry;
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

/// The store on the `auth_` tables. Its writers take turns, and so do its clones': a host makes one for
/// a file.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
    /// Held by the one that writes. Tokio's gives it to those waiting in the order they asked.
    turn: Arc<Mutex<()>>,
}

impl SqliteStore {
    /// A store on this pool. The tables are made by [`migrate`].
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            pool,
            turn: Arc::default(),
        }
    }

    /// The turn to write, which every write has until it ends: a step that is one statement takes it
    /// here, one of several with its transaction ([`Self::write`]). It is waited for before a
    /// connection is taken, so that the writers waiting leave the pool's to the readers, and no longer
    /// than the pool lets a connection be waited for.
    async fn turn(&self) -> Result<MutexGuard<'_, ()>, StoreError> {
        trace::turn(&self.turn, self.pool.options().get_acquire_timeout())
            .await
            .map_err(failed)
    }

    /// A transaction that holds the write lock from its start, and its turn: a step of several
    /// statements. The turn is first, so that a transaction dropped ends before it is given up.
    async fn write(&self) -> Result<(MutexGuard<'_, ()>, Transaction<'static, Sqlite>), StoreError> {
        let turn = self.turn().await?;
        let tx = trace::begin_with(&self.pool, "BEGIN IMMEDIATE").await.map_err(failed)?;
        Ok((turn, tx))
    }
}

/// PostgreSQL's `raise_exception`, which [`DatabaseError::is_public`] knows.
const RAISED: &str = "P0001";

fn failed(error: sqlx::Error) -> StoreError {
    let Some(database) = error.as_database_error() else {
        return unanswered(&error);
    };
    // `SQLITE_BUSY` and its kinds: a writer that is not this store's kept the lock. Of a "result code" the
    // low eight bits are the kind's own (SQLite's "Result and Error Codes").
    let code = database.code().and_then(|code| code.parse::<u32>().ok());
    if code.is_some_and(|code| code & 0xff == 5) {
        return StoreError::Unavailable(error.to_string());
    }
    // A trigger's `RAISE(ABORT, ...)` is what a host application raises on purpose, as PostgreSQL's
    // `RAISE EXCEPTION` is: told to the caller under the same code, so both backends answer the same.
    // SQLite gives a foreign key's `ON DELETE RESTRICT` the same code (it runs as a trigger), with a
    // message of its own: that one is a constraint's error, and stays the server's.
    let code = match database.code().unwrap_or_default().as_ref() {
        "1811" if database.message() != "FOREIGN KEY constraint failed" => RAISED.to_owned(),
        code => code.to_owned(),
    };
    StoreError::Database(DatabaseError {
        code,
        message: database.message().to_owned(),
        detail: None,
        hint: None,
    })
}

/// A time as it is kept: the microseconds since the epoch, in UTC.
fn micros(at: DateTime<Utc>) -> i64 {
    at.timestamp_micros()
}

/// A time kept, read back.
fn time(micros: i64) -> Result<DateTime<Utc>, sqlx::Error> {
    DateTime::from_timestamp_micros(micros).ok_or_else(|| sqlx::Error::Decode(format!("{micros} is no time").into()))
}

fn at(row: &SqliteRow, column: &str) -> Result<DateTime<Utc>, sqlx::Error> {
    time(row.try_get(column)?)
}

fn at_or_never(row: &SqliteRow, column: &str) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    row.try_get::<Option<i64>, _>(column)?.map(time).transpose()
}

/// A pool on the database of a URL (`sqlite://auth.db`), the file made if it is missing. Each
/// connection is in WAL mode, so readers never wait for the writer, and waits five seconds for a writer
/// that is not the store's own (another process, the host's) before it fails; foreign keys are
/// enforced. A commit is on the disk before it is answered (SQLite's `synchronous=FULL`).
pub async fn connect(url: &str, max_connections: u32) -> Result<SqlitePool, sqlx::Error> {
    let options = SqliteConnectOptions::from_str(url)?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .busy_timeout(Duration::from_secs(5))
        .foreign_keys(true);
    SqlitePoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options)
        .await
}

/// The core's tables: always applied.
pub const CORE: Migrations = Migrations {
    owner: "core",
    steps: &[include_str!("../../../migrations/sqlite/core/0001_core.sql")],
};

/// The tables of e-mailed codes ([`crate::methods::email_code`]).
pub const EMAIL_CODE: Migrations = Migrations {
    owner: crate::methods::email_code::NAME,
    steps: &[include_str!(
        "../../../migrations/sqlite/email_code/0001_email_codes.sql"
    )],
};

/// The tables of magic links ([`crate::methods::magic_link`]).
pub const MAGIC_LINK: Migrations = Migrations {
    owner: crate::methods::magic_link::NAME,
    steps: &[include_str!(
        "../../../migrations/sqlite/magic_link/0001_magic_links.sql"
    )],
};

/// The tables of the second step by an authenticator app ([`crate::methods::totp`]).
#[cfg(feature = "totp")]
pub const TOTP: Migrations = Migrations {
    owner: crate::methods::totp::NAME,
    steps: &[include_str!("../../../migrations/sqlite/totp/0001_totp.sql")],
};

/// The tables of passkeys ([`crate::methods::passkeys`]).
#[cfg(feature = "passkeys")]
pub const PASSKEYS: Migrations = Migrations {
    owner: crate::methods::passkeys::NAME,
    steps: &[include_str!("../../../migrations/sqlite/passkeys/0001_passkeys.sql")],
};

/// The tables of users' clients ([`crate::methods::clients`]).
#[cfg(feature = "clients")]
pub const CLIENTS: Migrations = Migrations {
    owner: crate::methods::clients::NAME,
    steps: &[include_str!("../../../migrations/sqlite/clients/0001_clients.sql")],
};

/// The table of signing in with a provider ([`crate::methods::oidc`]).
#[cfg(feature = "oidc")]
pub const OIDC: Migrations = Migrations {
    owner: crate::methods::oidc::NAME,
    steps: &[include_str!("../../../migrations/sqlite/oidc/0001_oidc_flows.sql")],
};

/// Brings the tables up to date: the core's steps ([`CORE`]) and those of each set given (the methods
/// the host uses, the crate's or its own), each in order, each step that is not recorded in
/// `auth_migrations` yet applied together with its record. All of it is one transaction that holds the
/// write lock: it applies every step or none, and of two starts at once the second waits and finds
/// nothing left to do. Safe at every start. Returns how many steps it applied.
///
/// Refuses, changing nothing, a database that has a step of a set given recorded that this build does
/// not know (it was migrated by a newer one).
#[tracing::instrument(skip_all)]
pub async fn migrate(pool: &SqlitePool, methods: &[Migrations]) -> Result<usize, StoreError> {
    let mut tx = trace::begin_with(pool, "BEGIN IMMEDIATE").await.map_err(failed)?;
    let sets: Vec<&Migrations> = std::iter::once(&CORE).chain(methods).collect();
    let recorded = recorded(&mut tx).await?;
    // Every refusal before the first change.
    for set in &sets {
        let done = recorded.get(set.owner).copied().unwrap_or(0);
        if done > set.steps.len() {
            return Err(StoreError::Other(format!(
                "the database has step {done} of {} recorded, and this build knows {}: it was migrated by a newer \
                 one",
                set.owner,
                set.steps.len()
            )));
        }
    }
    let mut applied = 0;
    for set in sets {
        let done = recorded.get(set.owner).copied().unwrap_or(0);
        for (number, step) in set.steps.iter().enumerate().skip(done) {
            trace::script(*step, &mut *tx).await.map_err(failed)?;
            trace::query("INSERT INTO auth_migrations (owner, step, applied_at) VALUES ($1, $2, $3)")
                .bind(set.owner)
                .bind(i64::try_from(number + 1).unwrap_or(i64::MAX))
                .bind(micros(Utc::now()))
                .execute(&mut *tx)
                .await
                .map_err(failed)?;
            tracing::info!(owner = set.owner, step = number + 1, "migration applied");
            applied += 1;
        }
    }
    trace::commit(tx).await.map_err(failed)?;
    Ok(applied)
}

/// The last step recorded of each owner; none when the database has no record yet.
async fn recorded(connection: &mut sqlx::SqliteConnection) -> Result<HashMap<String, usize>, StoreError> {
    let record: Option<i64> =
        trace::query_scalar("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'auth_migrations'")
            .fetch_optional(&mut *connection)
            .await
            .map_err(failed)?;
    if record.is_none() {
        return Ok(HashMap::new());
    }
    let rows: Vec<(String, i64)> = trace::query_as("SELECT owner, max(step) FROM auth_migrations GROUP BY owner")
        .fetch_all(&mut *connection)
        .await
        .map_err(failed)?;
    Ok(rows
        .into_iter()
        .map(|(owner, step)| (owner, usize::try_from(step).unwrap_or(0)))
        .collect())
}
