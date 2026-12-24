//! What a statement of the store's runs on. The pool is this module's alone, so that a write can't be made
//! without its turn: it is given out to read ([`SqliteStore::reads`], [`SqliteStore::reader`]), and a
//! statement that is no `SELECT` is then refused, or with a turn ([`SqliteStore::turn`],
//! [`SqliteStore::write`]).

use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use sqlx::pool::PoolConnection;
use sqlx::{Error, Sqlite, SqliteConnection, SqlitePool, Transaction};
use tokio::sync::{Mutex, MutexGuard};

use crate::store::trace;

/// The store on the `auth_` tables. Its writers take turns, and so do its clones': a host makes one for
/// a file.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
    /// Held by the one that writes. Tokio's gives it to those waiting in the order they asked.
    turn: Arc<Mutex<()>>,
}

impl SqliteStore {
    /// A store on this pool. The tables are made by [`super::migrate`].
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            pool,
            turn: Arc::default(),
        }
    }

    /// A transaction that writes, for the host's own statements in the file: in its turn among the store's
    /// writes, where one begun on the pool would look for the lock again and again, in no order. It holds
    /// the lock from its start (`BEGIN IMMEDIATE`). The turn is waited for before a connection is taken, so
    /// that the writers waiting leave the pool's to the readers, and no longer than the pool lets a
    /// connection be waited for.
    ///
    /// The store's writes wait until it ends: keep it short, and call nothing of the store's or of the
    /// service's before its [`WriteTransaction::commit`], which would wait for itself.
    pub async fn write(&self) -> Result<WriteTransaction<'_>, Error> {
        let Turn { pool, turn } = self.turn().await?;
        let transaction = trace::begin_with(pool, "BEGIN IMMEDIATE").await?;
        Ok(WriteTransaction {
            transaction,
            _turn: turn,
        })
    }

    /// The turn to write, for a step that is one statement, which runs on it.
    pub(super) async fn turn(&self) -> Result<Turn<'_>, Error> {
        let turn = trace::turn(&self.turn, self.pool.options().get_acquire_timeout()).await?;
        Ok(Turn { pool: &self.pool, turn })
    }

    /// The pool, for one `SELECT`.
    pub(super) fn reads(&self) -> Reads<'_> {
        Reads(&self.pool)
    }

    /// A connection, for several `SELECT`s.
    pub(super) async fn reader(&self) -> Result<Reader, Error> {
        Ok(Reader(trace::acquire(&self.pool).await?))
    }
}

/// A transaction that writes, and its turn ([`SqliteStore::write`]). Statements run on `&mut *transaction`.
/// Dropped before its commit, it changes nothing.
#[derive(Debug)]
#[must_use = "a transaction dropped changes nothing"]
pub struct WriteTransaction<'s> {
    // Before the turn: the next writer's comes once this has ended.
    transaction: Transaction<'static, Sqlite>,
    _turn: MutexGuard<'s, ()>,
}

impl WriteTransaction<'_> {
    /// Ends it, and gives up its turn. Only when this answers is anything changed.
    pub async fn commit(self) -> Result<(), Error> {
        trace::commit(self.transaction).await
    }
}

impl Deref for WriteTransaction<'_> {
    type Target = SqliteConnection;

    fn deref(&self) -> &SqliteConnection {
        &self.transaction
    }
}

impl DerefMut for WriteTransaction<'_> {
    fn deref_mut(&mut self) -> &mut SqliteConnection {
        &mut self.transaction
    }
}

/// The pool with the turn to write.
pub(super) struct Turn<'s> {
    pool: &'s SqlitePool,
    turn: MutexGuard<'s, ()>,
}

impl<'c> trace::On for &'c Turn<'_> {
    type Executor = &'c SqlitePool;

    fn executor(self, _: &str) -> Result<Self::Executor, Error> {
        Ok(self.pool)
    }
}

/// The pool, to read alone.
pub(super) struct Reads<'s>(&'s SqlitePool);

impl<'c> trace::On for Reads<'c> {
    type Executor = &'c SqlitePool;

    fn executor(self, statement: &str) -> Result<Self::Executor, Error> {
        only_reads(statement)?;
        Ok(self.0)
    }
}

/// A connection, to read alone.
pub(super) struct Reader(PoolConnection<Sqlite>);

impl<'c> trace::On for &'c mut Reader {
    type Executor = &'c mut SqliteConnection;

    fn executor(self, statement: &str) -> Result<Self::Executor, Error> {
        only_reads(statement)?;
        Ok(&mut self.0)
    }
}

/// Refuses a statement that may write, the first time it is run: a mistake of the store's own.
fn only_reads(statement: &str) -> Result<(), Error> {
    match trace::operation(statement) {
        Some(verb) if verb.eq_ignore_ascii_case("SELECT") => Ok(()),
        _ => Err(Error::InvalidArgument("a write without its turn".to_owned())),
    }
}

#[cfg(test)]
#[path = "tests/turns.rs"]
mod tests;
