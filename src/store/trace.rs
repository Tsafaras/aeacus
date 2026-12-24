//! A store's statements as spans, so that a host application which traces its requests sees each one, how
//! long it took and whether it failed. A statement is made here instead of by `sqlx::query` and its
//! kin, and is otherwise used as theirs are, but that one row is answered once the statement has ended.
//!
//! The fields are those of OpenTelemetry's semantic conventions for database client calls ("Database
//! spans": `db.system.name`, `db.operation.name`, `db.query.text`, `error.type`,
//! `db.response.status_code`), and the `otel.` ones are those the `tracing-opentelemetry` crate reads
//! ("Special Fields"). A span holds the statement's text, which has placeholders, and never what was
//! bound to them, nor a database's message for an error, which quotes a row's values.
//!
//! These are not `sqlx::Executor`s around a pool, which would need no change where a statement is
//! made: that trait gains a required method when a host application's own sqlx has its `macros`
//! feature (the default), which this crate cannot see, and would not build there. So a transaction's
//! start and end and a connection taken from the pool are made here too, and `clippy.toml` refuses
//! sqlx's own anywhere else.

// The one place that may call what `clippy.toml` disallows: it is what makes them spans.
#![allow(clippy::disallowed_methods)]

use std::future::Future;
#[cfg(feature = "sqlite")]
use std::time::Duration;

use sqlx::pool::PoolConnection;
use sqlx::query::{Query, QueryAs, QueryScalar};
use sqlx::{
    Connection, Database, Encode, Error, Executor, FromRow, IntoArguments, Pool, SqlSafeStr, SqlStr, Transaction, Type,
};
#[cfg(feature = "sqlite")]
use tokio::sync::{Mutex, MutexGuard};
use tracing::field::Empty;
use tracing::{Instrument, Span};

/// A database as the conventions name it (`db.system.name`).
pub(crate) trait System: Database {
    const SYSTEM: &'static str;
}

#[cfg(feature = "postgres")]
impl System for sqlx::Postgres {
    const SYSTEM: &'static str = "postgresql";
}

#[cfg(feature = "sqlite")]
impl System for sqlx::Sqlite {
    const SYSTEM: &'static str = "sqlite";
}

/// A statement that runs in a span of its own.
#[must_use = "a statement does nothing until it is run"]
pub(crate) struct Traced<Q> {
    text: SqlStr,
    summary: Option<&'static str>,
    query: Q,
}

impl<Q> Traced<Q> {
    /// Names a statement of several verbs, which has no one operation to be named by, with what it
    /// does and to which tables (`db.query.summary`; "Generating a summary of the query").
    // Used by one backend's store alone.
    #[allow(dead_code)]
    pub(crate) fn summary(mut self, summary: &'static str) -> Self {
        self.summary = Some(summary);
        self
    }
}

/// `sqlx::query`, traced.
pub(crate) fn query<'q, DB: Database>(sql: impl SqlSafeStr) -> Traced<Query<'q, DB, DB::Arguments>> {
    let text = sql.into_sql_str();
    Traced {
        query: sqlx::query(text.clone()),
        summary: None,
        text,
    }
}

/// `sqlx::query_as`, traced.
// Used by one method's store alone, which a build may leave out.
#[allow(dead_code)]
pub(crate) fn query_as<'q, DB, O>(sql: impl SqlSafeStr) -> Traced<QueryAs<'q, DB, O, DB::Arguments>>
where
    DB: Database,
    O: for<'r> FromRow<'r, DB::Row>,
{
    let text = sql.into_sql_str();
    Traced {
        query: sqlx::query_as(text.clone()),
        summary: None,
        text,
    }
}

/// `sqlx::query_scalar`, traced.
pub(crate) fn query_scalar<'q, DB, O>(sql: impl SqlSafeStr) -> Traced<QueryScalar<'q, DB, O, DB::Arguments>>
where
    DB: Database,
    (O,): for<'r> FromRow<'r, DB::Row>,
{
    let text = sql.into_sql_str();
    Traced {
        query: sqlx::query_scalar(text.clone()),
        summary: None,
        text,
    }
}

/// What a statement runs on: an executor of sqlx's, or a store's own way to one, which may refuse the
/// statement. SQLite's pool is neither: its store gives it out to read, or with a turn to write.
pub(crate) trait On {
    // An `Executor`, whose lifetime is not named here: a trait that has it can't be held in a future that
    // is `Send`.
    type Executor;

    fn executor(self, statement: &str) -> Result<Self::Executor, Error>;
}

/// The executors a statement runs on as it is.
macro_rules! executors {
    ($($feature:literal: $executor:ty),+) => {$(
        #[cfg(feature = $feature)]
        impl On for $executor {
            type Executor = Self;

            fn executor(self, _: &str) -> Result<Self, Error> {
                Ok(self)
            }
        }
    )+};
}

executors!(
    "postgres": &sqlx::PgPool,
    "postgres": &mut sqlx::PgConnection,
    "sqlite": &mut sqlx::SqliteConnection
);

/// The verb of a statement that has one: a `WITH` may hold several, and is left unnamed ("Database
/// spans", `db.operation.name`: given if a single one describes the call).
pub(crate) fn operation(text: &str) -> Option<&str> {
    let verb = text.split_whitespace().next()?;
    ["SELECT", "INSERT", "UPDATE", "DELETE", "BEGIN", "COMMIT"]
        .iter()
        .any(|known| verb.eq_ignore_ascii_case(known))
        .then_some(verb)
}

/// The span of one call to the database. Nothing here is computed when no subscriber wants the span.
fn span<DB: System>(text: &str, operation: Option<&str>, summary: Option<&str>) -> Span {
    tracing::info_span!(
        "db.query",
        otel.kind = "client",
        // "Database spans", Name: the summary; else the operation, with no target known; else the
        // system.
        otel.name = summary.or(operation).unwrap_or(DB::SYSTEM),
        db.system.name = DB::SYSTEM,
        db.operation.name = operation,
        db.query.summary = summary,
        db.query.text = text,
        otel.status_code = Empty,
        error.r#type = Empty,
        db.response.status_code = Empty,
    )
}

/// Marks the span failed, by the database's code alone: its message and detail quote the values of
/// the row.
fn failed(span: &Span, error: &Error) {
    span.record("otel.status_code", "ERROR");
    match error.as_database_error().and_then(|error| error.code()) {
        Some(code) => {
            span.record("error.type", code.as_ref());
            span.record("db.response.status_code", code.as_ref());
        }
        // The conventions' value for an error with no type to name.
        None => {
            span.record("error.type", "_OTHER");
        }
    }
}

/// Runs a call in its span, which says so if it failed.
async fn traced<T>(span: Span, call: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
    let answer = call.instrument(span.clone()).await;
    if let Err(error) = &answer {
        failed(&span, error);
    }
    answer
}

/// A connection taken from the pool: a span for the wait alone, so that the statements run on the
/// connection show their own time. The conventions name no such span; its fields are theirs.
pub(crate) async fn acquire<DB: System>(pool: &Pool<DB>) -> Result<PoolConnection<DB>, Error> {
    let span = tracing::info_span!(
        "db.pool.acquire",
        db.system.name = DB::SYSTEM,
        otel.status_code = Empty,
        error.r#type = Empty,
    );
    traced(span, pool.acquire()).await
}

/// A writer's turn, waited for so long at most: a span for the wait, and none when the turn is free. The
/// conventions name no such span; its fields are theirs.
#[cfg(feature = "sqlite")]
pub(crate) async fn turn(turn: &Mutex<()>, at_most: Duration) -> Result<MutexGuard<'_, ()>, Error> {
    // Never ahead of those waiting: a turn given up goes to the first of them.
    if let Ok(turn) = turn.try_lock() {
        return Ok(turn);
    }
    let span = tracing::info_span!(
        "db.write.turn",
        db.system.name = <sqlx::Sqlite as System>::SYSTEM,
        otel.status_code = Empty,
        error.r#type = Empty,
    );
    traced(span, async {
        let late = |_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no turn to write in time");
        Ok(tokio::time::timeout(at_most, turn.lock()).await.map_err(late)?)
    })
    .await
}

/// `Pool::begin`, traced. The span is the wait for a connection and the `BEGIN` together: sqlx has
/// no way to start a transaction that owns a connection already taken.
// Each of these is used by one backend's store alone.
#[allow(dead_code)]
pub(crate) async fn begin<DB: System>(pool: &Pool<DB>) -> Result<Transaction<'static, DB>, Error> {
    traced(span::<DB>("BEGIN", Some("BEGIN"), None), pool.begin()).await
}

/// `Pool::begin_with`, traced as [`begin`] is.
#[allow(dead_code)]
pub(crate) async fn begin_with<DB: System>(
    pool: &Pool<DB>,
    statement: &'static str,
) -> Result<Transaction<'static, DB>, Error> {
    traced(
        span::<DB>(statement, operation(statement), None),
        pool.begin_with(statement),
    )
    .await
}

/// `Connection::begin`, traced: a transaction on a connection already held.
#[allow(dead_code)]
pub(crate) async fn begin_on<C>(connection: &mut C) -> Result<Transaction<'_, C::Database>, Error>
where
    C: Connection,
    C::Database: System,
{
    traced(span::<C::Database>("BEGIN", Some("BEGIN"), None), connection.begin()).await
}

/// `Transaction::commit`, traced. A transaction dropped instead is rolled back by sqlx when its
/// connection is next used or goes back to the pool, in no span.
pub(crate) async fn commit<DB: System>(transaction: Transaction<'_, DB>) -> Result<(), Error> {
    traced(span::<DB>("COMMIT", Some("COMMIT"), None), transaction.commit()).await
}

/// `sqlx::raw_sql`, traced: a migration's step, which is several statements and so has no operation
/// to be named by.
pub(crate) async fn script<'e, DB: System>(
    sql: impl SqlSafeStr,
    executor: impl Executor<'e, Database = DB>,
) -> Result<DB::QueryResult, Error> {
    let text = sql.into_sql_str();
    let span = span::<DB>(text.as_str(), None, None);
    traced(span, sqlx::raw_sql(text).execute(executor)).await
}

/// The ways to run a statement, each in the statement's span.
macro_rules! runs {
    ($($run:ident -> $answer:ty),+) => {$(
        // Which of them a build uses depends on the methods it has.
        #[allow(dead_code)]
        pub(crate) async fn $run<'e, 'c: 'e, E>(self, on: E) -> Result<$answer, Error>
        where
            'q: 'e,
            E: 'e + On,
            E::Executor: 'e + Executor<'c, Database = DB>,
        {
            let executor = on.executor(self.text.as_str())?;
            let span = span::<DB>(self.text.as_str(), operation(self.text.as_str()), self.summary);
            traced(span, self.query.$run(executor)).await
        }
    )+};
}

/// The ways to run a statement that answers one row, each in the statement's span. The answer is read to
/// its end, which for a write in no transaction is its commit. sqlx's own stop at the row on SQLite, and
/// drop the error of a commit that then fails: the write is undone, and answered as done.
macro_rules! runs_for_one {
    ($row:ty) => {
        // Which of them a build uses depends on the methods it has.
        #[allow(dead_code)]
        pub(crate) async fn fetch_optional<'e, 'c: 'e, E>(self, on: E) -> Result<Option<$row>, Error>
        where
            'q: 'e,
            E: 'e + On,
            E::Executor: 'e + Executor<'c, Database = DB>,
        {
            Ok(self.fetch_all(on).await?.into_iter().next())
        }

        #[allow(dead_code)]
        pub(crate) async fn fetch_one<'e, 'c: 'e, E>(self, on: E) -> Result<$row, Error>
        where
            'q: 'e,
            E: 'e + On,
            E::Executor: 'e + Executor<'c, Database = DB>,
        {
            self.fetch_optional(on).await?.ok_or(Error::RowNotFound)
        }
    };
}

/// Binding a value, as the statement wrapped does.
macro_rules! bind {
    () => {
        pub(crate) fn bind<T: 'q + Encode<'q, DB> + Type<DB>>(mut self, value: T) -> Self {
            self.query = self.query.bind(value);
            self
        }
    };
}

impl<'q, DB: System> Traced<Query<'q, DB, DB::Arguments>>
where
    DB::Arguments: 'q + IntoArguments<DB>,
{
    bind!();
    runs!(execute -> DB::QueryResult, fetch_all -> Vec<DB::Row>);
    runs_for_one!(DB::Row);
}

impl<'q, DB: System, O> Traced<QueryAs<'q, DB, O, DB::Arguments>>
where
    DB::Arguments: 'q + IntoArguments<DB>,
    O: 'q + Send + Unpin + for<'r> FromRow<'r, DB::Row>,
{
    runs!(fetch_all -> Vec<O>);
}

impl<'q, DB: System, O> Traced<QueryScalar<'q, DB, O, DB::Arguments>>
where
    DB::Arguments: 'q + IntoArguments<DB>,
    O: 'q + Send + Unpin,
    (O,): Send + Unpin + for<'r> FromRow<'r, DB::Row>,
{
    bind!();
    runs!(fetch_all -> Vec<O>);
    runs_for_one!(O);
}
