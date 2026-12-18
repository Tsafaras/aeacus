//! The tables made and kept up to date by numbered steps, on each backend: SQLite's always, PostgreSQL's
//! when the run has one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// A test reads and prepares its database as a host application does, by sqlx: the rule that a statement
// is a span is the store's (`clippy.toml`).
#![allow(clippy::disallowed_methods)]

#[cfg(feature = "postgres")]
mod postgres;

mod sqlite;
