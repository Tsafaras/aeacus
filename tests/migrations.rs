//! The tables made and kept up to date by numbered steps, on each backend: SQLite's always, PostgreSQL's
//! when the run has one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

#[cfg(feature = "postgres")]
#[path = "migrations/postgres.rs"]
mod postgres;

#[path = "migrations/sqlite.rs"]
mod sqlite;
