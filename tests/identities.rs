//! `each/identities.rs`, on each backend: on SQLite always, and on PostgreSQL when the run has one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// One file loaded as a module to a backend: its tests run on each.
#![allow(clippy::duplicate_mod)]

mod common;

#[path = "each/identities.rs"]
mod sqlite;

#[cfg(feature = "postgres")]
#[path = "each/identities.rs"]
mod postgres;
