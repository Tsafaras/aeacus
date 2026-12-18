//! `each/logs.rs`, on each backend: on SQLite always, and on PostgreSQL when the run has one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// A test reads and prepares its database as a host application does, by sqlx: the rule that a statement
// is a span is the store's (`clippy.toml`).
#![allow(clippy::disallowed_methods)]
// One file loaded as a module to a backend: its tests run on each.
#![allow(clippy::duplicate_mod)]

mod common;

#[path = "each/logs.rs"]
mod sqlite;

#[cfg(feature = "postgres")]
#[path = "each/logs.rs"]
mod postgres;

// Beside them, by the subscriber they set for the whole process (`each/spans.rs` says why).
#[path = "each"]
mod spans {
    #[path = "spans.rs"]
    mod sqlite;

    #[cfg(feature = "postgres")]
    #[path = "spans.rs"]
    mod postgres;
}
