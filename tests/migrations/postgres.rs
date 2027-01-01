//! PostgreSQL's schema made and kept up to date by numbered steps, each on a database of its own test:
//! from nothing, again, a method's later, a host's own, two servers at once; and what is refused
//! untouched.

use aeacus::store::Migrations;
use aeacus::store::postgres::{EMAIL_CODE, MAGIC_LINK, migrate, pending};
use sqlx::PgPool;

use crate::common::*;

const BOTH: [Migrations; 2] = [EMAIL_CODE, MAGIC_LINK];

macro_rules! empty {
    () => {
        match empty_database().await {
            Some(pool) => pool,
            None => return,
        }
    };
}

async fn tables(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar("SELECT tablename::text FROM pg_tables WHERE schemaname = 'auth' ORDER BY 1")
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn recorded(pool: &PgPool) -> Vec<(String, i32)> {
    sqlx::query_as("SELECT owner, step FROM auth.migrations ORDER BY owner, step")
        .fetch_all(pool)
        .await
        .unwrap()
}

fn steps(owners: &[(&str, i32)]) -> Vec<(String, i32)> {
    owners
        .iter()
        .map(|(owner, step)| ((*owner).to_owned(), *step))
        .collect()
}

#[tokio::test]
async fn an_empty_database_gets_the_core_and_the_methods_named_and_a_second_run_does_nothing() {
    let pool = empty!();
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 3);
    assert_eq!(
        tables(&pool).await,
        [
            "audit_log_entries",
            "email_code_tries",
            "email_codes",
            "ended_sessions",
            "identities",
            "magic_link_flows",
            "magic_link_tokens",
            "migrations",
            "refresh_tokens",
            "second_step_tickets",
            "sessions",
            "users"
        ]
    );
    let all = steps(&[("core", 1), ("email_code", 1), ("magic_link", 1)]);
    assert_eq!(recorded(&pool).await, all);
    // Again: nothing to do, nothing done.
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 0);
    assert_eq!(recorded(&pool).await, all);
}

/// What `migrate` would apply is counted and nothing is made, the schema least of all.
#[tokio::test]
async fn what_is_pending_is_told_and_nothing_changes() {
    let pool = empty!();
    assert_eq!(pending(&pool, &BOTH).await.unwrap(), 3);
    let made: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_namespace WHERE nspname = 'auth'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(made, 0);
    assert_eq!(migrate(&pool, &[EMAIL_CODE]).await.unwrap(), 2);
    assert_eq!(pending(&pool, &[EMAIL_CODE]).await.unwrap(), 0);
    assert_eq!(pending(&pool, &BOTH).await.unwrap(), 1);
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 1);
    assert_eq!(pending(&pool, &BOTH).await.unwrap(), 0);
}

/// Asked again and again while another server makes the tables, it is never told that they are not the
/// crate's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_pending_is_told_while_another_server_migrates() {
    let pool = empty!();
    let asking = async {
        loop {
            pending(&pool, &BOTH).await.unwrap();
        }
    };
    tokio::select! {
        applied = migrate(&pool, &BOTH) => assert_eq!(applied.unwrap(), 3),
        () = asking => {}
    }
}

#[tokio::test]
async fn a_method_s_tables_are_made_when_the_host_first_names_it_and_a_host_s_own_too() {
    let pool = empty!();
    // The core's alone: no method's table.
    assert_eq!(migrate(&pool, &[]).await.unwrap(), 1);
    assert!(!tables(&pool).await.contains(&"email_codes".to_owned()));
    // Codes later, then links beside them.
    assert_eq!(migrate(&pool, &[EMAIL_CODE]).await.unwrap(), 1);
    assert!(tables(&pool).await.contains(&"email_codes".to_owned()));
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 1);
    // A method of the host's own brings its steps, and a step added later is applied alone.
    const MADE: &str = "CREATE TABLE auth.fake_tokens (user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE)";
    const ADDED: &str = "ALTER TABLE auth.fake_tokens ADD COLUMN created_at timestamptz NOT NULL DEFAULT now()";
    let first = Migrations {
        owner: "fake",
        steps: &[MADE],
    };
    let second = Migrations {
        owner: "fake",
        steps: &[MADE, ADDED],
    };
    assert_eq!(migrate(&pool, &[EMAIL_CODE, MAGIC_LINK, first]).await.unwrap(), 1);
    assert_eq!(migrate(&pool, &[EMAIL_CODE, MAGIC_LINK, second]).await.unwrap(), 1);
    let columns: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'auth' AND table_name = 'fake_tokens'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(columns, 2);
    assert_eq!(
        recorded(&pool).await,
        steps(&[
            ("core", 1),
            ("email_code", 1),
            ("fake", 1),
            ("fake", 2),
            ("magic_link", 1),
        ])
    );
}

/// A schema a newer build migrated is not this build's to touch: refused, and nothing applied, not even
/// the steps of another set that are missing.
#[tokio::test]
async fn a_step_newer_than_the_build_knows_is_refused_and_nothing_changes() {
    let pool = empty!();
    migrate(&pool, &[EMAIL_CODE]).await.unwrap();
    sqlx::query("INSERT INTO auth.migrations (owner, step) VALUES ('email_code', 99)")
        .execute(&pool)
        .await
        .unwrap();
    let refused = migrate(&pool, &BOTH).await.unwrap_err().to_string();
    assert!(refused.contains("newer") && refused.contains("email_code"), "{refused}");
    assert_eq!(pending(&pool, &BOTH).await.unwrap_err().to_string(), refused);
    assert!(!tables(&pool).await.contains(&"magic_link_tokens".to_owned()));
    // The core's own too.
    sqlx::query("INSERT INTO auth.migrations (owner, step) VALUES ('core', 99)")
        .execute(&pool)
        .await
        .unwrap();
    let refused = migrate(&pool, &[]).await.unwrap_err().to_string();
    assert!(refused.contains("newer") && refused.contains("core"), "{refused}");
}

/// An `auth` schema something else made records no migrations: it is not migrated over, and is left
/// as it is.
#[tokio::test]
async fn a_schema_with_tables_and_no_record_is_refused_and_left_as_it_is() {
    let pool = empty!();
    sqlx::raw_sql(
        "CREATE SCHEMA auth; CREATE TABLE auth.users (id uuid NOT NULL, name text); \
         CREATE TABLE auth.tokens (id uuid NOT NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();
    let refused = migrate(&pool, &BOTH).await.unwrap_err().to_string();
    assert!(
        refused.contains("no record of migrations") && refused.contains("not this crate's"),
        "{refused}"
    );
    assert_eq!(pending(&pool, &BOTH).await.unwrap_err().to_string(), refused);
    assert_eq!(tables(&pool).await, ["tokens", "users"]);
}

/// Two servers starting at once: each step is applied once, by one of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_migrations_at_once_apply_each_step_once() {
    let pool = empty!();
    let (one, other) = tokio::join!(migrate(&pool, &BOTH), migrate(&pool, &BOTH));
    let (one, other) = (one.unwrap(), other.unwrap());
    assert_eq!((one + other, one.min(other)), (3, 0));
    assert_eq!(
        recorded(&pool).await,
        steps(&[("core", 1), ("email_code", 1), ("magic_link", 1),])
    );
}

/// A migrate dropped while it holds the advisory lock (a host's start timed out) leaves no connection
/// holding it: the next migrate, on another connection, is not kept waiting for ever.
#[tokio::test]
async fn a_migrate_dropped_midway_leaves_the_lock_to_the_next() {
    let pool = empty!();
    migrate(&pool, &[]).await.unwrap();
    // Another session holds the record of migrations, so the first migrate waits there, its lock held.
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE auth.migrations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let wait = std::time::Duration::from_millis(500);
    assert!(tokio::time::timeout(wait, migrate(&pool, &BOTH)).await.is_err());
    blocker.rollback().await.unwrap();
    let other = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    let applied = tokio::time::timeout(std::time::Duration::from_secs(20), migrate(&other, &BOTH)).await;
    assert_eq!(applied.expect("the lock is still held").unwrap(), 2);
}
