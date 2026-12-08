//! SQLite's tables made and kept up to date by numbered steps, each on a database file of its own test:
//! from nothing, again, a method's later, a host's own, two servers at once; and what is refused
//! untouched.

use aeacus::store::Migrations;
use aeacus::store::sqlite::{EMAIL_CODE, MAGIC_LINK, connect, migrate};
use sqlx::SqlitePool;

use crate::common::sqlite_file;

const BOTH: [Migrations; 2] = [EMAIL_CODE, MAGIC_LINK];

async fn empty() -> SqlitePool {
    connect(&sqlite_file(), 4).await.unwrap()
}

async fn tables(pool: &SqlitePool) -> Vec<String> {
    sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'auth%' ORDER BY 1")
        .fetch_all(pool)
        .await
        .unwrap()
}

async fn recorded(pool: &SqlitePool) -> Vec<(String, i64)> {
    sqlx::query_as("SELECT owner, step FROM auth_migrations ORDER BY owner, step")
        .fetch_all(pool)
        .await
        .unwrap()
}

fn steps(owners: &[(&str, i64)]) -> Vec<(String, i64)> {
    owners
        .iter()
        .map(|(owner, step)| ((*owner).to_owned(), *step))
        .collect()
}

#[tokio::test]
async fn an_empty_database_gets_the_core_and_the_methods_named_and_a_second_run_does_nothing() {
    let pool = empty().await;
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 7);
    assert_eq!(
        tables(&pool).await,
        [
            "auth_audit_log_entries",
            "auth_email_code_tries",
            "auth_email_codes",
            "auth_ended_sessions",
            "auth_identities",
            "auth_magic_link_flows",
            "auth_magic_link_tokens",
            "auth_migrations",
            "auth_refresh_tokens",
            "auth_second_step_tickets",
            "auth_sessions",
            "auth_users"
        ]
    );
    let all = steps(&[
        ("core", 1),
        ("core", 2),
        ("core", 3),
        ("core", 4),
        ("core", 5),
        ("email_code", 1),
        ("magic_link", 1),
    ]);
    assert_eq!(recorded(&pool).await, all);
    // Again: nothing to do, nothing done.
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 0);
    assert_eq!(recorded(&pool).await, all);
}

#[tokio::test]
async fn a_method_s_tables_are_made_when_the_host_first_names_it_and_a_host_s_own_too() {
    let pool = empty().await;
    // The core's alone: no method's table. A host's own tables are beside them, and left alone.
    sqlx::raw_sql("CREATE TABLE users (id INTEGER PRIMARY KEY)")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(migrate(&pool, &[]).await.unwrap(), 5);
    assert!(!tables(&pool).await.contains(&"auth_email_codes".to_owned()));
    // Codes later, then links beside them.
    assert_eq!(migrate(&pool, &[EMAIL_CODE]).await.unwrap(), 1);
    assert!(tables(&pool).await.contains(&"auth_email_codes".to_owned()));
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 1);
    // A method of the host's own brings its steps, and a step added later is applied alone.
    const MADE: &str = "CREATE TABLE auth_fake_tokens (user_id BLOB NOT NULL REFERENCES auth_users ON DELETE CASCADE)";
    const ADDED: &str = "ALTER TABLE auth_fake_tokens ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0";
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
    let columns: i64 = sqlx::query_scalar("SELECT count(*) FROM pragma_table_info('auth_fake_tokens')")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(columns, 2);
    let all = steps(&[
        ("core", 1),
        ("core", 2),
        ("core", 3),
        ("core", 4),
        ("core", 5),
        ("email_code", 1),
        ("fake", 1),
        ("fake", 2),
        ("magic_link", 1),
    ]);
    assert_eq!(recorded(&pool).await, all);
}

/// Tables a newer build migrated are not this build's to touch: refused, and nothing applied, not even
/// the steps of another set that are missing.
#[tokio::test]
async fn a_step_newer_than_the_build_knows_is_refused_and_nothing_changes() {
    let pool = empty().await;
    migrate(&pool, &[EMAIL_CODE]).await.unwrap();
    let newer = "INSERT INTO auth_migrations (owner, step, applied_at) VALUES ('email_code', 99, 0)";
    sqlx::raw_sql(newer).execute(&pool).await.unwrap();
    let refused = migrate(&pool, &BOTH).await.unwrap_err().to_string();
    assert!(refused.contains("newer") && refused.contains("email_code"), "{refused}");
    assert!(!tables(&pool).await.contains(&"auth_magic_link_tokens".to_owned()));
}

/// A step that fails leaves nothing of the run behind: every step is applied, or none.
#[tokio::test]
async fn a_step_that_fails_applies_none_of_the_run() {
    let pool = empty().await;
    let broken = Migrations {
        owner: "broken",
        steps: &["CREATE TABLE auth_broken (id INTEGER); CREATE TABLE auth_users (id INTEGER)"],
    };
    assert!(migrate(&pool, &[EMAIL_CODE, broken]).await.is_err());
    assert!(tables(&pool).await.is_empty());
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 7);
}

/// Two servers starting at once: each step is applied once, by one of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_migrations_at_once_apply_each_step_once() {
    let pool = empty().await;
    let (one, other) = tokio::join!(migrate(&pool, &BOTH), migrate(&pool, &BOTH));
    let (one, other) = (one.unwrap(), other.unwrap());
    assert_eq!((one + other, one.min(other)), (7, 0));
    let all = steps(&[
        ("core", 1),
        ("core", 2),
        ("core", 3),
        ("core", 4),
        ("core", 5),
        ("email_code", 1),
        ("magic_link", 1),
    ]);
    assert_eq!(recorded(&pool).await, all);
}

/// The step that adds a ban with no end carries the users over: a timed ban stays one, run out or
/// not, and a user never banned is not banned.
#[tokio::test]
async fn a_ban_is_carried_over_to_the_ban_without_end() {
    let pool = empty().await;
    sqlx::raw_sql(include_str!("../../migrations/sqlite/core/0001_core.sql"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(
        "INSERT INTO auth_migrations (owner, step, applied_at) VALUES ('core', 1, 0); \
         INSERT INTO auth_users (id, email, banned_until, created_at, updated_at) VALUES \
         (x'01', 'never@example.test', NULL, 0, 0), (x'02', 'ahead@example.test', 4000000000000000, 0, 0), \
         (x'03', 'over@example.test', 1000000, 0, 0)",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(migrate(&pool, &[]).await.unwrap(), 4);
    let users: Vec<(String, bool, i64)> =
        sqlx::query_as("SELECT email, banned, banned_until FROM auth_users ORDER BY email")
            .fetch_all(&pool)
            .await
            .unwrap();
    let carried = [
        ("ahead@example.test".to_owned(), true, 4_000_000_000_000_000),
        ("never@example.test".to_owned(), false, 0),
        ("over@example.test".to_owned(), true, 1_000_000),
    ];
    assert_eq!(users, carried);
    // And the steps after it give each a list of roles, then take the list away again.
    let roles: i64 = sqlx::query_scalar("SELECT count(*) FROM pragma_table_info('auth_users') WHERE name = 'roles'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(roles, 0);
    let not_null: i64 =
        sqlx::query_scalar("SELECT \"notnull\" FROM pragma_table_info('auth_users') WHERE name = 'banned_until'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(not_null, 1);
}
