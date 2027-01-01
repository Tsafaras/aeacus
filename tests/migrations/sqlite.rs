//! SQLite's tables made and kept up to date by numbered steps, each on a database file of its own test:
//! from nothing, again, a method's later, a host's own, two servers at once; and what is refused
//! untouched.

use aeacus::store::Migrations;
#[cfg(feature = "clients")]
use aeacus::store::sqlite::CLIENTS;
#[cfg(feature = "passkeys")]
use aeacus::store::sqlite::PASSKEYS;
use aeacus::store::sqlite::{EMAIL_CODE, MAGIC_LINK, migrate, pending};
use sqlx::SqlitePool;

use crate::common::{sqlite_file, sqlite_pool};

const BOTH: [Migrations; 2] = [EMAIL_CODE, MAGIC_LINK];

async fn empty() -> SqlitePool {
    sqlite_pool(&sqlite_file(), 4).await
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
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 6);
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
        ("email_code", 1),
        ("email_code", 2),
        ("magic_link", 1),
        ("magic_link", 2),
    ]);
    assert_eq!(recorded(&pool).await, all);
    // Again: nothing to do, nothing done.
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 0);
    assert_eq!(recorded(&pool).await, all);
}

/// What `migrate` would apply is counted and nothing is made, the record's own table least of all; and a writer
/// at work keeps nobody waiting for it.
#[tokio::test]
async fn what_is_pending_is_told_and_nothing_changes() {
    let pool = empty().await;
    assert_eq!(pending(&pool, &BOTH).await.unwrap(), 6);
    let made: i64 = sqlx::query_scalar("SELECT count(*) FROM sqlite_master")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(made, 0);
    assert_eq!(migrate(&pool, &[EMAIL_CODE]).await.unwrap(), 4);
    let writer = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    assert_eq!(pending(&pool, &[EMAIL_CODE]).await.unwrap(), 0);
    assert_eq!(pending(&pool, &BOTH).await.unwrap(), 2);
    writer.rollback().await.unwrap();
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 2);
    assert_eq!(pending(&pool, &BOTH).await.unwrap(), 0);
}

#[tokio::test]
async fn a_method_s_tables_are_made_when_the_host_first_names_it_and_a_host_s_own_too() {
    let pool = empty().await;
    // The core's alone: no method's table. A host's own tables are beside them, and left alone.
    sqlx::raw_sql("CREATE TABLE users (id INTEGER PRIMARY KEY)")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(migrate(&pool, &[]).await.unwrap(), 2);
    assert!(!tables(&pool).await.contains(&"auth_email_codes".to_owned()));
    // Codes later, then links beside them.
    assert_eq!(migrate(&pool, &[EMAIL_CODE]).await.unwrap(), 2);
    assert!(tables(&pool).await.contains(&"auth_email_codes".to_owned()));
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 2);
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
        ("email_code", 1),
        ("email_code", 2),
        ("fake", 1),
        ("fake", 2),
        ("magic_link", 1),
        ("magic_link", 2),
    ]);
    assert_eq!(recorded(&pool).await, all);
}

/// A database of a build before a user's codes and links waited side by side: the link that waits is kept, with
/// its flow, and the code, which names no request, is not.
#[tokio::test]
async fn a_link_that_waits_outlives_the_step_that_lets_others_wait_beside_it() {
    let pool = empty().await;
    let first = |set: Migrations| Migrations {
        steps: &set.steps[..1],
        ..set
    };
    assert_eq!(migrate(&pool, &BOTH.map(first)).await.unwrap(), 4);
    sqlx::raw_sql(
        "INSERT INTO auth_users (id, email, created_at, updated_at) VALUES (randomblob(16), 'a@b.c', 0, 0); \
         INSERT INTO auth_magic_link_flows (id, user_id, code_challenge, created_at) \
         SELECT randomblob(16), id, 'challenge', 0 FROM auth_users; \
         INSERT INTO auth_magic_link_tokens (user_id, confirmation, token_hash, flow_id, created_at) \
         SELECT user_id, false, 'hash', id, 0 FROM auth_magic_link_flows; \
         INSERT INTO auth_email_codes (user_id, confirmation, code_hash, created_at) \
         SELECT id, false, 'hash', 0 FROM auth_users",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 2);
    let kept = "SELECT count(*) FROM auth_magic_link_tokens JOIN auth_magic_link_flows ON flow_id = id \
                WHERE token_hash = 'hash' AND NOT confirmation";
    let kept: i64 = sqlx::query_scalar(kept).fetch_one(&pool).await.unwrap();
    let codes: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_email_codes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!((kept, codes), (1, 0));
}

/// A ban and a client that end past the last time there is, which builds before took: each is brought to it, since
/// a later one is an error when it is read.
#[cfg(feature = "clients")]
#[tokio::test]
async fn an_end_past_the_last_time_is_brought_to_it() {
    let pool = empty().await;
    migrate(&pool, &[CLIENTS]).await.unwrap();
    sqlx::raw_sql(
        "DELETE FROM auth_migrations WHERE step = 2; \
         INSERT INTO auth_users (id, email, banned_until, created_at, updated_at) \
         VALUES (randomblob(16), 'a@b.c', 253402300799000000, 0, 0); \
         INSERT INTO auth_clients (id, user_id, name, scope, issuer, subject, created_at, expires_at) \
         SELECT randomblob(16), id, 'a', '', 'https://a.b', 'c', 0, 253402300799000000 FROM auth_users",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(migrate(&pool, &[CLIENTS]).await.unwrap(), 2);
    let held =
        "SELECT banned_until = 253402207200000000 AND expires_at = 253402207200000000 FROM auth_users, auth_clients";
    assert!(sqlx::query_scalar::<_, bool>(held).fetch_one(&pool).await.unwrap());
}

/// A database of a build that kept passkeys as webauthn-rs did: they go, with their ways in, and the
/// ceremonies that wait. A user is left with one way in at least: the address, for whom had a passkey alone.
#[cfg(feature = "passkeys")]
#[tokio::test]
async fn a_passkey_of_webauthn_rs_s_goes_and_its_user_still_has_a_way_in() {
    let pool = empty().await;
    let first = Migrations {
        steps: &PASSKEYS.steps[..1],
        ..PASSKEYS
    };
    assert_eq!(migrate(&pool, &[first]).await.unwrap(), 3);
    sqlx::raw_sql(
        "INSERT INTO auth_users (id, email, created_at, updated_at) \
         VALUES (randomblob(16), 'a@b.c', 0, 0), (randomblob(16), 'd@e.f', 0, 0); \
         INSERT INTO auth_identities (id, user_id, kind, subject, created_at) \
         SELECT randomblob(16), id, 'passkeys', 'the passkey of ' || email, 0 FROM auth_users; \
         INSERT INTO auth_identities (id, user_id, kind, subject, created_at) \
         SELECT randomblob(16), id, 'email', email, 0 FROM auth_users WHERE email = 'a@b.c'; \
         INSERT INTO auth_passkeys (identity_id, credential, sign_count, name, created_at) \
         SELECT id, '{}', 0, 'Phone', 0 FROM auth_identities WHERE kind = 'passkeys'; \
         INSERT INTO auth_passkey_challenges (id, state, created_at) VALUES (randomblob(16), '{}', 0)",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(migrate(&pool, &[PASSKEYS]).await.unwrap(), 1);
    let left = "SELECT kind || ' ' || subject FROM auth_identities JOIN auth_users ON user_id = auth_users.id \
                WHERE subject = email ORDER BY 1";
    let left: Vec<String> = sqlx::query_scalar(left).fetch_all(&pool).await.unwrap();
    assert_eq!(left, ["email a@b.c", "email d@e.f"]);
    for table in [
        "auth_passkeys",
        "auth_passkey_challenges",
        "auth_identities WHERE kind = 'passkeys'",
    ] {
        let rows = sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}"));
        let rows: i64 = sqlx::query_scalar(rows).fetch_one(&pool).await.unwrap();
        assert_eq!(rows, 0, "{table}");
    }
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
    assert_eq!(pending(&pool, &BOTH).await.unwrap_err().to_string(), refused);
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
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 6);
}

/// Two servers starting at once: each step is applied once, by one of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_migrations_at_once_apply_each_step_once() {
    let pool = empty().await;
    let (one, other) = tokio::join!(migrate(&pool, &BOTH), migrate(&pool, &BOTH));
    let (one, other) = (one.unwrap(), other.unwrap());
    assert_eq!((one + other, one.min(other)), (6, 0));
    let all = steps(&[
        ("core", 1),
        ("core", 2),
        ("email_code", 1),
        ("email_code", 2),
        ("magic_link", 1),
        ("magic_link", 2),
    ]);
    assert_eq!(recorded(&pool).await, all);
}
