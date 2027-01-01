//! PostgreSQL's schema made and kept up to date by numbered steps, each on a database of its own test:
//! from nothing, again, a method's later, a host's own, two servers at once; and what is refused
//! untouched.

use aeacus::store::Migrations;
#[cfg(feature = "clients")]
use aeacus::store::postgres::CLIENTS;
#[cfg(feature = "passkeys")]
use aeacus::store::postgres::PASSKEYS;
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
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 6);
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

/// What `migrate` would apply is counted and nothing is made, the schema least of all.
#[tokio::test]
async fn what_is_pending_is_told_and_nothing_changes() {
    let pool = empty!();
    assert_eq!(pending(&pool, &BOTH).await.unwrap(), 6);
    let made: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_namespace WHERE nspname = 'auth'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(made, 0);
    assert_eq!(migrate(&pool, &[EMAIL_CODE]).await.unwrap(), 4);
    assert_eq!(pending(&pool, &[EMAIL_CODE]).await.unwrap(), 0);
    assert_eq!(pending(&pool, &BOTH).await.unwrap(), 2);
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 2);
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
        applied = migrate(&pool, &BOTH) => assert_eq!(applied.unwrap(), 6),
        () = asking => {}
    }
}

#[tokio::test]
async fn a_method_s_tables_are_made_when_the_host_first_names_it_and_a_host_s_own_too() {
    let pool = empty!();
    // The core's alone: no method's table.
    assert_eq!(migrate(&pool, &[]).await.unwrap(), 2);
    assert!(!tables(&pool).await.contains(&"email_codes".to_owned()));
    // Codes later, then links beside them.
    assert_eq!(migrate(&pool, &[EMAIL_CODE]).await.unwrap(), 2);
    assert!(tables(&pool).await.contains(&"email_codes".to_owned()));
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 2);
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
            ("core", 2),
            ("email_code", 1),
            ("email_code", 2),
            ("fake", 1),
            ("fake", 2),
            ("magic_link", 1),
            ("magic_link", 2),
        ])
    );
}

/// A database of a build before a user's codes and links waited side by side: the link that waits is kept, with
/// its flow, and the code, which names no request, is not.
#[tokio::test]
async fn a_link_that_waits_outlives_the_step_that_lets_others_wait_beside_it() {
    let pool = empty!();
    let first = |set: Migrations| Migrations {
        steps: &set.steps[..1],
        ..set
    };
    assert_eq!(migrate(&pool, &BOTH.map(first)).await.unwrap(), 4);
    sqlx::raw_sql(
        "INSERT INTO auth.users (id, email, banned_until, created_at, updated_at) \
         VALUES (gen_random_uuid(), 'a@b.c', 'epoch', now(), now()); \
         INSERT INTO auth.magic_link_flows (id, user_id, code_challenge, created_at) \
         SELECT gen_random_uuid(), id, 'challenge', now() FROM auth.users; \
         INSERT INTO auth.magic_link_tokens (user_id, confirmation, token_hash, flow_id, created_at) \
         SELECT user_id, false, 'hash', id, now() FROM auth.magic_link_flows; \
         INSERT INTO auth.email_codes (user_id, confirmation, code_hash, created_at) \
         SELECT id, false, 'hash', now() FROM auth.users",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(migrate(&pool, &BOTH).await.unwrap(), 2);
    let kept = "SELECT count(*) FROM auth.magic_link_tokens JOIN auth.magic_link_flows ON flow_id = id \
                WHERE token_hash = 'hash' AND NOT confirmation";
    let kept: i64 = sqlx::query_scalar(kept).fetch_one(&pool).await.unwrap();
    let codes: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.email_codes")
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
    let pool = empty!();
    migrate(&pool, &[CLIENTS]).await.unwrap();
    sqlx::raw_sql(
        "DELETE FROM auth.migrations WHERE step = 2; \
         INSERT INTO auth.users (id, email, banned_until, created_at, updated_at) \
         VALUES (gen_random_uuid(), 'a@b.c', '9999-12-31T23:59:59Z', now(), now()); \
         INSERT INTO auth.clients (id, user_id, name, scope, issuer, subject, created_at, expires_at) \
         SELECT gen_random_uuid(), id, 'a', '', 'https://a.b', 'c', now(), '9999-12-31T23:59:59Z' FROM auth.users",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(migrate(&pool, &[CLIENTS]).await.unwrap(), 2);
    let held = "SELECT banned_until = '9999-12-30T22:00:00Z' AND expires_at = '9999-12-30T22:00:00Z' FROM auth.users, auth.clients";
    assert!(sqlx::query_scalar::<_, bool>(held).fetch_one(&pool).await.unwrap());
}

/// A database of a build that kept passkeys as webauthn-rs did: they go, with their ways in, and the
/// ceremonies that wait. A user is left with one way in at least: the address, for whom had a passkey alone.
#[cfg(feature = "passkeys")]
#[tokio::test]
async fn a_passkey_of_webauthn_rs_s_goes_and_its_user_still_has_a_way_in() {
    let pool = empty!();
    let first = Migrations {
        steps: &PASSKEYS.steps[..1],
        ..PASSKEYS
    };
    assert_eq!(migrate(&pool, &[first]).await.unwrap(), 3);
    sqlx::raw_sql(
        "INSERT INTO auth.users (id, email, banned_until, created_at, updated_at) \
         VALUES (gen_random_uuid(), 'a@b.c', 'epoch', now(), now()), (gen_random_uuid(), 'd@e.f', 'epoch', now(), now()); \
         INSERT INTO auth.identities (id, user_id, kind, subject, created_at) \
         SELECT gen_random_uuid(), id, 'passkeys', 'the passkey of ' || email, now() FROM auth.users; \
         INSERT INTO auth.identities (id, user_id, kind, subject, created_at) \
         SELECT gen_random_uuid(), id, 'email', email, now() FROM auth.users WHERE email = 'a@b.c'; \
         INSERT INTO auth.passkeys (identity_id, credential, sign_count, name, created_at) \
         SELECT id, '{}', 0, 'Phone', now() FROM auth.identities WHERE kind = 'passkeys'; \
         INSERT INTO auth.passkey_challenges (id, state, created_at) VALUES (gen_random_uuid(), '{}', now())",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(migrate(&pool, &[PASSKEYS]).await.unwrap(), 1);
    let left = "SELECT kind || ' ' || subject FROM auth.identities JOIN auth.users ON user_id = auth.users.id \
                WHERE subject = email ORDER BY 1";
    let left: Vec<String> = sqlx::query_scalar(left).fetch_all(&pool).await.unwrap();
    assert_eq!(left, ["email a@b.c", "email d@e.f"]);
    for table in [
        "auth.passkeys",
        "auth.passkey_challenges",
        "auth.identities WHERE kind = 'passkeys'",
    ] {
        let rows = sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}"));
        let rows: i64 = sqlx::query_scalar(rows).fetch_one(&pool).await.unwrap();
        assert_eq!(rows, 0, "{table}");
    }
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
    assert_eq!((one + other, one.min(other)), (6, 0));
    assert_eq!(
        recorded(&pool).await,
        steps(&[
            ("core", 1),
            ("core", 2),
            ("email_code", 1),
            ("email_code", 2),
            ("magic_link", 1),
            ("magic_link", 2)
        ])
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
    assert_eq!(applied.expect("the lock is still held").unwrap(), 4);
}
