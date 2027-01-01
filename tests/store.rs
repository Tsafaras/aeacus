//! The suite every store must pass (`store::testing` and each method's part), on each backend's store,
//! each part on a database of its own: SQLite's always, PostgreSQL's when the run has one. And a store
//! with a deliberate fault, which the suite catches.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// A test reads and prepares its database as a host application does, by sqlx: the rule that a statement
// is a span is the store's (`clippy.toml`).
#![allow(clippy::disallowed_methods)]

use aeacus::Secret;
use aeacus::core::error::StoreError;
use aeacus::core::model::{Ban, Json, User};
use aeacus::methods::email_code::store::EmailCodeStore;
use aeacus::store::{Grant, NewSession, NewUser, Seen, SignOutScope, Store, Users};
use jiff::Timestamp;
use uuid::Uuid;

use crate::common::entry;

/// A user to make, its address confirmed.
fn new_user(email: &str) -> NewUser {
    NewUser {
        id: Uuid::new_v4(),
        email: email.to_owned(),
        confirmed: true,
        user_metadata: Json::new(),
        app_metadata: Json::new(),
        ban: Ban::None,
        signed_up: false,
    }
}

/// The user made.
async fn make(store: &impl Users, email: &str) -> Result<Option<User>, StoreError> {
    store
        .create_user(new_user(email), Timestamp::now(), entry("user_created"))
        .await
}

/// The hash of a secret nobody was given.
fn hash() -> Secret<String> {
    Secret::new(format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()))
}

/// A session to make for a user.
fn new_session(user_id: Uuid) -> NewSession {
    NewSession {
        id: Uuid::new_v4(),
        user_id,
        refresh_token_hash: hash(),
        steps: Vec::new(),
        account_role: None,
        limit: None,
        seen: Seen::default(),
        entry: entry("signed_in"),
    }
}

/// A sign-in, a sign-out and a deletion on a database that takes no audit entry until `taken_again`: none
/// is done, for what is done and its entry are one step, and nothing of them is left behind.
async fn nothing_is_done_without_its_entry<S>(
    store: &S,
    refused: impl Future<Output = ()>,
    taken_again: impl Future<Output = ()>,
) where
    S: Store + EmailCodeStore,
{
    let now = Timestamp::now();
    let user = store.create_user(new_user("user@example.test"), now, entry("user_created"));
    let user = user.await.unwrap().unwrap();
    let sign_in = async |(request, code): (&Secret<String>, &Secret<String>)| {
        let session = new_session(user.id);
        let id = session.id;
        let made = store.redeem_code(request, code, false, Grant::Session(session), now);
        made.await.map(|made| made.map(|_| id))
    };
    let (request, first, second) = (hash(), hash(), hash());
    store.save_code(&request, &user, &first, None, now).await.unwrap();
    let session = sign_in((&request, &first)).await.unwrap().unwrap();
    store.save_code(&request, &user, &second, None, now).await.unwrap();
    let sign_out = || store.sign_out(user.id, session, SignOutScope::Local, entry("signed_out"));

    refused.await;
    assert!(sign_in((&request, &second)).await.is_err(), "a sign-in with no entry");
    assert!(sign_out().await.is_err(), "a sign-out with no entry");
    let deleted = store.delete_user(user.id, entry("user_deleted")).await;
    assert!(deleted.is_err(), "a deletion with no entry");
    let kept = store.sessions(user.id).await.unwrap();
    assert_eq!(kept.len(), 1, "the session made before, and no other");

    taken_again.await;
    assert!(
        sign_in((&request, &second)).await.unwrap().is_ok(),
        "the code was used up"
    );
    assert_eq!(sign_out().await.unwrap(), 1);
    assert!(store.delete_user(user.id, entry("user_deleted")).await.unwrap());
}

/// Every write that answers from the row it wrote and has no transaction of its own, on a database whose
/// commits fail from `commits_fail` on: none may answer as if it were done.
#[cfg(all(feature = "clients", feature = "oidc", feature = "passkeys", feature = "totp"))]
async fn a_row_not_committed_is_not_answered<S>(store: &S, commits_fail: impl Future<Output = ()>)
where
    S: aeacus::store::Store
        + aeacus::methods::clients::store::ClientStore
        + aeacus::methods::oidc::store::OidcStore
        + aeacus::methods::passkeys::store::PasskeyStore
        + aeacus::methods::totp::store::TotpStore,
{
    use aeacus::core::model::EMAIL;
    use aeacus::methods::clients::store::{Credential, NewClient};
    use aeacus::methods::oidc::store::NewLink;
    use aeacus::methods::totp::store::Sealed;
    use aeacus::store::Link;

    let (now, before) = (Timestamp::now(), Timestamp::now() - std::time::Duration::from_hours(1));
    let user = store.create_user(new_user("user@example.test"), now, entry("user_created"));
    let user = user.await.unwrap().unwrap();
    let session = new_session(user.id);
    let own = Link {
        kind: EMAIL.to_owned(),
        subject: user.email.clone(),
        email: None,
        sign_up: None,
    };
    let made = store.link_identity(own, Grant::Session(session.clone()), now).await;
    assert!(made.unwrap().is_some());

    let secret = Sealed {
        key_id: "key".to_owned(),
        secret: vec![1],
    };
    assert!(store.save_secret(user.id, &secret, now).await.unwrap());
    let challenge = Uuid::new_v4();
    let state = serde_json::json!({});
    store
        .save_challenge(challenge, Some(user.id), &state, now)
        .await
        .unwrap();
    let link = NewLink {
        id: Uuid::new_v4(),
        start_hash: hash(),
        user_id: user.id,
        session_id: session.id,
        provider: "provider".to_owned(),
        code_challenge: hash(),
        redirect_to: "https://app.example.test".to_owned(),
    };
    store.save_link(&link, now).await.unwrap();
    let client = NewClient {
        id: Uuid::new_v4(),
        name: "deploys".to_owned(),
        scope: vec!["deploy".to_owned()],
        credential: Credential::Key(serde_json::json!({})),
        expires_at: None,
    };
    let added = store.add_client(user.id, &client, 1, now, entry("client_added"));
    assert!(added.await.unwrap().client().is_some());

    commits_fail.await;
    let (state, browser) = (hash(), hash());
    let start = store.start_link(&link.start_hash, "provider", &state, &browser, before);
    let revoke = store.revoke_client(user.id, client.id, now, entry("client_revoked"));
    let refused = [
        (
            "a try counted",
            store.attempt(user.id, None, now, before).await.is_err(),
        ),
        (
            "a challenge taken",
            store.take_challenge(challenge, user.id).await.is_err(),
        ),
        ("a link started", start.await.is_err()),
        ("a client revoked", revoke.await.is_err()),
    ];
    let answered: Vec<&str> = refused
        .iter()
        .filter(|(_, refused)| !refused)
        .map(|(what, _)| *what)
        .collect();
    assert!(answered.is_empty(), "not committed, and answered as done: {answered:?}");
}

/// The suite's parts, each a test, on the store that `store` makes with the tables of a backend's
/// methods; a part is skipped when `store` has no database to make one on.
macro_rules! parts {
    ($backend:ident) => {
        #[tokio::test(flavor = "multi_thread")]
        async fn the_core() {
            let Some((store, _)) = store(&[]).await else {
                return;
            };
            testing::suite(store).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn email_codes() {
            let Some((store, _)) = store(&[$backend::EMAIL_CODE]).await else {
                return;
            };
            email_code::store::testing::suite(store).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn magic_links() {
            let Some((store, _)) = store(&[$backend::MAGIC_LINK]).await else {
                return;
            };
            magic_link::store::testing::suite(store).await;
        }

        #[cfg(feature = "totp")]
        #[tokio::test(flavor = "multi_thread")]
        async fn totp() {
            let Some((store, _)) = store(&[$backend::TOTP]).await else {
                return;
            };
            aeacus::methods::totp::store::testing::suite(store).await;
        }

        #[cfg(feature = "passkeys")]
        #[tokio::test(flavor = "multi_thread")]
        async fn passkeys() {
            let Some((store, _)) = store(&[$backend::PASSKEYS]).await else {
                return;
            };
            aeacus::methods::passkeys::store::testing::suite(store).await;
        }

        #[cfg(feature = "oidc")]
        #[tokio::test(flavor = "multi_thread")]
        async fn oidc() {
            let Some((store, _)) = store(&[$backend::OIDC]).await else {
                return;
            };
            aeacus::methods::oidc::store::testing::suite(store).await;
        }

        #[cfg(feature = "clients")]
        #[tokio::test(flavor = "multi_thread")]
        async fn clients() {
            let Some((store, _)) = store(&[$backend::CLIENTS]).await else {
                return;
            };
            aeacus::methods::clients::store::testing::suite(store).await;
        }

        /// A database answers with the row a statement wrote before it commits, and a commit can fail: for
        /// a host's constraint that is checked then, as here, or a full disk.
        #[cfg(all(feature = "clients", feature = "oidc", feature = "passkeys", feature = "totp"))]
        #[tokio::test(flavor = "multi_thread")]
        async fn a_write_whose_commit_fails_is_refused() {
            let methods = [
                $backend::CLIENTS,
                $backend::OIDC,
                $backend::PASSKEYS,
                $backend::TOTP,
            ];
            let Some((store, pool)) = store(&methods).await else {
                return;
            };
            let commits_fail = async {
                sqlx::raw_sql(COMMITS_FAIL).execute(&pool).await.unwrap();
            };
            crate::store::a_row_not_committed_is_not_answered(&*store, commits_fail).await;
        }

        /// An audit log that can't be written stops what it would tell of, and loses nothing of it.
        #[tokio::test(flavor = "multi_thread")]
        async fn what_cannot_be_told_is_not_done() {
            let Some((store, pool)) = store(&[$backend::EMAIL_CODE]).await else {
                return;
            };
            let run = async |sql: &'static str| {
                sqlx::raw_sql(sql).execute(&pool).await.unwrap();
            };
            let (refused, taken_again) = (run(ENTRIES_REFUSED), run(ENTRIES_TAKEN));
            crate::store::nothing_is_done_without_its_entry(&*store, refused, taken_again).await;
        }

        /// The suite must fail a store whose code can be used twice, and say so.
        #[tokio::test(flavor = "multi_thread")]
        async fn a_store_whose_code_can_be_used_twice_fails_the_suite() {
            let Some((store, pool)) = store(&[$backend::EMAIL_CODE]).await else {
                return;
            };
            sqlx::raw_sql(CODE_KEPT).execute(&pool).await.unwrap();
            let suite = tokio::spawn(email_code::store::testing::suite(store));
            let failure = suite
                .await
                .expect_err("the suite passed a code that can be used twice");
            let said = failure.into_panic();
            let said = said.downcast_ref::<String>().expect("the failure says why");
            assert!(said.contains("a code was used"), "{said}");
        }
    };
}

mod on_sqlite {
    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::Duration;

    use aeacus::core::error::StoreError;
    use aeacus::methods::{email_code, magic_link};
    use aeacus::store::sqlite::{self, SqliteStore};
    use aeacus::store::{Migrations, Users, testing};
    use sqlx::SqlitePool;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

    use super::make;
    use crate::common::{TestStore, sqlite_file, sqlite_pool};

    /// A store on an empty database file with these methods' tables: a store to each call, and a pool
    /// wide enough, for the suite's tasks to meet in the database, not in a store's turns or in the pool.
    async fn store(methods: &[Migrations]) -> Option<(Arc<TestStore>, SqlitePool)> {
        let pool = sqlite_pool(&sqlite_file(), testing::TASKS as u32).await;
        sqlite::migrate(&pool, methods).await.unwrap();
        Some((Arc::new(TestStore::SqliteApart(pool.clone())), pool))
    }

    /// SQLite has no order for its writers: one that keeps finding the lock taken fails, however short
    /// the others' writes. A store's take turns, and those waiting hold no connection a reader needs.
    #[tokio::test]
    async fn a_store_s_writers_take_turns_and_leave_a_connection_to_readers() {
        let url = sqlite_file();
        let pool = sqlite_pool(&url, 2).await;
        sqlite::migrate(&pool, &[]).await.unwrap();
        let store = SqliteStore::new(pool.clone());
        let email = |n: usize| format!("writer-{n}@example.test");

        // Another process writes: the first of the store's writers waits for it, the others for theirs.
        let other = sqlite_pool(&url, 1).await;
        let held = other.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let write = |n| {
            let (store, email) = (store.clone(), email(n));
            tokio::spawn(async move {
                make(&store, &email).await.unwrap().unwrap();
            })
        };
        let writers: Vec<_> = (0..6).map(write).collect();
        // This runtime has one thread, and starts them in this order.
        tokio::task::yield_now().await;

        let read = tokio::time::timeout(Duration::from_secs(2), store.user_by_email("nobody@example.test"));
        assert!(
            read.await.expect("a reader waited for the writers").unwrap().is_none(),
            "nobody has that address"
        );
        held.rollback().await.unwrap();
        for writer in writers {
            writer.await.unwrap();
        }
        let written: Vec<String> = sqlx::query_scalar("SELECT email FROM auth_users ORDER BY rowid")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(written, (0..6).map(email).collect::<Vec<_>>());
    }

    /// A host's own write in the file takes its turn too: the store's wait for it, and leave a connection to
    /// readers. Dropped before its commit, it changes nothing and gives its turn up.
    #[tokio::test]
    async fn a_host_s_write_takes_its_turn_among_the_store_s() {
        let pool = sqlite_pool(&sqlite_file(), 2).await;
        sqlite::migrate(&pool, &[]).await.unwrap();
        let store = SqliteStore::new(pool.clone());
        let made = |email| {
            let store = store.clone();
            tokio::spawn(async move { make(&store, email).await })
        };
        let things = || sqlx::query_scalar::<_, i64>("SELECT count(*) FROM things").fetch_one(&pool);

        let mut mine = store.write().await.unwrap();
        let table = sqlx::query("CREATE TABLE things (id INTEGER)");
        table.execute(&mut *mine).await.unwrap();
        let waiting = made("after@example.test");
        tokio::task::yield_now().await;
        assert!(store.user_by_email("after@example.test").await.unwrap().is_none());
        assert!(!waiting.is_finished());
        let insert = || sqlx::query("INSERT INTO things VALUES (1)");
        insert().execute(&mut *mine).await.unwrap();
        mine.commit().await.unwrap();
        assert!(waiting.await.unwrap().unwrap().is_some());
        assert_eq!(things().await.unwrap(), 1);

        let mut dropped = store.write().await.unwrap();
        insert().execute(&mut *dropped).await.unwrap();
        drop(dropped);
        assert!(made("next@example.test").await.unwrap().unwrap().is_some());
        assert_eq!(things().await.unwrap(), 1);
    }

    /// A write that finds the lock taken or has no turn in time, and a read that finds no connection, are told
    /// as what may be asked again.
    #[tokio::test]
    async fn a_store_that_cannot_be_asked_now_says_so() {
        let url = sqlite_file();
        let other = sqlite_pool(&url, 1).await;
        sqlite::migrate(&other, &[]).await.unwrap();
        let soon = Duration::from_millis(50);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .acquire_timeout(soon)
            .connect_with(SqliteConnectOptions::from_str(&url).unwrap().busy_timeout(soon))
            .await
            .unwrap();
        let store = SqliteStore::new(pool.clone());

        let held = other.begin_with("BEGIN IMMEDIATE").await.unwrap();
        let late = make(&store, "late@example.test").await;
        assert!(matches!(late, Err(StoreError::Unavailable(_))), "{late:?}");
        held.rollback().await.unwrap();
        let mine = store.write().await.unwrap();
        let late = make(&store, "late@example.test").await;
        assert!(matches!(late, Err(StoreError::Unavailable(_))), "{late:?}");
        drop(mine);
        let held = pool.acquire().await.unwrap();
        let late = store.user_by_email("late@example.test").await;
        assert!(matches!(late, Err(StoreError::Unavailable(_))), "{late:?}");
        drop(held);
        let made = make(&store, "late@example.test").await;
        assert!(made.unwrap().is_some());
    }

    /// An audit log that takes no entry, as a full disk or a host's own rule makes it, and one that does.
    const ENTRIES_REFUSED: &str = "
        CREATE TRIGGER refused BEFORE INSERT ON auth_audit_log_entries BEGIN SELECT RAISE(ABORT, 'refused'); END";
    const ENTRIES_TAKEN: &str = "DROP TRIGGER refused";

    /// The fault: a code deleted is put back, so the step that uses it up leaves it there.
    const CODE_KEPT: &str = "
        CREATE TRIGGER code_kept AFTER DELETE ON auth_email_codes BEGIN
            INSERT INTO auth_email_codes (request_hash, user_id, code_hash, attempts, session_id, created_at)
            VALUES (OLD.request_hash, OLD.user_id, OLD.code_hash, OLD.attempts, OLD.session_id, OLD.created_at);
        END";

    /// A host's note of each change, which refers to a row that is not there: found as the change commits.
    #[cfg(all(feature = "clients", feature = "oidc", feature = "passkeys", feature = "totp"))]
    const COMMITS_FAIL: &str = "
        CREATE TABLE things (id INTEGER PRIMARY KEY);
        CREATE TABLE notes (thing INTEGER NOT NULL REFERENCES things DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER a AFTER UPDATE ON auth_clients BEGIN INSERT INTO notes VALUES (1); END;
        CREATE TRIGGER b AFTER UPDATE ON auth_oidc_flows BEGIN INSERT INTO notes VALUES (1); END;
        CREATE TRIGGER c AFTER DELETE ON auth_passkey_challenges BEGIN INSERT INTO notes VALUES (1); END;
        CREATE TRIGGER d AFTER UPDATE ON auth_totp_secrets BEGIN INSERT INTO notes VALUES (1); END;
    ";

    parts!(sqlite);
}

#[cfg(feature = "postgres")]
mod on_postgres {
    use std::sync::Arc;
    use std::time::Duration;

    use aeacus::core::error::StoreError;
    use aeacus::methods::{email_code, magic_link};
    use aeacus::store::postgres::{self, PgStore};
    use aeacus::store::{Migrations, Users, testing};
    use sqlx::PgPool;
    use sqlx::postgres::PgPoolOptions;

    use super::make;
    use crate::common::{empty_database, entry};

    /// A store on an empty database with these methods' tables, its pool as wide as SQLite's.
    async fn store(methods: &[Migrations]) -> Option<(Arc<PgStore>, PgPool)> {
        let Some(narrow) = empty_database().await else {
            eprintln!("skipped: AUTH_TEST_DATABASE_URL names no PostgreSQL that answers");
            return None;
        };
        let pool = PgPoolOptions::new()
            .max_connections(testing::TASKS as u32)
            .connect_with((*narrow.connect_options()).clone())
            .await
            .unwrap();
        postgres::migrate(&pool, methods).await.unwrap();
        Some((Arc::new(PgStore::new(pool.clone())), pool))
    }

    /// A statement whose server stops, and one that finds no connection, are told as what may be asked
    /// again.
    #[tokio::test]
    async fn a_store_that_cannot_be_asked_now_says_so() {
        let Some((store, pool)) = store(&[]).await else { return };
        let user = make(&*store, "user@example.test").await;
        let id = user.unwrap().unwrap().id;

        // The deletion waits for the user's row, and its connection is ended meanwhile.
        let mut held = pool.begin().await.unwrap();
        let lock = sqlx::query("SELECT 1 FROM auth.users WHERE id = $1 FOR UPDATE").bind(id);
        lock.execute(&mut *held).await.unwrap();
        let deleting = tokio::spawn({
            let store = store.clone();
            async move { store.delete_user(id, entry("user_deleted")).await }
        });
        let end = "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
                   WHERE datname = current_database() AND wait_event_type = 'Lock'";
        let ended = async {
            while sqlx::query(end).execute(&pool).await.unwrap().rows_affected() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), ended)
            .await
            .expect("the deletion never waited");
        let stopped = deleting.await.unwrap();
        assert!(matches!(stopped, Err(StoreError::Unavailable(_))), "{stopped:?}");
        held.rollback().await.unwrap();

        pool.close().await;
        let late = store.user_by_email("user@example.test").await;
        assert!(matches!(late, Err(StoreError::Unavailable(_))), "{late:?}");
    }

    /// An audit log that takes no entry, as a full disk or a host's own rule makes it, and one that does.
    const ENTRIES_REFUSED: &str = "ALTER TABLE auth.audit_log_entries ADD CONSTRAINT refused CHECK (false) NOT VALID";
    const ENTRIES_TAKEN: &str = "ALTER TABLE auth.audit_log_entries DROP CONSTRAINT refused";

    /// The fault: a code deleted is put back, so the step that uses it up leaves it there.
    const CODE_KEPT: &str = r#"
        CREATE FUNCTION auth.code_kept() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO auth.email_codes SELECT OLD.*;
            RETURN NULL;
        END $$;
        CREATE TRIGGER code_kept AFTER DELETE ON auth.email_codes FOR EACH ROW
        WHEN (pg_trigger_depth() = 0) EXECUTE FUNCTION auth.code_kept();
    "#;

    /// A host's note of each change, which refers to a row that is not there: found as the change commits.
    #[cfg(all(feature = "clients", feature = "oidc", feature = "passkeys", feature = "totp"))]
    const COMMITS_FAIL: &str = r#"
        CREATE TABLE things (id integer PRIMARY KEY);
        CREATE TABLE notes (thing integer NOT NULL REFERENCES things DEFERRABLE INITIALLY DEFERRED);
        CREATE FUNCTION note() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO public.notes VALUES (1);
            RETURN NULL;
        END $$;
        CREATE TRIGGER a AFTER UPDATE ON auth.clients FOR EACH ROW EXECUTE FUNCTION note();
        CREATE TRIGGER b AFTER UPDATE ON auth.oidc_flows FOR EACH ROW EXECUTE FUNCTION note();
        CREATE TRIGGER c AFTER DELETE ON auth.passkey_challenges FOR EACH ROW EXECUTE FUNCTION note();
        CREATE TRIGGER d AFTER UPDATE ON auth.totp_secrets FOR EACH ROW EXECUTE FUNCTION note();
    "#;

    parts!(postgres);
}
