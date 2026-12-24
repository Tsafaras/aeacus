//! The suite every store must pass (`store::testing` and each method's part), on each backend's store,
//! each part on a database of its own: SQLite's always, PostgreSQL's when the run has one. And a store
//! with a deliberate fault, which the suite catches.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// A test reads and prepares its database as a host application does, by sqlx: the rule that a statement
// is a span is the store's (`clippy.toml`).
#![allow(clippy::disallowed_methods)]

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
    use aeacus::Secret;
    use aeacus::core::model::{Ban, EMAIL, Json};
    use aeacus::methods::clients::store::{Credential, NewClient};
    use aeacus::methods::oidc::store::NewLink;
    use aeacus::methods::totp::store::Sealed;
    use aeacus::store::{Grant, Link, NewSession, NewUser, Seen};
    use uuid::Uuid;

    let hash = || Secret::new(format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()));
    let (now, before) = (chrono::Utc::now(), chrono::Utc::now() - chrono::Duration::hours(1));
    let new = NewUser {
        id: Uuid::new_v4(),
        email: "user@example.test".to_owned(),
        confirmed: true,
        user_metadata: Json::new(),
        app_metadata: Json::new(),
        ban: Ban::None,
        signed_up: false,
    };
    let user = store.create_user(new, now).await.unwrap().unwrap();
    let session = NewSession {
        id: Uuid::new_v4(),
        user_id: user.id,
        refresh_token_hash: hash(),
        steps: Vec::new(),
        account_role: None,
        limit: None,
        seen: Seen::default(),
    };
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
    assert!(
        store
            .add_client(user.id, &client, 1, now)
            .await
            .unwrap()
            .client()
            .is_some()
    );

    commits_fail.await;
    let (state, browser) = (hash(), hash());
    let start = store.start_link(&link.start_hash, "provider", &state, &browser, before);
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
        (
            "a client revoked",
            store.revoke_client(user.id, client.id, now).await.is_err(),
        ),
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
    use std::sync::Arc;
    use std::time::Duration;

    use aeacus::core::model::{Ban, Json};
    use aeacus::methods::{email_code, magic_link};
    use aeacus::store::sqlite::{self, SqliteStore};
    use aeacus::store::{Migrations, NewUser, Users, testing};
    use chrono::Utc;
    use sqlx::SqlitePool;
    use uuid::Uuid;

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
                let new = NewUser {
                    id: Uuid::new_v4(),
                    email,
                    confirmed: true,
                    user_metadata: Json::new(),
                    app_metadata: Json::new(),
                    ban: Ban::None,
                    signed_up: false,
                };
                store.create_user(new, Utc::now()).await.unwrap().unwrap();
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

    /// The fault: a code deleted is put back, so the step that uses it up leaves it there.
    const CODE_KEPT: &str = "
        CREATE TRIGGER code_kept AFTER DELETE ON auth_email_codes BEGIN
            INSERT INTO auth_email_codes (user_id, confirmation, code_hash, attempts, again, session_id, created_at)
            VALUES (OLD.user_id, OLD.confirmation, OLD.code_hash, OLD.attempts, OLD.again, OLD.session_id,
                OLD.created_at);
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

    use aeacus::methods::{email_code, magic_link};
    use aeacus::store::postgres::{self, PgStore};
    use aeacus::store::{Migrations, testing};
    use sqlx::PgPool;
    use sqlx::postgres::PgPoolOptions;

    use crate::common::empty_database;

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
