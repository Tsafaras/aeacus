//! The suite every store must pass (`store::testing` and each method's part), on each backend's store,
//! each part on a database of its own: SQLite's always, PostgreSQL's when the run has one. And a store
//! with a deliberate fault, which the suite catches.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// A test reads and prepares its database as a host application does, by sqlx: the rule that a statement
// is a span is the store's (`clippy.toml`).
#![allow(clippy::disallowed_methods)]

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

    use aeacus::methods::{email_code, magic_link};
    use aeacus::store::sqlite::{self, SqliteStore};
    use aeacus::store::{Migrations, testing};
    use sqlx::SqlitePool;

    use crate::common::{sqlite_file, sqlite_pool};

    /// A store on an empty database file with these methods' tables, its pool wide enough for the
    /// suite's tasks to meet in the database, not in the pool.
    async fn store(methods: &[Migrations]) -> Option<(Arc<SqliteStore>, SqlitePool)> {
        let pool = sqlite_pool(&sqlite_file(), testing::TASKS as u32).await;
        sqlite::migrate(&pool, methods).await.unwrap();
        Some((Arc::new(SqliteStore::new(pool.clone())), pool))
    }

    /// The fault: a code deleted is put back, so the step that uses it up leaves it there.
    const CODE_KEPT: &str = "
        CREATE TRIGGER code_kept AFTER DELETE ON auth_email_codes BEGIN
            INSERT INTO auth_email_codes (user_id, confirmation, code_hash, attempts, again, session_id, created_at)
            VALUES (OLD.user_id, OLD.confirmation, OLD.code_hash, OLD.attempts, OLD.again, OLD.session_id,
                OLD.created_at);
        END";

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

    parts!(postgres);
}
