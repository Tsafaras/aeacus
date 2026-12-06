//! The suite every store must pass (`store::testing` and each method's part), on `PgStore`, each part
//! on a database of its own; and a store with a deliberate fault, which the suite catches.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use aeacus::methods::{email_code, magic_link};
use aeacus::store::postgres::{self, PgStore};
use aeacus::store::{Migrations, testing};
use common::*;
use sqlx::postgres::PgPoolOptions;

/// A store on an empty database with these methods' tables, its pool wide enough for the suite's tasks
/// to meet in the database, not in the pool.
async fn store(methods: &[Migrations]) -> Option<(Arc<PgStore>, sqlx::PgPool)> {
    let Some(narrow) = empty_database().await else {
        eprintln!("skipped: AUTH_TEST_DATABASE_URL is not set");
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

macro_rules! store {
    ($($methods:expr),*) => {
        match store(&[$($methods),*]).await {
            Some(store) => store,
            None => return,
        }
    };
}

#[tokio::test(flavor = "multi_thread")]
async fn the_core() {
    testing::suite(store!().0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn email_codes() {
    email_code::store::testing::suite(store!(postgres::EMAIL_CODE).0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn magic_links() {
    magic_link::store::testing::suite(store!(postgres::MAGIC_LINK).0).await;
}

#[cfg(feature = "totp")]
#[tokio::test(flavor = "multi_thread")]
async fn totp() {
    aeacus::methods::totp::store::testing::suite(store!(postgres::TOTP).0).await;
}

#[cfg(feature = "passkeys")]
#[tokio::test(flavor = "multi_thread")]
async fn passkeys() {
    aeacus::methods::passkeys::store::testing::suite(store!(postgres::PASSKEYS).0).await;
}

#[cfg(feature = "oidc")]
#[tokio::test(flavor = "multi_thread")]
async fn oidc() {
    aeacus::methods::oidc::store::testing::suite(store!(postgres::OIDC).0).await;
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

#[tokio::test(flavor = "multi_thread")]
async fn a_store_whose_code_can_be_used_twice_fails_the_suite() {
    let (store, pool) = store!(postgres::EMAIL_CODE);
    sqlx::raw_sql(CODE_KEPT).execute(&pool).await.unwrap();
    let suite = tokio::spawn(email_code::store::testing::suite(store));
    let failure = suite.await.expect_err("the suite passed a code that can be used twice");
    let said = failure.into_panic();
    let said = said.downcast_ref::<String>().expect("the failure says why");
    assert!(said.contains("a code was used"), "{said}");
}

/// The same suite on `SqliteStore`, each part on a database file of its own, which needs no server.
#[cfg(feature = "sqlite")]
mod on_sqlite {
    use std::sync::Arc;

    use aeacus::methods::{email_code, magic_link};
    use aeacus::store::sqlite::{self, SqliteStore};
    use aeacus::store::{Migrations, testing};
    use uuid::Uuid;

    async fn store(methods: &[Migrations]) -> Arc<SqliteStore> {
        let file = std::env::temp_dir().join(format!("aeacus-test-{}.db", Uuid::new_v4().simple()));
        let url = format!("sqlite://{}", file.display());
        let pool = sqlite::connect(&url, testing::TASKS as u32).await.unwrap();
        sqlite::migrate(&pool, methods).await.unwrap();
        Arc::new(SqliteStore::new(pool))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_core() {
        testing::suite(store(&[]).await).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn email_codes() {
        email_code::store::testing::suite(store(&[sqlite::EMAIL_CODE]).await).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn magic_links() {
        magic_link::store::testing::suite(store(&[sqlite::MAGIC_LINK]).await).await;
    }

    #[cfg(feature = "totp")]
    #[tokio::test(flavor = "multi_thread")]
    async fn totp() {
        aeacus::methods::totp::store::testing::suite(store(&[sqlite::TOTP]).await).await;
    }

    #[cfg(feature = "passkeys")]
    #[tokio::test(flavor = "multi_thread")]
    async fn passkeys() {
        aeacus::methods::passkeys::store::testing::suite(store(&[sqlite::PASSKEYS]).await).await;
    }

    #[cfg(feature = "oidc")]
    #[tokio::test(flavor = "multi_thread")]
    async fn oidc() {
        aeacus::methods::oidc::store::testing::suite(store(&[sqlite::OIDC]).await).await;
    }
}
