//! What the API's tests share: a database of a file's own on each backend, with the crate's tables and
//! a host application's ties, a server on it with the ways to sign in a test names, an outbox for its
//! e-mail, a clock to move, and its callers.
//!
//! Each test of `each/` runs once on each backend, its file a module `sqlite` and a module `postgres` of
//! the root ([`Backend::of`]), each with a database of its own: on SQLite always, in a file of the
//! run's own, and on PostgreSQL when `AUTH_TEST_DATABASE_URL` names a server. A test reads what the store
//! keeps through [`Db`], never in a backend's own SQL.

#![allow(dead_code)] // each test binary uses its own part of this

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

pub use aeacus::SignUp;
use aeacus::core::allow::AllowList;
use aeacus::core::audit::{AuditEntry, Who};
use aeacus::core::emails::{Emails, Layout};
use aeacus::core::model::Json;
use aeacus::core::ports::{
    Background, ClaimsHook, Clock, Email, Invitations, LogoutReceiver, Mailer, NoHook, SystemClock, Undelivered, Work,
};
use aeacus::core::redirect::Pattern;
use aeacus::core::service::Required;
#[cfg(feature = "postgres")]
use aeacus::store::postgres::{self, PgFunctionHook, PgStore};
use aeacus::store::sqlite::{self, SqliteStore};
use aeacus::{
    AuthConfig, AuthService, EmailCode, EmailCodeSettings, JwkKeys, MagicLink, MagicLinkSettings, SecondStep, Secret,
    SignInMethod,
};
use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::{SignedDuration, Timestamp};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p256::pkcs8::EncodePrivateKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteRow, SqliteSynchronous};
use sqlx::{AssertSqlSafe, Row, SqlitePool, TypeInfo, ValueRef};
#[cfg(feature = "postgres")]
use sqlx::{Connection, PgConnection, PgPool};
use tower::ServiceExt;
use uuid::Uuid;

#[cfg(feature = "clients")]
pub mod clients;
mod hook;
pub mod leaks;
#[cfg(feature = "oidc")]
pub mod provider;
pub mod tokens;
#[cfg(feature = "totp")]
pub mod totp;

// Keys made for these tests alone.
pub const JWKS: &str = r#"[{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","ext":true,
    "key_ops":["sign","verify"],"kid":"test-key",
    "x":"HCkVNR7H6BAdImSpnd73A1TFPisSYhrgQPwwVN8nR-g","y":"AGOWOW9RctX_7OvRkQ1xESoGauEwa9dVuC8M8br1910",
    "d":"pXfD-pIgKMJ-Gk8LFNLVaD5h1FN2URD2Muie43OC5is"}]"#;
pub const PRIVATE_PART: &str = "pXfD-pIgKMJ-Gk8LFNLVaD5h1FN2URD2Muie43OC5is";
/// Someone else's key, under the same name.
pub const STRANGER_JWKS: &str = r#"[{"kty":"EC","crv":"P-256","alg":"ES256","key_ops":["sign"],"kid":"test-key",
    "x":"DPU9aAv_WagO-i9PYJkZkkAGe7mN_hgOSFACamj-2is","y":"A1SwoRdwSDeyHhZxDH6MPFwK1vdFlFfVKyzgnZBWawE",
    "d":"ONSDjAM98yh2A6uSmgELHQVbMLun9cbdb0Dx2WDnku8"}]"#;
/// The host's own key, which signs its admin keys: the server is given its public half alone.
pub const ADMIN_JWKS: &str = r#"[{"kty":"EC","crv":"P-256","alg":"ES256","key_ops":["sign"],"kid":"admin-key",
    "x":"9dHXiKjvLo3junUSPmPdzMsfWOxHXmB3WcMJddlIMA4","y":"brdsD4-vDG9Drs7hWMQykJaCAS4Q6cD-PBA2XUn4fT0",
    "d":"m8no4Js-kT5UuWJ-2JPhUXNjGBz6F1M2ubqIbJsh9VI"}]"#;
pub const ADMIN_PRIVATE_PART: &str = "m8no4Js-kT5UuWJ-2JPhUXNjGBz6F1M2ubqIbJsh9VI";
/// Its private part.
pub const STRANGER_PART: &str = "ONSDjAM98yh2A6uSmgELHQVbMLun9cbdb0Dx2WDnku8";
pub const ISSUER: &str = "https://auth.example.test/auth/v1";
pub const SITE: &str = "http://localhost:8080";
/// What the host's services call themselves: the tokens' `aud`.
pub const AUDIENCE: &str = "https://api.example.test";
pub const LANDING: &str = "http://localhost:8080/auth/callback";

/// A backend the tests run on, and the module of tests that runs on it: a copy of a file of `each/`,
/// which has a database of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    #[cfg(feature = "postgres")]
    Postgres(&'static str),
    Sqlite(&'static str),
}

impl Backend {
    /// The backend a copy of the tests runs on, by its module's path: `postgres`, or else `sqlite`.
    pub const fn of(module: &'static str) -> Self {
        let (path, name) = (module.as_bytes(), b"postgres");
        let mut same = path.len() >= name.len();
        let mut at = 0;
        while same && at < name.len() {
            same = path[path.len() - name.len() + at] == name[at];
            at += 1;
        }
        match same {
            #[cfg(feature = "postgres")]
            true => Self::Postgres(module),
            _ => Self::Sqlite(module),
        }
    }

    pub fn is_postgres(self) -> bool {
        !matches!(self, Self::Sqlite(_))
    }
}

/// The store of a test's server, on either backend, with the pool it is on: each store trait passed on
/// to the backend's own ([`stored`]).
#[derive(Debug, Clone)]
pub enum TestStore {
    #[cfg(feature = "postgres")]
    Postgres(PgStore, PgPool),
    Sqlite(SqliteStore, SqlitePool),
    /// SQLite's, a store to each call, as calls of as many processes: the writers of one store take turns
    /// in it, and these meet in the database.
    SqliteApart(SqlitePool),
}

impl TestStore {
    /// The run's database the store is on, for what a test changes behind its back: on the store's own
    /// pool, since a pool to a call is a connection made to a call.
    pub fn db(&self) -> Db {
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(_, pool) => Db::Postgres(pool.clone()),
            Self::Sqlite(_, pool) | Self::SqliteApart(pool) => Db::Sqlite(pool.clone()),
        }
    }
}

/// A store that is never reached: for a server that is made, and not asked.
pub fn unreached_store() -> TestStore {
    let pool = SqlitePool::connect_lazy("sqlite:///nowhere/aeacus.db").unwrap();
    TestStore::Sqlite(SqliteStore::new(pool.clone()), pool)
}

/// An audit entry for a step a test asks of the store itself, about nobody.
pub fn entry(action: &'static str) -> AuditEntry {
    AuditEntry {
        at: Timestamp::now(),
        action,
        who: Who::Unknown,
        reason: None,
        details: Json::new(),
        address: None,
    }
}

/// Implements store traits for [`TestStore`], each method passed on to the backend's store: the traits'
/// methods are listed as `fn name(arg: Type) -> Answer;`.
#[macro_export]
macro_rules! stored {
    ($($store:path { $(fn $name:ident($($arg:ident: $ty:ty),*) -> $answer:ty;)* })*) => {$(
        #[async_trait::async_trait]
        impl $store for $crate::common::TestStore {
            $(async fn $name(&self, $($arg: $ty),*) -> $answer {
                match self {
                    #[cfg(feature = "postgres")]
                    Self::Postgres(store, _) => store.$name($($arg),*).await,
                    Self::Sqlite(store, _) => store.$name($($arg),*).await,
                    Self::SqliteApart(pool) => {
                        aeacus::store::sqlite::SqliteStore::new(pool.clone()).$name($($arg),*).await
                    }
                }
            })*
        }
    )*};
}

/// What the store traits' methods name, for the lists below: each method's store, given to [`TestStore`]
/// and to the leak harness's recording store.
#[allow(unused_imports)]
mod stored_types {
    pub use aeacus::Secret;
    pub use aeacus::core::audit::AuditEntry;
    pub use aeacus::core::error::StoreError;
    pub use aeacus::core::model::{Identity, User};
    pub use aeacus::store::{Grant, Link, Linked};
    pub use serde_json::Value;
}

#[cfg(feature = "totp")]
mod totp_stored {
    use aeacus::methods::totp::store::*;
    use jiff::Timestamp;
    use uuid::Uuid;

    use super::stored_types::*;

    crate::recorded! {
        TotpStore {
            fn is_on(user_id: Uuid) -> Result<bool, StoreError>;
            fn recovery_codes_left(user_id: Uuid) -> Result<Option<u32>, StoreError>;
            fn save_secret(user_id: Uuid, sealed: &Sealed, now: Timestamp) -> Result<bool, StoreError>;
            fn attempt(user_id: Uuid, recovery_hash: Option<&Secret<String>>, now: Timestamp, quiet_before: Timestamp) -> Result<Option<Attempt>, StoreError>;
            fn redeem(used: Use, grant: Grant, now: Timestamp) -> Result<Option<User>, StoreError>;
            fn replace_recovery_codes(user_id: Uuid, used: Option<Use>, hashes: Vec<Secret<String>>, now: Timestamp, entry: AuditEntry) -> Result<bool, StoreError>;
            fn remove(user_id: Uuid, used: Option<Use>, now: Timestamp, entry: AuditEntry) -> Result<bool, StoreError>;
            fn delete_unconfirmed(made_before: Timestamp, limit: u32) -> Result<u64, StoreError>;
            fn count_by_key() -> Result<Vec<(String, u64)>, StoreError>;
        }
    }
}

#[cfg(feature = "passkeys")]
mod passkeys_stored {
    use aeacus::methods::passkeys::store::*;
    use jiff::Timestamp;
    use uuid::Uuid;

    use super::stored_types::*;

    crate::recorded! {
        PasskeyStore {
            fn save_challenge(id: Uuid, user_id: Option<Uuid>, challenge: &[u8], now: Timestamp) -> Result<(), StoreError>;
            fn challenge(id: Uuid) -> Result<Option<Challenge>, StoreError>;
            fn take_challenge(id: Uuid, user_id: Uuid) -> Result<Option<Challenge>, StoreError>;
            fn passkey(credential_id: &str) -> Result<Option<Found>, StoreError>;
            fn passkeys(user_id: Uuid) -> Result<Vec<Listed>, StoreError>;
            fn add_passkey(user_id: Uuid, new: &NewPasskey, now: Timestamp, entry: AuditEntry) -> Result<Option<Identity>, StoreError>;
            fn rename_passkey(user_id: Uuid, id: Uuid, name: &str, entry: AuditEntry) -> Result<bool, StoreError>;
            fn redeem(used: Use, grant: Grant, now: Timestamp) -> Result<Option<User>, StoreError>;
            fn delete_expired_challenges(made_before: Timestamp, limit: u32) -> Result<u64, StoreError>;
        }
    }
}

#[cfg(feature = "oidc")]
mod oidc_stored {
    use aeacus::methods::oidc::store::*;
    use jiff::Timestamp;
    use uuid::Uuid;

    use super::stored_types::*;

    crate::recorded! {
        OidcStore {
            fn save_flow(new: &NewFlow, now: Timestamp) -> Result<(), StoreError>;
            fn flow(state_hash: &Secret<String>) -> Result<Option<Flow>, StoreError>;
            fn issue_code(state_hash: &Secret<String>, code_hash: &Secret<String>, account: &Account, now: Timestamp, entry: AuditEntry) -> Result<bool, StoreError>;
            fn answered(code_hash: &Secret<String>) -> Result<Option<Answered>, StoreError>;
            fn redeem(code_hash: &Secret<String>, link: Link, grant: Grant, now: Timestamp) -> Result<Option<Linked>, StoreError>;
            fn end_reused(code_hash: &Secret<String>, now: Timestamp) -> Result<u64, StoreError>;
            fn save_link(new: &NewLink, now: Timestamp) -> Result<(), StoreError>;
            fn start_link(start_hash: &Secret<String>, provider: &str, state_hash: &Secret<String>, browser_hash: &Secret<String>, made_after: Timestamp) -> Result<Option<Uuid>, StoreError>;
            fn answered_link(code_hash: &Secret<String>) -> Result<Option<LinkAnswered>, StoreError>;
            fn add_linked(code_hash: &Secret<String>, user_id: Uuid, session_id: Uuid, subject: &str, now: Timestamp, entry: AuditEntry) -> Result<Option<Identity>, StoreError>;
            fn delete_expired_flows(unanswered_before: Timestamp, issued_before: Timestamp, limit: u32) -> Result<u64, StoreError>;
        }
    }
}

#[cfg(feature = "clients")]
mod clients_stored {
    use aeacus::methods::clients::store::*;
    use jiff::Timestamp;
    use uuid::Uuid;

    use super::stored_types::*;

    crate::recorded! {
        ClientStore {
            fn add_client(user_id: Uuid, new: &NewClient, most: u32, now: Timestamp, entry: AuditEntry) -> Result<Added, StoreError>;
            fn clients(user_id: Uuid) -> Result<Vec<Client>, StoreError>;
            fn client(id: Uuid) -> Result<Option<Found>, StoreError>;
            fn revoke_client(user_id: Uuid, id: Uuid, now: Timestamp, entry: AuditEntry) -> Result<Option<Client>, StoreError>;
            fn use_client(id: Uuid, assertion: Option<&Assertion>, now: Timestamp, stamp_before: Timestamp, entry: AuditEntry) -> Result<Option<User>, StoreError>;
            fn delete_expired_clients(before: Timestamp, limit: u32) -> Result<u64, StoreError>;
            fn delete_expired_assertions(before: Timestamp, limit: u32) -> Result<u64, StoreError>;
        }
    }
}

/// What a host application ties to the auth schema: accounts that go with their user
/// (cascade) or hold on to it (restrict), a trigger on the names in user metadata, and the hook, which
/// keeps names out of tokens, names the user's account of the role its session is for, and refuses a
/// role the user has no account of; and its invitations, with the function that says who is invited, which
/// fails for one whose `good` is null.
#[cfg(feature = "postgres")]
pub const HOST_APPLICATION: &str = r#"
CREATE TABLE public.accounts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    auth_user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
    role text NOT NULL
);
CREATE TABLE public.keepers (auth_user_id uuid NOT NULL REFERENCES auth.users ON DELETE RESTRICT);
CREATE FUNCTION public.names_fit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF length(NEW.user_metadata ->> 'first_name') > 200 THEN
        RAISE EXCEPTION 'a name is 200 characters at most';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER names_fit BEFORE INSERT OR UPDATE OF user_metadata ON auth.users
FOR EACH ROW EXECUTE FUNCTION public.names_fit();
CREATE FUNCTION public.token_hook(event jsonb) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE
    claims jsonb := event -> 'claims';
    chosen text := event ->> 'account_role';
    account uuid;
BEGIN
    IF chosen = 'closed' THEN
        RETURN jsonb_build_object('error',
            jsonb_build_object('status', 403, 'message', 'This account is closed', 'code', 'account_closed'));
    END IF;
    IF chosen = 'borrowed' THEN
        RETURN jsonb_build_object('error',
            jsonb_build_object('status', 403, 'message', 'Not by this role', 'code', 'invalid_request'));
    END IF;
    SELECT id INTO account FROM public.accounts WHERE auth_user_id = (event ->> 'user_id')::uuid AND role = chosen;
    IF chosen IS NOT NULL AND account IS NULL THEN
        RETURN jsonb_build_object('error', jsonb_build_object('status', 403, 'message', 'No account of this role'));
    END IF;
    claims := claims #- '{user_metadata,first_name}';
    IF account IS NOT NULL THEN
        claims := claims || jsonb_build_object('account_id', account, 'account_role', chosen);
    END IF;
    RETURN jsonb_set(event, '{claims}', claims);
END $$;
CREATE TABLE public.invitations (email text PRIMARY KEY, good boolean);
CREATE FUNCTION public.is_invited(address text) RETURNS boolean LANGUAGE plpgsql STABLE AS $$
DECLARE
    invitation public.invitations;
BEGIN
    SELECT * INTO invitation FROM public.invitations WHERE email = address;
    IF FOUND AND invitation.good IS NULL THEN
        RAISE EXCEPTION 'the invitations broke';
    END IF;
    RETURN FOUND AND invitation.good;
END $$;
-- Hooks that misbehave. This one writes over the claim the user's app_metadata names as `take`, `sub`
-- if none.
CREATE FUNCTION public.hook_takes_over(event jsonb) RETURNS jsonb LANGUAGE sql AS $$
    SELECT jsonb_set(event, ARRAY['claims', coalesce(event #>> '{claims,app_metadata,take}', 'sub')],
        '"00000000-0000-4000-8000-000000000001"') $$;
CREATE FUNCTION public.hook_says_nothing(event jsonb) RETURNS jsonb LANGUAGE sql AS $$ SELECT '{}'::jsonb $$;
CREATE FUNCTION public.hook_breaks(event jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'the hook broke'; END $$;
"#;

/// What a host application ties to the `auth_` tables in SQLite: the same accounts, keepers, trigger
/// on the names and invitations. What it is asked is written in Rust (`hook`).
const SQLITE_HOST_APPLICATION: &str = "
CREATE TABLE accounts (
    id BLOB NOT NULL PRIMARY KEY,
    auth_user_id BLOB NOT NULL REFERENCES auth_users ON DELETE CASCADE,
    role TEXT NOT NULL
);
CREATE TABLE keepers (auth_user_id BLOB NOT NULL REFERENCES auth_users ON DELETE RESTRICT);
CREATE TABLE invitations (email TEXT NOT NULL PRIMARY KEY, good INTEGER);
CREATE TRIGGER names_fit_insert BEFORE INSERT ON auth_users
WHEN length(NEW.user_metadata ->> 'first_name') > 200
BEGIN SELECT RAISE(ABORT, 'a name is 200 characters at most'); END;
CREATE TRIGGER names_fit_update BEFORE UPDATE OF user_metadata ON auth_users
WHEN length(NEW.user_metadata ->> 'first_name') > 200
BEGIN SELECT RAISE(ABORT, 'a name is 200 characters at most'); END;
";

/// A SQLite database of the caller's own, empty: a file among the system's temporary ones. The files
/// of runs an hour past are deleted first, once: one still running keeps its own.
pub fn sqlite_file() -> String {
    static SWEPT: OnceLock<()> = OnceLock::new();
    let directory = std::env::temp_dir();
    SWEPT.get_or_init(|| {
        let old = |file: &std::fs::DirEntry| {
            let age = file.metadata().and_then(|file| file.modified()).map(|at| at.elapsed());
            let ours = file.file_name().to_string_lossy().starts_with("aeacus-test-");
            ours && matches!(age, Ok(Ok(age)) if age.as_secs() > 3600)
        };
        for file in std::fs::read_dir(&directory)
            .into_iter()
            .flatten()
            .flatten()
            .filter(old)
        {
            let _ = std::fs::remove_file(file.path());
        }
    });
    let file = directory.join(format!("aeacus-test-{}.db", Uuid::new_v4().simple()));
    format!("sqlite://{}", file.display())
}

/// A pool on a test's file, as a host opens one (`sqlite::connect`), but for a commit, which does not
/// wait for the disk: a test's data need not outlive the machine. Each test has a pool of its own on a
/// file it shares, and SQLite has no order for their writers: on a slow disk one could find the lock
/// taken until it failed.
pub async fn sqlite_pool(url: &str, connections: u32) -> SqlitePool {
    let pool = sqlite::connect(url, connections).await.unwrap();
    let options = pool.connect_options().as_ref().clone();
    pool.set_connect_options(options.synchronous(SqliteSynchronous::Off));
    // The connection it has already.
    sqlx::raw_sql("PRAGMA synchronous = OFF").execute(&pool).await.unwrap();
    pool
}

/// What is made once for each module of tests, whichever of its tests asks first: the others wait for
/// it, and other modules' are made meanwhile.
type Made<T> = Mutex<BTreeMap<&'static str, Arc<OnceLock<T>>>>;

fn once_for<T: Clone + Send + Sync + 'static>(
    made: &'static Made<T>,
    module: &'static str,
    make: impl FnOnce() -> T,
) -> T {
    let cell = made.lock().unwrap().entry(module).or_default().clone();
    cell.get_or_init(make).clone()
}

/// A module's SQLite database, made once, with every method's tables and the host application's: its URL.
pub fn sqlite_url(module: &'static str) -> Arc<str> {
    static URLS: Made<Arc<str>> = Mutex::new(BTreeMap::new());
    once_for(&URLS, module, || {
        // On a thread and a runtime of its own: tests each have theirs, and this outlives them.
        std::thread::spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let url = sqlite_file();
                let pool = sqlite_pool(&url, 1).await;
                let methods = [
                    sqlite::EMAIL_CODE,
                    sqlite::MAGIC_LINK,
                    #[cfg(feature = "totp")]
                    sqlite::TOTP,
                    #[cfg(feature = "passkeys")]
                    sqlite::PASSKEYS,
                    #[cfg(feature = "oidc")]
                    sqlite::OIDC,
                    #[cfg(feature = "clients")]
                    sqlite::CLIENTS,
                ];
                assert!(sqlite::migrate(&pool, &methods).await.unwrap() >= 3);
                sqlx::raw_sql(SQLITE_HOST_APPLICATION).execute(&pool).await.unwrap();
                pool.close().await;
                url.into()
            })
        })
        .join()
        .unwrap()
    })
}

/// The run's PostgreSQL server, earlier runs' databases dropped from it once, before any is made: its
/// URL, or None when the run has no PostgreSQL, `AUTH_TEST_DATABASE_URL` naming none or none that
/// answers. With `CI` set, one named that does not answer is a failure: nobody would see the tests skip.
#[cfg(feature = "postgres")]
fn server_url() -> Option<&'static str> {
    static URL: OnceLock<Option<String>> = OnceLock::new();
    URL.get_or_init(|| {
        let server = std::env::var("AUTH_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty())?;
        // On a thread and a runtime of its own: tests each have theirs, and this outlives them.
        let answered = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                // One try, not a pool's, which waits out its timeout on a server that is not there: the
                // default names the repository's own (`compose.yaml`), which may not be up.
                let mut admin = PgConnection::connect(&server).await.ok()?;
                let stale: Vec<String> =
                    sqlx::query_scalar("SELECT datname FROM pg_database WHERE datname LIKE 'aeacus_test_%'")
                        .fetch_all(&mut admin)
                        .await
                        .unwrap();
                for old in stale {
                    // An earlier run's, unless it is still running: then it is in use and stays.
                    let _ = sqlx::raw_sql(AssertSqlSafe(format!("DROP DATABASE IF EXISTS {old}")))
                        .execute(&mut admin)
                        .await;
                }
                Some(server)
            })
        })
        .join()
        .ok()
        .flatten();
        assert!(
            answered.is_some() || std::env::var_os("CI").is_none(),
            "AUTH_TEST_DATABASE_URL names no PostgreSQL that answers"
        );
        answered
    })
    .as_deref()
}

/// A database of a new name made on the run's server: its URL, or None when the run has no PostgreSQL.
#[cfg(feature = "postgres")]
async fn new_database() -> Option<String> {
    let server = server_url()?;
    let mut admin = PgConnection::connect(server).await.unwrap();
    let name = format!("aeacus_test_{}", Uuid::new_v4().simple());
    sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&mut admin)
        .await
        .unwrap();
    let (base, _) = server.rsplit_once('/').unwrap();
    Some(format!("{base}/{name}"))
}

/// A module's PostgreSQL database, made once: its URL, or None when the run has no PostgreSQL.
#[cfg(feature = "postgres")]
pub fn database_url(module: &'static str) -> Option<Arc<str>> {
    static URLS: Made<Option<Arc<str>>> = Mutex::new(BTreeMap::new());
    once_for(&URLS, module, || {
        // On a thread and a runtime of its own: tests each have theirs, and this outlives them.
        std::thread::spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let url = new_database().await?;
                let pool = postgres::connect(&url, 2).await.unwrap();
                // An empty database: migrate makes the schema, the core's tables and both methods'.
                let methods = [
                    postgres::EMAIL_CODE,
                    postgres::MAGIC_LINK,
                    #[cfg(feature = "totp")]
                    postgres::TOTP,
                    #[cfg(feature = "passkeys")]
                    postgres::PASSKEYS,
                    #[cfg(feature = "oidc")]
                    postgres::OIDC,
                    #[cfg(feature = "clients")]
                    postgres::CLIENTS,
                ];
                assert!(postgres::migrate(&pool, &methods).await.unwrap() >= 3);
                sqlx::raw_sql(HOST_APPLICATION).execute(&pool).await.unwrap();
                pool.close().await;
                Some(url.into())
            })
        })
        .join()
        .unwrap()
    })
}

/// A database of the caller's own, empty, on the run's server: dropped at the next run with the rest.
#[cfg(feature = "postgres")]
pub async fn empty_database() -> Option<PgPool> {
    Some(postgres::connect(&new_database().await?, 4).await.unwrap())
}

#[derive(Clone, Default)]
pub struct Captured(pub Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A span as a subscriber was given it: its name, its parent's, and its fields, those recorded later
/// too.
#[derive(Debug, Clone)]
pub struct Seen {
    pub name: &'static str,
    pub parent: Option<&'static str>,
    /// Which of the spans seen is the outermost one it is in: itself, if it is in none.
    pub root: usize,
    pub fields: BTreeMap<&'static str, String>,
}

impl tracing::field::Visit for Seen {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.fields.insert(field.name(), format!("{value:?}"));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.fields.insert(field.name(), value.to_owned());
    }
}

/// Every span of the process, in the order they were made.
#[derive(Clone, Default)]
pub struct Spans(pub Arc<Mutex<Vec<Seen>>>);

/// Where a span is among those seen.
struct Place(usize);

impl<S> tracing_subscriber::Layer<S> for Spans
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attributes: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let span = context.span(id).unwrap();
        let mut all = self.0.lock().unwrap();
        let place = all.len();
        let root = span.scope().from_root().next().filter(|root| root.id() != *id);
        let mut seen = Seen {
            name: span.name(),
            parent: span.parent().map(|parent| parent.name()),
            root: root.map_or(place, |root| root.extensions().get::<Place>().unwrap().0),
            fields: BTreeMap::new(),
        };
        attributes.record(&mut seen);
        span.extensions_mut().insert(Place(place));
        all.push(seen);
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let span = context.span(id).unwrap();
        let place = span.extensions().get::<Place>().unwrap().0;
        values.record(&mut self.0.lock().unwrap()[place]);
    }
}

/// Everything this process logs and records in spans, at the most verbose level, as lines and as the
/// spans themselves. A process has one subscriber, set by whichever test asks first: each then finds
/// its own run in what all logged.
fn captured() -> &'static (Captured, Spans) {
    static CAPTURED: OnceLock<(Captured, Spans)> = OnceLock::new();
    CAPTURED.get_or_init(|| {
        use tracing_subscriber::layer::SubscriberExt;
        let captured = Captured::default();
        let spans = Spans::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::FULL)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish()
            .with(spans.clone());
        tracing::subscriber::set_global_default(subscriber).unwrap();
        (captured, spans)
    })
}

/// The lines of [`captured`].
pub fn captured_log() -> &'static Captured {
    &captured().0
}

/// The spans of [`captured`].
pub fn captured_spans() -> &'static Spans {
    &captured().1
}

pub struct TestClock(pub Mutex<Timestamp>);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }
}

#[derive(Default)]
pub struct Outbox {
    pub sent: Mutex<Vec<Email>>,
    pub broken: AtomicBool,
}

#[async_trait]
impl Mailer for Outbox {
    async fn send(&self, email: Email) -> Result<(), String> {
        if self.broken.load(Ordering::SeqCst) {
            return Err("the mail server is away".to_owned());
        }
        self.sent.lock().unwrap().push(email);
        Ok(())
    }
}

/// What requests leave to do once answered, kept for the test to run: after each call, unless `held`.
#[derive(Default)]
pub struct Later {
    pub work: Mutex<Vec<Work>>,
    pub held: AtomicBool,
}

impl Background for Later {
    fn run(&self, work: Work) {
        self.work.lock().unwrap().push(work);
    }
}

/// A back end of the host's, told of the sessions that end: the logout tokens it took, and what it
/// answers in place of taking one, if the test says.
#[derive(Default)]
pub struct Received {
    pub tokens: Mutex<Vec<String>>,
    pub answers: Mutex<Option<Undelivered>>,
    /// How often it was asked, taken or not.
    pub asked: std::sync::atomic::AtomicUsize,
}

#[async_trait]
impl LogoutReceiver for Received {
    fn name(&self) -> &str {
        "the-test-s-back-end"
    }

    async fn ended(&self, logout_token: &Secret<String>) -> Result<(), Undelivered> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if let Some(refusal) = self.answers.lock().unwrap().clone() {
            return Err(refusal);
        }
        self.tokens.lock().unwrap().push(logout_token.expose().to_owned());
        Ok(())
    }
}

/// What asking for a link answers, whoever asks: the settings' defaults.
pub fn link_terms() -> Value {
    json!({"lifetime": 600, "interval": 60})
}

/// What asking for a code answers, whoever asks: the settings' defaults.
pub fn code_terms() -> Value {
    json!({"lifetime": 600, "max_attempts": 5, "interval": 60})
}

/// What a page that asks for a code with its `request` is answered: the terms, and that request.
pub fn code_answer(request: &str) -> Value {
    let mut answer = code_terms();
    answer["request"] = json!(request);
    answer
}

pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub text: String,
    pub body: Value,
}

impl Answer {
    /// A refusal: an RFC 9457 problem with this status and code, its title the status phrase. Its detail.
    pub fn refused(&self, status: u16, code: &str) -> &str {
        assert_eq!(self.status.as_u16(), status, "{}", self.text);
        assert_eq!(self.body["code"], code, "{}", self.text);
        assert_eq!(self.body["status"], status);
        assert_eq!(self.body["type"], "about:blank");
        assert_eq!(
            self.body["title"],
            self.status.canonical_reason().unwrap(),
            "{}",
            self.text
        );
        assert_eq!(self.headers["content-type"], "application/problem+json");
        self.body["detail"].as_str().unwrap()
    }

    /// Whether the answer says it is never to be cached (RFC 6749 section 5.1).
    pub fn not_stored(&self) -> bool {
        self.headers
            .get("cache-control")
            .is_some_and(|value| value == "no-store")
            && self.headers.get("pragma").is_some_and(|value| value == "no-cache")
    }

    pub fn ok(&self) -> &Value {
        assert_eq!(self.status, StatusCode::OK, "{}", self.text);
        assert_eq!(self.headers["content-type"], "application/json");
        &self.body
    }

    /// Where a redirect lands: the page, its query's parameters and its fragment's.
    pub fn landing(&self) -> (String, HashMap<String, String>, HashMap<String, String>) {
        assert_eq!(self.status, StatusCode::SEE_OTHER, "{}", self.text);
        let location = self.headers["location"].to_str().unwrap();
        let (rest, fragment) = location.split_once('#').unwrap_or((location, ""));
        let (page, query) = rest.split_once('?').unwrap_or((rest, ""));
        let pairs = |text: &str| url::form_urlencoded::parse(text.as_bytes()).into_owned().collect();
        (page.to_owned(), pairs(query), pairs(fragment))
    }
}

pub struct Harness {
    pub app: Router,
    pub service: Arc<AuthService>,
    pub code: Option<Arc<EmailCode>>,
    pub link: Option<Arc<MagicLink>>,
    pub clock: Arc<TestClock>,
    pub outbox: Arc<Outbox>,
    pub later: Arc<Later>,
    pub db: Db,
    pub keys: Arc<JwkKeys>,
    /// The receiver told of the sessions that end, if the test's methods say so ([`Methods::told`]).
    pub received: Arc<Received>,
    /// What the app's page keeps for each address it asked for a code: the `request` answered.
    pub requests: Mutex<HashMap<String, String>>,
}

pub struct User {
    pub id: String,
    pub email: String,
}

pub fn pkce() -> (String, String) {
    let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

pub fn claims_of(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

/// The host's key, as the host holds it.
pub fn admin_keys() -> JwkKeys {
    JwkKeys::from_json(&Secret::new(ADMIN_JWKS.to_owned()), None).unwrap()
}

/// Its public half, as the server is given it: a JWK Set.
pub fn admin_public() -> String {
    aeacus::core::ports::Keys::jwks(&admin_keys()).to_string()
}

/// A token of these claims signed with ES256 by a key's private part, under a name and a type.
pub fn signed_by(private_part: &str, kid: &str, typ: Option<&str>, claims: &Value) -> String {
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(kid.to_owned());
    header.typ = typ.map(str::to_owned);
    jsonwebtoken::encode(&header, claims, &signing(private_part)).unwrap()
}

/// The key of a private part of the tests', to sign with.
pub fn signing(private_part: &str) -> EncodingKey {
    let private = URL_SAFE_NO_PAD.decode(private_part).unwrap();
    let der = p256::SecretKey::from_slice(&private).unwrap().to_pkcs8_der().unwrap();
    EncodingKey::from_ec_der(der.as_bytes())
}

/// A token of these claims typed as an admin key and signed by the host's key.
pub fn admin_signed(claims: &Value) -> String {
    signed_by(ADMIN_PRIVATE_PART, "admin-key", Some("admin+jwt"), claims)
}

pub fn hs256(secret: &str, claims: &Value) -> String {
    jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        claims,
        &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
    )
    .unwrap()
}

/// The ways to sign in a test's server has.
pub struct Methods {
    pub code: bool,
    pub link: bool,
    /// Methods of the test's own, made on the server's store.
    pub others: fn(&Arc<TestStore>) -> Vec<Arc<dyn SignInMethod>>,
    /// The second step, if the server has one.
    pub second: fn(&Arc<TestStore>) -> Option<Arc<dyn SecondStep>>,
    /// Whether the server tells the test's receiver ([`Received`]) of the sessions that end.
    pub told: bool,
}

impl Methods {
    pub const BOTH: Self = Self {
        code: true,
        link: true,
        others: |_| Vec::new(),
        second: |_| None,
        told: false,
    };
    pub const CODE: Self = Self {
        code: true,
        link: false,
        others: |_| Vec::new(),
        second: |_| None,
        told: false,
    };
    pub const LINK: Self = Self {
        code: false,
        link: true,
        others: |_| Vec::new(),
        second: |_| None,
        told: false,
    };
}

/// The name the harness knows the crate's allow list by, and the one domain it lets in.
pub const ALLOW_LIST: &str = "aeacus.allow_list";
pub const ALLOWED_DOMAIN: &str = "allowed.example.test";
/// The name it knows a hook by that lets nobody in without a second step ([`hook::SecondStepOnly`]).
pub const SECOND_STEP_ONLY: &str = "tests.second_step_only";

pub const CODE_SUBJECT: &str = "Your code";
pub const LINK_SUBJECT: &str = "Sign in";
pub const CONFIRMATION_SUBJECT: &str = "Confirm your address";
/// The notice of a way in added or removed, or of new recovery codes: its kind and the change, as `Passkey added`.
pub const NOTICE_SUBJECT: &str = "Your ways in";

/// The notice of a suspicious attempt: what happened and the method.
pub const ATTEMPT_SUBJECT: &str = "A sign-in attempt";

/// The tests' e-mails in English: each is its code, or its link, alone, or what happened. In Greek they are
/// the crate's own sentences, with nothing around them.
pub fn emails() -> Emails {
    let bodies = [
        ("code", CODE_SUBJECT, "{{ code }}"),
        ("link", LINK_SUBJECT, "{{ link }}"),
        ("confirm", CONFIRMATION_SUBJECT, "{{ link }}"),
        ("change", NOTICE_SUBJECT, "{{ way }} {{ change }}"),
        ("attempt", ATTEMPT_SUBJECT, "{{ event }} {{ method }}"),
    ];
    let bare = Emails {
        app_name: Some("Test".to_owned()),
        layout: Some(Layout {
            html: Some("{{ content }}".to_owned()),
            file: None,
        }),
        ..Emails::default()
    };
    let written = bodies.into_iter().fold(bare, |emails, (name, subject, body)| {
        emails
            .text("en", name, "subject", subject)
            .text("en", name, "body", body)
    });
    let changes = ["added", "removed", "renewed"].into_iter();
    changes.fold(written, |emails, change| emails.text("en", "change", change, change))
}

impl Harness {
    /// A server with both ways to sign in by e-mail.
    pub async fn new(backend: Backend) -> Option<Self> {
        Self::with(backend, |_| {}, Some("public.token_hook")).await
    }

    pub async fn with(backend: Backend, configure: impl FnOnce(&mut AuthConfig), hook: Option<&str>) -> Option<Self> {
        Self::with_methods(backend, configure, hook, Methods::BOTH).await
    }

    /// A server of the test's own on the run's database of a backend, or None when there is none to test
    /// against. `hook` names the host application's (`public.token_hook`): PostgreSQL's function of that
    /// name, and its like in Rust for SQLite.
    pub async fn with_methods(
        backend: Backend,
        configure: impl FnOnce(&mut AuthConfig),
        hook: Option<&str>,
        methods: Methods,
    ) -> Option<Self> {
        let db = Db::open(backend).await?;
        let mut config = AuthConfig::new(ISSUER, SITE, AUDIENCE);
        config.redirect_allow_list = vec![Pattern::new("https://app.example.test/**").unwrap()];
        config.emails_per_hour = 1000;
        // Off unless a test turns it on: with it off, only an admin makes users.
        config.sign_up = SignUp::Off;
        configure(&mut config);
        let by_invitation = config.sign_up == SignUp::Invitation;
        // To the microsecond, as the stores keep a time: a nanosecond more is past a limit reached exactly.
        let clock = Arc::new(TestClock(Mutex::new(SystemClock.now())));
        let outbox = Arc::new(Outbox::default());
        let keys = Arc::new(JwkKeys::from_json(&Secret::new(JWKS.to_owned()), Some(&admin_public())).unwrap());
        let hook: Arc<dyn ClaimsHook> = match hook {
            Some(function) => db.hook(function),
            None => Arc::new(NoHook),
        };
        let store = Arc::new(db.store());
        let later = Arc::new(Later::default());
        let mailer: Arc<dyn Mailer> = outbox.clone();
        let code = methods.code.then(|| {
            let settings = EmailCodeSettings::default();
            Arc::new(EmailCode::new(store.clone(), settings).unwrap())
        });
        let link = methods.link.then(|| {
            let settings = MagicLinkSettings::default();
            Arc::new(MagicLink::new(store.clone(), settings).unwrap())
        });
        let mut named: Vec<Arc<dyn SignInMethod>> = Vec::new();
        if let Some(code) = &code {
            named.push(code.clone());
        }
        if let Some(link) = &link {
            named.push(link.clone());
        }
        named.extend((methods.others)(&store));
        let time = clock.clone();
        let required = Required {
            store: store.clone(),
            keys: keys.clone(),
            background: later.clone(),
            mailer: mailer.clone(),
            emails: emails(),
        };
        let mut builder = AuthService::builder(config, required);
        if let Some(second) = (methods.second)(&store) {
            builder = builder.second_step(second);
        }
        if by_invitation {
            builder = builder.invitations(db.invitations());
        }
        let received = Arc::new(Received::default());
        if methods.told {
            builder = builder.logout_receiver(received.clone());
        }
        let service = builder.methods(named).clock(time).hook(hook).build().unwrap();
        let service = Arc::new(service);
        Some(Self {
            app: aeacus::http::router(service.clone()),
            service,
            code,
            link,
            clock,
            outbox,
            later,
            db,
            keys,
            received,
            requests: Mutex::default(),
        })
    }

    /// Runs what the requests so far left to do.
    pub async fn finish_work(&self) {
        let work = std::mem::take(&mut *self.later.work.lock().unwrap());
        for work in work {
            work.await;
        }
    }

    pub fn advance(&self, seconds: i64) {
        *self.clock.0.lock().unwrap() += SignedDuration::from_secs(seconds);
    }

    pub fn admin_key(&self) -> String {
        let day = self.clock.now() + SignedDuration::from_hours(24);
        admin_keys().admin_key(ISSUER, day).unwrap().into_inner()
    }

    pub async fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&str>) -> Answer {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_owned())))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        if !self.later.held.load(Ordering::SeqCst) {
            self.finish_work().await;
        }
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let body = serde_json::from_str(&text).unwrap_or(Value::Null);
        Answer {
            status,
            headers,
            text,
            body,
        }
    }

    pub async fn call(&self, method: &str, path: &str, body: Value) -> Answer {
        self.send(method, path, &[], Some(&body.to_string())).await
    }

    pub async fn as_user(&self, token: &str, method: &str, path: &str, body: Value) -> Answer {
        self.send(
            method,
            path,
            &[("authorization", &format!("Bearer {token}"))],
            Some(&body.to_string()),
        )
        .await
    }

    pub async fn admin(&self, method: &str, path: &str, body: Value) -> Answer {
        self.as_user(&self.admin_key(), method, path, body).await
    }

    pub async fn user(&self, attributes: Value) -> User {
        let email = format!("test-{}@example.test", Uuid::new_v4().simple());
        let mut body = json!({"email": email, "confirmed": true});
        body.as_object_mut()
            .unwrap()
            .extend(attributes.as_object().cloned().unwrap_or_default());
        let created = self.admin("POST", "/admin/users", body).await;
        User {
            id: created.ok()["id"].as_str().unwrap().to_owned(),
            email,
        }
    }

    /// An admin's link for a user, e-mailed to nobody.
    pub async fn generate(&self, user: &User) -> Value {
        self.admin("POST", "/admin/magic-links", json!({"email": user.email}))
            .await
            .ok()
            .clone()
    }

    /// An admin's link's token posted for a session.
    pub async fn verify_link(&self, token: &Value) -> Answer {
        self.call("POST", "/magic-link/verify", json!({"token": token})).await
    }

    /// A session without an e-mail: an admin's link, verified by its token.
    pub async fn sign_in(&self, user: &User) -> Value {
        let link = self.generate(user).await;
        self.verify_link(&link["token"]).await.ok().clone()
    }

    /// The same, for a role: the session, or the hook's refusal.
    pub async fn sign_in_as(&self, user: &User, role: &str) -> Answer {
        let link = self.generate(user).await;
        let body = json!({"token": link["token"], "account_role": role});
        self.call("POST", "/magic-link/verify", body).await
    }

    /// A session renewed for a role, which it is for from then on.
    /// The caller proves itself again, by a code e-mailed to it: a fresh proof, for what needs one.
    pub async fn prove_again(&self, token: &str, user: &User) {
        self.ask_code_again(token, &user.email).await.ok();
        let proof = self.typed(&user.email, &self.code_to(&user.email));
        self.as_user(token, "POST", "/email-code/verify", proof).await.ok();
    }

    pub async fn refresh_as(&self, refresh_token: &Value, role: &str) -> Answer {
        self.call(
            "POST",
            "/session/refresh",
            json!({"refresh_token": refresh_token, "account_role": role}),
        )
        .await
    }

    pub async fn refresh(&self, refresh_token: &Value) -> Answer {
        self.call("POST", "/session/refresh", json!({"refresh_token": refresh_token}))
            .await
    }

    /// `POST /session/revoke` with this form (RFC 7009 section 2.1).
    pub async fn revoke(&self, form: &str) -> Answer {
        let form_type = ("content-type", "application/x-www-form-urlencoded");
        self.send("POST", "/session/revoke", &[form_type], Some(form)).await
    }

    /// Asks for a link as an app does: with PKCE, to land at its page.
    pub async fn ask_link(&self, email: &str, challenge: &str) -> Answer {
        let body = json!({"email": email, "code_challenge": challenge, "code_challenge_method": "S256", "redirect_to": LANDING});
        self.call("POST", "/magic-link", body).await
    }

    /// Asks for a code as the app's page does: with the `request` it has for the address, if it has one, and
    /// keeping the one answered. The answer is given without it: the code's terms.
    pub async fn ask_code(&self, email: &str) -> Answer {
        let asked = self.call("POST", "/email-code", self.asking(email)).await;
        self.kept(email, asked)
    }

    /// The same, with the caller's token.
    pub async fn ask_code_again(&self, token: &str, email: &str) -> Answer {
        let asked = self.as_user(token, "POST", "/email-code", self.asking(email)).await;
        self.kept(email, asked)
    }

    fn asking(&self, email: &str) -> Value {
        json!({"email": email, "request": self.requests.lock().unwrap().get(email)})
    }

    /// An answer to a request for a code, its `request` taken out and kept for the address.
    pub fn kept(&self, email: &str, mut asked: Answer) -> Answer {
        let request = asked.body.as_object_mut().and_then(|body| body.remove("request"));
        if let Some(Value::String(request)) = request {
            self.requests.lock().unwrap().insert(email.to_owned(), request);
        }
        asked
    }

    /// The `request` the app's page has for an address: of one it asked no code for, one nobody was given.
    pub fn request_of(&self, email: &str) -> String {
        let kept = self.requests.lock().unwrap().get(email).cloned();
        kept.unwrap_or_else(|| format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()))
    }

    /// A code typed into the page that asked for one for an address: what it sends.
    pub fn typed(&self, email: &str, code: &str) -> Value {
        json!({"request": self.request_of(email), "code": code})
    }

    /// The last e-mail to an address.
    pub fn last_to(&self, email: &str) -> Email {
        let sent = self.outbox.sent.lock().unwrap();
        let message = sent.iter().rev().find(|message| message.to == email);
        message.expect("no e-mail").clone()
    }

    /// The notices of a suspicious attempt e-mailed to an address: each `event method`.
    pub fn attempts_to(&self, email: &str) -> Vec<String> {
        let sent = self.outbox.sent.lock().unwrap();
        let notices = sent
            .iter()
            .filter(|message| message.to == email && message.subject == ATTEMPT_SUBJECT);
        notices.map(|message| message.html.expose().clone()).collect()
    }

    /// The code of the last e-mail to an address (the test template is the code alone).
    pub fn code_to(&self, email: &str) -> String {
        let message = self.last_to(email);
        assert_eq!(message.subject, CODE_SUBJECT);
        message.html.expose().clone()
    }

    /// A code typed, as the app sends it.
    pub async fn verify_code(&self, email: &str, code: &str) -> Answer {
        self.call("POST", "/email-code/verify", self.typed(email, code)).await
    }

    /// The path and query of the last link e-mailed to an address (the test template is the link alone,
    /// HTML-escaped).
    pub fn link_to(&self, email: &str) -> String {
        let message = self.last_to(email);
        assert_ne!(message.subject, CODE_SUBJECT);
        let link = message.html.expose().replace("&amp;", "&");
        link.strip_prefix(ISSUER)
            .expect("a link starts at the issuer")
            .to_owned()
    }

    pub fn emails_to(&self, email: &str) -> usize {
        self.outbox
            .sent
            .lock()
            .unwrap()
            .iter()
            .filter(|message| message.to == email)
            .count()
    }

    pub async fn open(&self, link: &str) -> Answer {
        self.send("GET", link, &[], None).await
    }

    pub async fn exchange(&self, code: &str, verifier: &str) -> Answer {
        self.call(
            "POST",
            "/magic-link/session",
            json!({"code": code, "code_verifier": verifier}),
        )
        .await
    }

    /// A link asked for and opened: the code it landed with, and the verifier.
    pub async fn opened_link(&self, user: &User) -> (String, String) {
        let (verifier, challenge) = pkce();
        assert_eq!(self.ask_link(&user.email, &challenge).await.ok(), &link_terms());
        let (_, query, _) = self.open(&self.link_to(&user.email)).await.landing();
        (query["code"].clone(), verifier)
    }

    /// The audit entries about a user (by its id) or about an address no user has: each entry's
    /// payload, with the address it was recorded from as `ip`.
    pub async fn audit(&self, who: &str) -> Vec<Value> {
        let mut entries = self.db.audit_log().await;
        entries.retain(|entry| entry["user_id"] == who || entry["email"] == who);
        entries
    }

    /// The reasons of the audit entries that fit, oldest first.
    pub async fn reasons(&self, fits: impl Fn(&Value) -> bool) -> Vec<String> {
        let entries = self.db.audit_log().await;
        let reason = |entry: &Value| entry["reason"].as_str().map(str::to_owned);
        entries.iter().filter(|entry| fits(entry)).filter_map(reason).collect()
    }

    /// The server's store.
    pub fn store(&self) -> TestStore {
        self.db.store()
    }

    /// What the entries about a user say happened: each action, with its reason after a colon.
    pub async fn audited(&self, who: &str) -> Vec<String> {
        let mut said: Vec<String> = self
            .audit(who)
            .await
            .iter()
            .map(|entry| match entry["reason"].as_str() {
                Some(reason) => format!("{}:{reason}", entry["action"].as_str().unwrap()),
                None => entry["action"].as_str().unwrap().to_owned(),
            })
            .collect();
        said.sort();
        said
    }

    /// The same, but for the user's creation by the admin.
    pub async fn told(&self, who: &str) -> Vec<String> {
        let mut said = self.audited(who).await;
        said.retain(|said| said != "user_created");
        said
    }

    /// An account of the host application's for a user: its id.
    pub async fn add_account(&self, user: &User, role: &str) -> String {
        self.db.add_account(&user.id, role).await
    }
}

/// The run's database on a backend: what a test reads and changes of it, behind the store's back, said
/// once for both. A table is named without its schema or prefix (`sessions`), and a row is found by one
/// column: an id (`id`, `user_id`) given as a UUID's text, or a text.
#[derive(Clone)]
pub enum Db {
    #[cfg(feature = "postgres")]
    Postgres(PgPool),
    Sqlite(SqlitePool),
}

fn is_id(column: &str) -> bool {
    column == "id" || column == "asked_by" || (column.ends_with("_id") && column != "key_id")
}

fn is_time(column: &str) -> bool {
    column.ends_with("_at") || column == "banned_until"
}

fn is_json(column: &str) -> bool {
    [
        "amr",
        "payload",
        "step",
        "state",
        "credential",
        "public_key",
        "user_metadata",
        "app_metadata",
    ]
    .contains(&column)
}

/// What a SQLite row's first column holds, as PostgreSQL's `to_jsonb` would say it.
fn cell(row: &SqliteRow, column: &str) -> Value {
    let raw = row.try_get_raw(0).unwrap();
    if raw.is_null() {
        return Value::Null;
    }
    match raw.type_info().name() {
        "INTEGER" => json!(row.get::<i64, _>(0)),
        "TEXT" if is_json(column) => serde_json::from_str(row.get(0)).unwrap(),
        "TEXT" => json!(row.get::<String, _>(0)),
        _ => {
            let bytes: Vec<u8> = row.get(0);
            match Uuid::from_slice(&bytes) {
                Ok(id) if is_id(column) => json!(id),
                _ => json!(format!("\\x{}", hex(&bytes))),
            }
        }
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The bytes of a cell that holds some (`\\x` and their hex).
pub fn bytes_of(cell: &Value) -> Vec<u8> {
    let hex = cell.as_str().unwrap().strip_prefix("\\x").unwrap();
    let byte = |at: usize| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
    (0..hex.len()).step_by(2).map(byte).collect()
}

/// What the store keeps of a token: its SHA-256, in hex.
pub fn sha256_hex(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

impl Db {
    /// A module's database on its backend; None, and a line to say so, when the run has no PostgreSQL.
    pub async fn open(backend: Backend) -> Option<Self> {
        match backend {
            #[cfg(feature = "postgres")]
            Backend::Postgres(module) => {
                let Some(url) = database_url(module) else {
                    eprintln!("skipped: AUTH_TEST_DATABASE_URL names no PostgreSQL that answers");
                    return None;
                };
                Some(Self::Postgres(postgres::connect(&url, 5).await.unwrap()))
            }
            Backend::Sqlite(module) => Some(Self::Sqlite(sqlite_pool(&sqlite_url(module), 5).await)),
        }
    }

    pub fn store(&self) -> TestStore {
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => TestStore::Postgres(PgStore::new(pool.clone()), pool.clone()),
            Self::Sqlite(pool) => TestStore::Sqlite(SqliteStore::new(pool.clone()), pool.clone()),
        }
    }

    /// The host application's hook of a name: PostgreSQL's function, or its like in Rust; or the crate's
    /// allow list ([`ALLOW_LIST`]), of [`ALLOWED_DOMAIN`], before the host's `public.token_hook`.
    pub fn hook(&self, function: &str) -> Arc<dyn ClaimsHook> {
        if function == ALLOW_LIST {
            let list = AllowList::new(&[ALLOWED_DOMAIN]).unwrap();
            return Arc::new(list.then(self.hook("public.token_hook")));
        }
        if function == SECOND_STEP_ONLY {
            return Arc::new(hook::SecondStepOnly);
        }
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => Arc::new(PgFunctionHook::new(pool.clone(), function).unwrap()),
            Self::Sqlite(pool) => Arc::new(hook::HostHook::new(pool.clone(), function)),
        }
    }

    /// What the host application asks of its invitations: PostgreSQL's function, or its like in Rust.
    fn invitations(&self) -> Arc<dyn Invitations> {
        let function = "public.is_invited";
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => Arc::new(PgFunctionHook::new(pool.clone(), function).unwrap()),
            Self::Sqlite(pool) => Arc::new(hook::HostHook::new(pool.clone(), function)),
        }
    }

    /// What the host says of an address from now on: invited, or not any more; None, and asked of it, it
    /// fails. Of any other address it says that it is not invited.
    pub async fn host_says(&self, email: &str, invited: Option<bool>) {
        let good = invited.map_or("null", |invited| if invited { "true" } else { "false" });
        let saved = format!("VALUES ($1, {good}) ON CONFLICT (email) DO UPDATE SET good = excluded.good");
        let (postgres, sqlite) = ("INSERT INTO public.invitations", "INSERT INTO invitations");
        self.execute(&format!("{postgres} {saved}"), &format!("{sqlite} {saved}"), &[email])
            .await;
    }

    /// A column of the rows found, in the values' order: a text as a string, a number as one, JSON as
    /// it is, an id as a UUID's text, a time as its microseconds since the epoch, bytes as `\x` and
    /// their hex.
    pub async fn cells(&self, table: &str, column: &str, by: &str, key: &str) -> Vec<Value> {
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => {
                let value = match is_time(column) {
                    true => format!("(extract(epoch FROM {column}) * 1000000)::bigint"),
                    false => column.to_owned(),
                };
                let cast = if is_id(by) { "::uuid" } else { "" };
                let query = format!("SELECT to_jsonb({value}) FROM {table} WHERE {by} = $1{cast} ORDER BY 1");
                let cells: Vec<Option<Value>> = sqlx::query_scalar(AssertSqlSafe(query))
                    .bind(key)
                    .fetch_all(pool)
                    .await
                    .unwrap();
                cells.into_iter().map(Option::unwrap_or_default).collect()
            }
            Self::Sqlite(pool) => {
                let query = format!("SELECT {column} FROM auth_{table} WHERE {by} = $1 ORDER BY 1");
                let query = sqlx::query(AssertSqlSafe(query));
                let query = match is_id(by) {
                    true => query.bind(Uuid::parse_str(key).unwrap()),
                    false => query.bind(key),
                };
                let rows = query.fetch_all(pool).await.unwrap();
                rows.iter().map(|row| cell(row, column)).collect()
            }
        }
    }

    /// The one such cell.
    pub async fn the_cell(&self, table: &str, column: &str, by: &str, key: &str) -> Value {
        let mut cells = self.cells(table, column, by, key).await;
        assert_eq!(cells.len(), 1, "{table}.{column} where {by} is {key}: {cells:?}");
        cells.remove(0)
    }

    /// How many rows are found.
    pub async fn count(&self, table: &str, by: &str, key: &str) -> i64 {
        self.cells(table, by, by, key).await.len() as i64
    }

    /// Every audit entry, oldest first: its payload, with the address it was recorded from as `ip`.
    /// The tests' clock stands still, so entries of one time are told apart by the transaction that
    /// wrote each (`xmin`): a row's place (`ctid`) is reused once rows are deleted.
    pub async fn audit_log(&self) -> Vec<Value> {
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => sqlx::query_scalar(
                "SELECT payload::jsonb || jsonb_build_object('ip', ip_address) FROM audit_log_entries ORDER BY created_at, xmin::text::bigint, ctid",
            )
            .fetch_all(pool)
            .await
            .unwrap(),
            Self::Sqlite(pool) => {
                let entries: Vec<(String, String)> =
                    sqlx::query_as("SELECT payload, ip_address FROM auth_audit_log_entries ORDER BY created_at, rowid")
                        .fetch_all(pool)
                        .await
                        .unwrap();
                let entry = |(payload, ip): (String, String)| {
                    let mut entry: Value = serde_json::from_str(&payload).unwrap();
                    entry["ip"] = json!(ip);
                    entry
                };
                entries.into_iter().map(entry).collect()
            }
        }
    }

    /// When each audit entry was written: the microseconds since the epoch.
    pub async fn audit_times(&self) -> Vec<i64> {
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => {
                sqlx::query_scalar("SELECT (extract(epoch FROM created_at) * 1000000)::bigint FROM audit_log_entries")
                    .fetch_all(pool)
                    .await
                    .unwrap()
            }
            Self::Sqlite(pool) => sqlx::query_scalar("SELECT created_at FROM auth_audit_log_entries")
                .fetch_all(pool)
                .await
                .unwrap(),
        }
    }

    /// Runs a statement that changes rows, written for each backend, with these texts bound: how many
    /// rows it changed.
    #[cfg_attr(not(feature = "postgres"), allow(unused_variables))]
    pub async fn execute(&self, postgres: &str, sqlite: &str, texts: &[&str]) -> u64 {
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => {
                let mut query = sqlx::query(AssertSqlSafe(postgres.to_owned()));
                for text in texts {
                    query = query.bind(*text);
                }
                query.execute(pool).await.unwrap().rows_affected()
            }
            Self::Sqlite(pool) => {
                let mut query = sqlx::query(AssertSqlSafe(sqlite.to_owned()));
                for text in texts {
                    query = query.bind(*text);
                }
                query.execute(pool).await.unwrap().rows_affected()
            }
        }
    }

    /// Ends every connection of the harness's store, and gives no other: a database that can't be asked.
    pub async fn close(&self) {
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => pool.close().await,
            Self::Sqlite(pool) => pool.close().await,
        }
    }

    /// Deletes the rows found.
    pub async fn delete(&self, table: &str, by: &str, key: &str) -> u64 {
        let (cast, id) = if is_id(by) {
            ("::uuid", "unhex(replace($1, '-', ''))")
        } else {
            ("", "$1")
        };
        let postgres = format!("DELETE FROM {table} WHERE {by} = $1{cast}");
        let sqlite = format!("DELETE FROM auth_{table} WHERE {by} = {id}");
        self.execute(&postgres, &sqlite, &[key]).await
    }

    /// Makes the rows found older: their `created_at` moved back.
    pub async fn age(&self, table: &str, by: &str, key: &str, seconds: i64) -> u64 {
        let (cast, id) = if is_id(by) {
            ("::uuid", "unhex(replace($1, '-', ''))")
        } else {
            ("", "$1")
        };
        let postgres =
            format!("UPDATE {table} SET created_at = created_at - interval '{seconds} seconds' WHERE {by} = $1{cast}");
        let sqlite = format!("UPDATE auth_{table} SET created_at = created_at - {seconds} * 1000000 WHERE {by} = {id}");
        self.execute(&postgres, &sqlite, &[key]).await
    }

    /// The crate's tables, by name, and every column of them as `table.column`.
    pub async fn columns(&self) -> Vec<String> {
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => sqlx::query_scalar(
                "SELECT table_name || '.' || column_name FROM information_schema.columns \
                 WHERE table_schema = 'auth' ORDER BY 1",
            )
            .fetch_all(pool)
            .await
            .unwrap(),
            Self::Sqlite(pool) => sqlx::query_scalar(
                "SELECT substr(m.name, 6) || '.' || c.name FROM sqlite_master m, pragma_table_info(m.name) c \
                 WHERE m.type = 'table' AND m.name LIKE 'auth\\_%' ESCAPE '\\' ORDER BY 1",
            )
            .fetch_all(pool)
            .await
            .unwrap(),
        }
    }

    /// The crate's tables, by name.
    pub async fn tables(&self) -> Vec<String> {
        let mut tables: Vec<String> = self
            .columns()
            .await
            .iter()
            .map(|column| column.split('.').next().unwrap().to_owned())
            .collect();
        tables.dedup();
        tables
    }

    /// An index of the crate's, as the database says it was made.
    pub async fn index(&self, name: &str) -> String {
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => sqlx::query_scalar("SELECT indexdef FROM pg_indexes WHERE indexname = $1")
                .bind(name)
                .fetch_one(pool)
                .await
                .unwrap(),
            Self::Sqlite(pool) => sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE name = 'auth_' || $1")
                .bind(name)
                .fetch_one(pool)
                .await
                .unwrap(),
        }
    }

    /// Runs `migrate` again for the e-mail methods: how many steps it applied.
    pub async fn migrate_again(&self) -> usize {
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => postgres::migrate(pool, &[postgres::EMAIL_CODE, postgres::MAGIC_LINK])
                .await
                .unwrap(),
            Self::Sqlite(pool) => sqlite::migrate(pool, &[sqlite::EMAIL_CODE, sqlite::MAGIC_LINK])
                .await
                .unwrap(),
        }
    }

    /// Runs `migrate` for the e-mail methods on a database of its own, empty: how many steps it applied;
    /// None when the run has no PostgreSQL.
    pub async fn migrate_new(backend: Backend) -> Option<usize> {
        match backend {
            #[cfg(feature = "postgres")]
            Backend::Postgres(_) => {
                let pool = empty_database().await?;
                Some(
                    postgres::migrate(&pool, &[postgres::EMAIL_CODE, postgres::MAGIC_LINK])
                        .await
                        .unwrap(),
                )
            }
            Backend::Sqlite(_) => {
                let pool = sqlite_pool(&sqlite_file(), 1).await;
                Some(
                    sqlite::migrate(&pool, &[sqlite::EMAIL_CODE, sqlite::MAGIC_LINK])
                        .await
                        .unwrap(),
                )
            }
        }
    }

    /// The refresh tokens of a user's sessions, oldest first: each one's hash, its parent's, and whether
    /// it is revoked.
    pub async fn refresh_tokens(&self, user_id: &str) -> Vec<(String, Option<String>, bool)> {
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => sqlx::query_as(
                "SELECT r.token_hash, r.parent_hash, r.revoked_at IS NOT NULL FROM refresh_tokens r \
                 JOIN sessions s ON s.id = r.session_id WHERE s.user_id = $1::uuid ORDER BY r.id",
            )
            .bind(user_id)
            .fetch_all(pool)
            .await
            .unwrap(),
            Self::Sqlite(pool) => sqlx::query_as(
                "SELECT r.token_hash, r.parent_hash, r.revoked_at IS NOT NULL FROM auth_refresh_tokens r \
                 JOIN auth_sessions s ON s.id = r.session_id WHERE s.user_id = $1 ORDER BY r.id",
            )
            .bind(Uuid::parse_str(user_id).unwrap())
            .fetch_all(pool)
            .await
            .unwrap(),
        }
    }

    /// How many accounts of the host application's a user has.
    pub async fn accounts(&self, user_id: &str) -> i64 {
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => {
                sqlx::query_scalar("SELECT count(*) FROM public.accounts WHERE auth_user_id = $1::uuid")
                    .bind(user_id)
                    .fetch_one(pool)
                    .await
                    .unwrap()
            }
            Self::Sqlite(pool) => sqlx::query_scalar("SELECT count(*) FROM accounts WHERE auth_user_id = $1")
                .bind(Uuid::parse_str(user_id).unwrap())
                .fetch_one(pool)
                .await
                .unwrap(),
        }
    }

    /// Holds a user to the host application, which then refuses its deletion; or lets every user go.
    pub async fn keep(&self, user_id: Option<&str>) {
        match user_id {
            Some(id) => {
                let postgres = "INSERT INTO public.keepers (auth_user_id) VALUES ($1::uuid)";
                let sqlite = "INSERT INTO keepers (auth_user_id) VALUES (unhex(replace($1, '-', '')))";
                self.execute(postgres, sqlite, &[id]).await
            }
            None => {
                self.execute("DELETE FROM public.keepers", "DELETE FROM keepers", &[])
                    .await
            }
        };
    }

    pub async fn add_account(&self, user_id: &str, role: &str) -> String {
        let id = Uuid::new_v4().to_string();
        self.execute(
            "INSERT INTO public.accounts (id, auth_user_id, role) VALUES ($1::uuid, $2::uuid, $3)",
            "INSERT INTO accounts (id, auth_user_id, role) \
             VALUES (unhex(replace($1, '-', '')), unhex(replace($2, '-', '')), $3)",
            &[&id, user_id, role],
        )
        .await;
        id
    }
}

#[macro_export]
macro_rules! harness {
    () => {
        match $crate::common::Harness::new(BACKEND).await {
            Some(harness) => harness,
            None => return,
        }
    };
    ($configure:expr, $hook:expr) => {
        match $crate::common::Harness::with(BACKEND, $configure, $hook).await {
            Some(harness) => harness,
            None => return,
        }
    };
    ($configure:expr, $hook:expr, $methods:expr) => {
        match $crate::common::Harness::with_methods(BACKEND, $configure, $hook, $methods).await {
            Some(harness) => harness,
            None => return,
        }
    };
}
