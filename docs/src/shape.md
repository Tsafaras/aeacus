# Shape

Three crates in one workspace, with one version: `aeacus` (the core, the methods, the store traits and
the suite a store must pass), and a store to a crate, `aeacus-postgres` and `aeacus-sqlite`
("Three crates", below).

```
core                              framework-free: what every way to sign in shares
 ├─ AuthService (service.rs)      the methods the host named, and the use cases they share: a session
 │                                renewed and ended, a user's metadata, the settings
 │   └─ Core                      what a method is given: Core::sign_in, the one way to a session
 │                                (banned check, second step, claims hook, tokens, audit entry), and
 │                                the one way to add a proof to a session that exists;
 │                                Core::sign_in_vouched, the same for a method that vouches for an
 │                                address, with the rules of linking; Core::add_identity and
 │                                require_fresh_proof, for a way in added; Core::sign_in_client,
 │                                the one way to a client's token
 ├─ admin                         the admin's calls, the host's own: users made, changed, banned
 │                                and deleted, their sessions ended, their ways in removed
 ├─ input                         the checks of what clients send (an address, PKCE, an account role)
 ├─ template                      an e-mail's subject and body, its variables checked when it is made
 ├─ expiry                        what has run out, and when it is deleted: the rules
 ├─ logout                        telling the host's back ends that a session ended, in a logout token
 ├─ audit                         what an audit entry is, and what it may hold
 └─ ports                         everything outside but the store, each a trait
     ├─ Mailer                    sends an e-mail its method rendered                smtp::SmtpMailer,
     │                                                                              core::ports::LogMailer (no mail server)
     ├─ Clock                     the time                                          core::ports::SystemClock
     ├─ Keys                      signs tokens, verifies them, publishes the JWKS   core::keys::JwkKeys
     ├─ Background                runs what a request leaves to do once answered    the host's runtime
     ├─ LogoutReceiver            a back end of the host's, told a session ended    logout::HttpLogoutReceiver,
     │                                                                              or the host's own, in Rust
     └─ ClaimsHook                the host's say over a token's claims              aeacus_postgres::PgFunctionHook, core::ports::NoHook,
                                                                                       core::allow::AllowList, or the host's own, in Rust
methods                           the ways to sign in, each one unit (SignInMethod) with its name, its
 │                                settings, its store trait, its e-mail, its routes and its Proof
 ├─ email_code::EmailCode         a code e-mailed and typed                         email_code::store::EmailCodeStore
 ├─ magic_link::MagicLink         a link e-mailed and opened, its code traded       magic_link::store::MagicLinkStore
 ├─ passkeys::Passkeys            a passkey (WebAuthn), two factors by itself     passkeys::store::PasskeyStore
 ├─ oidc::Oidc                    an account at a provider (OpenID Connect,      oidc::store::OidcStore
 │                                GitHub's OAuth 2.0), vouching for an address
 ├─ totp::Totp (SecondStep)       a second step: a code of an authenticator app    totp::store::TotpStore
 └─ clients::Clients              a user's clients: a key of their own (RFC 7523) clients::store::ClientStore
                                  or an issuer's token (RFC 8693), for a token
store                             the core's store traits: Users, Identities, Sessions, AuditLog, Expiry (together: Store);
 │                                Migrations, a set of numbered steps of one owner's tables
 └─ testing::suite                the suite every store must pass, and each method's part
                                  (methods::*::store::testing::suite): the `testing` feature
aeacus_postgres::PgStore          a crate: all of them, and each method's, a file to each; migrate, and
                                  each owner's steps (stores/postgres/migrations/); PgFunctionHook
aeacus_sqlite::SqliteStore        a crate: the same on SQLite, in a file and with no server: tables named
                                  `auth_`, migrate, and each owner's steps (stores/sqlite/migrations/)
http                              the core's routes and each named method's, as an axum Router
cookies::SessionCookies           a session kept in the browser's cookies: a layer for the host's
                                  routes, the crate's routes taking the cookies, signing out
smtp::SmtpMailer                  the mailer
logout::HttpLogoutReceiver        a back end told over HTTPS that a session ended
```

A method is what a host builds and hands to the service: `EmailCode::new(store, mailer, template,
settings)`, `MagicLink::new(store, mailer, sign_in, confirmation, settings)`. It checks its settings and
its templates when it is made, and brings its routes; the core gives it one thing, `Core::sign_in`:
"this user has proved itself this way; make the session". A method of the host's own is made the same
way (`tests/methods.rs` adds one, in a test file, with no change to the core or to `http.rs`).

The core has no feature. A store is a crate the host names beside `aeacus`:

| Crate | Has |
|---|---|
| `aeacus-postgres` | `PgStore` on the `auth` schema's tables; `connect`; `migrate`, which brings them up to date (below); `PgFunctionHook` |
| `aeacus-sqlite` | `SqliteStore` on tables named `auth_`, in a file and with no server (SQLite is built in); `connect` (WAL mode, a busy timeout) and `migrate` ("The schema"). The claims hook is a `ClaimsHook` the host writes in Rust |

Each has the features `totp`, `passkeys`, `oidc` and `clients`: that method's part of the store, and
`aeacus`'s feature of the same name with it, so a host names a method's feature once, on its store.
What else a server is made of is a feature of `aeacus`:

| Feature | Adds |
|---|---|
| `smtp` | `SmtpMailer`: sends each e-mail as HTML |
| `logout` | `logout::HttpLogoutReceiver`: tells a back end of the host's over HTTPS that a session ended (OpenID Connect Back-Channel Logout 1.0), by `reqwest` with rustls |
| `axum` | `http::router`: the API as an axum `Router`, to serve or to nest; each method's routes (`SignInMethod::routes`); `cookies::SessionCookies`: a session kept in cookies, for a host that renders its pages on the server (below) |
| `totp` | `methods::totp`: the second step by an authenticator app (`Totp`), with the crates that compute its codes (`hmac`, `sha1`) and encrypt its secrets (`chacha20poly1305`) |
| `passkeys` | `methods::passkeys`: signing in with a passkey (`Passkeys`), its WebAuthn ceremonies the `webauthn-rs` crate's (below) |
| `oidc` | `methods::oidc`: signing in with an account at a provider (`Oidc`), by the `openidconnect` and `oauth2` crates over `reqwest` with rustls (below) |
| `clients` | `methods::clients`: a user's clients (`Clients`), proving themselves by a key of their own or by a token of an issuer the host trusts, whose keys are fetched over `reqwest` with rustls (below) |
| `tokio` | `runtime`: for a host on tokio, `Spawn`, a `Background` that spawns each work, and `delete_expired_every`, which runs `AuthService::delete_expired` at once and then every so often. The core itself starts no task and picks no runtime |
| `testing` | `store::testing` and each method's `store::testing`: the suite every store must pass ("Writing a store"), for a backend's tests and a host's own store; `testing::sign_in`, a session for an address in one call, for a host's tests alone (below) |

```rust
use aeacus::core::ports::{Mailer, SystemClock};
use aeacus::core::service::{ATTEMPT_VARIABLES, NOTICE_VARIABLES, Notice, Required};
use aeacus::core::template::EmailTemplate;
use aeacus::logout::HttpLogoutReceiver;
use aeacus::methods::{email_code, magic_link};
use aeacus::runtime::Spawn;
use aeacus::smtp::SmtpMailer;
use aeacus_postgres::{self as postgres, PgFunctionHook, PgStore};
use aeacus::{
    AuthConfig, AuthService, ClientSettings, Clients, EmailCode, EmailCodeSettings, JwkKeys, MagicLink, MagicLinkSettings, Oidc, OidcSettings,
    PasskeySettings, Passkeys, Provider, Totp, TotpKeys, TotpSettings,
};

let pool = postgres::connect(&database_url, 10).await?;
// The core's tables, and those of the methods the host names.
postgres::migrate(&pool, &[postgres::EMAIL_CODE, postgres::MAGIC_LINK]).await?;
let store = Arc::new(PgStore::new(pool.clone()));
let mailer: Arc<dyn Mailer> = Arc::new(SmtpMailer::new("smtp://mail:25", "App <app@example.com>")?);
// Each method with what it needs; a host names one, or both.
let code = EmailCode::new(
    store.clone(),
    mailer.clone(),
    EmailTemplate::new("Your code", &std::fs::read_to_string("code.html")?, email_code::VARIABLES)?,
    EmailCodeSettings::default(), // ten minutes, five tries
)?;
let link = MagicLink::new(
    store.clone(),
    mailer.clone(),
    EmailTemplate::new("Sign in", &std::fs::read_to_string("link.html")?, magic_link::VARIABLES)?,
    EmailTemplate::new("Confirm your address", &std::fs::read_to_string("confirm.html")?, magic_link::VARIABLES)?,
    MagicLinkSettings::default(), // ten minutes; its code five
)?;
let config = AuthConfig::new("https://example.com/auth/v1", "https://example.com", "https://api.example.com");
// The pieces no service is without: a struct, so that one left out does not compile.
let required = Required {
    store: store.clone(),
    // A JWKS of private ES256 keys, kept where the host's other secrets are: `JwkKeys::generate()` makes
    // one. On one server, `JwkKeys::from_file(path, None)` keeps it in a file, made the first time.
    // `admin_keys`: the public half of the host's own key, which signs its admin keys; None for a
    // host that calls the admin's functions in its own process, and serves no `/admin/*`.
    keys: Arc::new(JwkKeys::from_json(&jwks, Some(&admin_keys))?),
    // A `core::ports::Background`: on tokio, `runtime::Spawn` (the `tokio` feature), or the host's own.
    background: Arc::new(Spawn),
    // The e-mail that tells a user a way in was added or removed: not optional. And the one that
    // tells it of a suspicious sign-in attempt, each of whose events a setting turns off.
    notice: Notice {
        mailer,
        template: EmailTemplate::new("Your ways in", &std::fs::read_to_string("notice.html")?, NOTICE_VARIABLES)?,
        attempt: EmailTemplate::new("A sign-in attempt", &std::fs::read_to_string("attempt.html")?, ATTEMPT_VARIABLES)?,
    },
};
// At least one way to sign in: checked by `build`, with the configuration.
let service = AuthService::builder(config, required)
    .method(Arc::new(code))
    .method(Arc::new(link))
    // Optional: a back end of the host's to tell when a session ends, any number of them. Over HTTPS
    // with the `logout` feature, or the host's own `core::ports::LogoutReceiver`, in this process.
    .logout_receiver(Arc::new(HttpLogoutReceiver::new("https://api.example.com/logout", None)?))
    // Optional: a second step, offered to users (`required: true` asks it of everyone). Its secrets are
    // encrypted under keys of the host's, each 32 random bytes with an id, kept where its other keys are,
    // oldest first: the last seals. Its tables: `postgres::TOTP`, passed to `migrate` with the methods'.
    .second_step(Arc::new(Totp::new(
        store.clone(),
        TotpKeys::new(vec![("2026-12".to_owned(), totp_key)])?,
        TotpSettings::new("Example"),
    )?))
    // Optional, the `passkeys` feature: a way in of its own, with the site's id and its origins. Its
    // tables: `postgres::PASSKEYS`.
    .method(Arc::new(Passkeys::new(store.clone(), PasskeySettings::new("example.com", &["https://example.com"]))?))
    // Optional, the `oidc` feature: accounts at providers, each registered with the redirection URI
    // `{issuer}/oidc/{name}/callback`, its client secret kept where the host's other secrets are. Its
    // table: `postgres::OIDC`.
    .method(Arc::new(Oidc::new(store.clone(), OidcSettings::new(vec![
        Provider::google("<client id>", google_secret),
        Provider::github("<client id>", github_secret),
        Provider::openid_connect("corp", "https://login.corp.example", "<client id>", corp_secret),
    ]))?))
    // Optional, the `clients` feature: a user's clients, for scripts and CI, with the scopes there are,
    // and the issuers whose tokens a client may trade. Its tables: `postgres::CLIENTS`.
    .method(Arc::new(Clients::new(store.clone(), ClientSettings {
        issuers: vec!["https://gitlab.com".to_owned()],
        ..ClientSettings::new(&["deploy", "read"])
    })?))
    // Optional: without a hook, tokens carry the crate's claims only. The clock is the system's.
    .hook(Arc::new(PgFunctionHook::new(pool, "public.access_token_hook")?))
    .build()?;
```

The same on SQLite, with the `aeacus-sqlite` crate: only the store's three lines change, and the hook, which
is the host's own `core::ports::ClaimsHook` in Rust (or none).

```rust
use aeacus_sqlite::{self as sqlite, SqliteStore};

// The file is made if it is missing. WAL mode, a five-second wait for another writer, foreign keys on.
let pool = sqlite::connect("sqlite://auth.db", 5).await?;
sqlite::migrate(&pool, &[sqlite::EMAIL_CODE, sqlite::MAGIC_LINK]).await?;
let store = Arc::new(SqliteStore::new(pool.clone()));
let app = Router::new().nest("/auth/v1", aeacus::http::router(Arc::new(service)));
```

The smallest server: one provider, SQLite, no mail server, on one machine. Every piece is the crate's,
and each is optional: a host that has its own names it instead.

```rust
// aeacus = { version = "...", features = ["axum", "tokio"] }
// aeacus-sqlite = { version = "...", features = ["oidc"] }
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aeacus::core::allow::AllowList;
use aeacus::core::ports::LogMailer;
use aeacus::core::service::{ATTEMPT_VARIABLES, NOTICE_VARIABLES, Notice, Required};
use aeacus::core::template::EmailTemplate;
use aeacus::runtime::{Spawn, delete_expired_every};
use aeacus::{AuthConfig, AuthService, JwkKeys, Oidc, OidcSettings, Provider, Secret};
use aeacus_sqlite::{self as sqlite, SqliteStore};

let pool = sqlite::connect("sqlite://auth.db", 5).await?;
sqlite::migrate(&pool, &[sqlite::OIDC]).await?;
let store = Arc::new(SqliteStore::new(pool));
// Registered at Google with the redirection URI `https://example.com/auth/v1/oidc/google/callback`.
let google = Provider::google("<client id>", Secret::new(std::env::var("GOOGLE_CLIENT_SECRET")?));
let config = AuthConfig::new("https://example.com/auth/v1", "https://example.com", "https://api.example.com");
let required = Required {
    store: store.clone(),
    // The signing key, made in this file at the first start and kept, readable by the owner alone.
    keys: Arc::new(JwkKeys::from_file(Path::new("signing.jwks"), None)?),
    background: Arc::new(Spawn),
    // No mail server, by name: the notice of a way in added or removed is logged, without its body
    // or its address. Its template is still checked.
    notice: Notice {
        mailer: Arc::new(LogMailer),
        template: EmailTemplate::new("Your ways in", "{{ kind }} {{ change }}", NOTICE_VARIABLES)?,
        attempt: EmailTemplate::new("A sign-in attempt", "{{ event }} {{ method }}", ATTEMPT_VARIABLES)?,
    },
};
let service = Arc::new(
    AuthService::builder(config, required)
        .method(Arc::new(Oidc::new(store, OidcSettings::new(vec![google]))?))
        // Sign-up is on by default: only this domain's verified addresses become users.
        .hook(Arc::new(AllowList::new(&["example.com"])?))
        .build()?,
);
// What has run out, deleted at once and then every hour, for as long as the server runs.
tokio::spawn(delete_expired_every(service.clone(), Duration::from_secs(3600)));
let app = Router::new().nest("/auth/v1", aeacus::http::router(service));
```

The same server rendering its own pages, its session in cookies: no script holds a token, and the
host writes no cookie and no token code. It names the cookies once, gives the provider a `Landing`
that says where a browser goes, serves the crate's routes with the cookies, and puts its own routes
behind the guard ("A session can be kept in the browser's cookies", below).

```rust
use aeacus::cookies::SessionCookies;
use aeacus::core::model::SignedIn;
use aeacus::core::service::Authenticated;
use aeacus::http::see_other;
use aeacus::methods::oidc::Landing;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::{get, post};

struct Landed(SessionCookies);

#[async_trait::async_trait]
impl Landing for Landed {
    async fn landed(&self, outcome: Result<SignedIn, aeacus::AuthError>, redirect_to: &str) -> Response {
        match outcome {
            // Signed in: the session kept in the cookies, and on to the page asked for.
            Ok(SignedIn::Session(session)) => {
                let mut response = see_other(redirect_to);
                self.0.set(response.headers_mut(), &session);
                response
            }
            // Proved again (`start?intent=again`): the session is the one the cookies hold.
            Ok(SignedIn::Step { .. }) => see_other(redirect_to),
            // A ticket, only for a host that names a second step; and a refusal: the host's page.
            Ok(SignedIn::SecondStep { .. }) | Err(_) => see_other("/sign-in?refused"),
        }
    }
}

// Made from the settings, before the service: the provider's hook holds them.
let cookies = SessionCookies::new(&config)
    // A page's refusal: to the sign-in page. Without it, a 401 problem, for an API.
    .refusing(|_| see_other("/sign-in"));
let oidc = Oidc::new(store.clone(), OidcSettings::new(vec![google]))?.landing(Arc::new(Landed(cookies.clone())));
// ... the service built as above, with `.method(Arc::new(oidc))`.

async fn home(Extension(caller): Extension<Authenticated>) -> String {
    format!("Signed in as {}", caller.user.email)
}

async fn sign_out(State((cookies, service)): State<(SessionCookies, Arc<AuthService>)>, headers: HeaderMap) -> Response {
    let mut response = see_other("/sign-in");
    match cookies.sign_out(&service, &headers, response.headers_mut()).await {
        Ok(()) => response,
        // The store could not be asked: still signed in, and told so.
        Err(error) => aeacus::http::refuse(error),
    }
}

let pages = Router::new()
    .route("/", get(home))
    .route("/sign-out", post(sign_out))
    .with_state((cookies.clone(), service.clone()));
let app = Router::new()
    // `<a href="/auth/v1/oidc/google/start">` signs in; `?intent=again` proves the user again.
    .route("/sign-in", get(|| async { "..." }))
    .merge(cookies.guard(service.clone(), pages))
    .nest("/auth/v1", cookies.api(service));
```

A host's own tests sign a user in with one call, with the `testing` feature (in `[dev-dependencies]`,
never in a server's build): `aeacus::testing::sign_in(&service, "ann@example.com")` gives a `Session`
for the address, as any sign-in makes it (the ban check, the claims hook, the tokens, an audit entry
whose method is `testing`, `amr` `otp`), its user made confirmed if the address has none. It refuses a
banned user, and a user with a second step, which a test signs in through its routes. It is for tests
alone: without the feature it does not exist, and a server must never be built with it.

## Settings from the host's configuration

The settings are built in code, as above. A host that keeps its configuration in a file can read them
from it instead: `AuthConfig` and each method's settings type implement `serde::Deserialize`. The crate
itself reads nothing: no file, no environment variable, and it picks no format. The host deserialises
with what it already uses (`toml`, `serde_json`, a crate that reads the environment through serde).

In code:

```rust
let config = AuthConfig {
    access_token_lifetime: Duration::seconds(600),
    ..AuthConfig::new("https://example.com/auth/v1", "https://example.com", "https://api.example.com")
};
let codes = EmailCodeSettings { attempts: 3, ..EmailCodeSettings::default() };
```

From a file, here TOML:

```toml
[auth]
issuer = "https://example.com/auth/v1"
site_url = "https://example.com"
audience = "https://api.example.com"
access_token_lifetime = 600

[email_code]
attempts = 3
```

```rust
#[derive(serde::Deserialize)]
struct Settings {
    auth: AuthConfig,
    #[serde(default)]
    email_code: EmailCodeSettings,
}
let settings: Settings = toml::from_str(&std::fs::read_to_string("server.toml")?)?;
```

- **A field's name is its Rust name**, and a field the type does not have is an error: a misspelt
  setting is not ignored.
- **A length of time is whole seconds**, as `GET /settings` shows them.
- **A file names only what it changes.** Every other field has the default of the type's `new` or
  `default`. What `new` takes has none: `TotpSettings::issuer`, and `PasskeySettings::rp_id` and
  `origins`, are an error where the file is read if left out; `AuthConfig`'s `issuer`, `site_url` and
  `audience` are refused by `validate`, as an empty one built in code is.
- **What is read is checked as what is built in code is**: by the same `validate`, when the service or
  the method is made. Reading alone checks no range.
- **Nothing secret is read.** Signing keys, the second step's keys and the mailer's password are no
  settings types. A provider has a client secret, so `OidcSettings::providers` is not read, and a file
  that names it is refused: the host adds the providers in code
  (`OidcSettings { providers, ..read }`).

## Three crates

The stores are crates of their own, decided before anything is published, since moving a public item
to another crate afterwards breaks every host. The grounds, measured at 0.7.0 with every feature on,
in the `dev` profile:

- **A store is written the same way from outside as the crate's two.** `aeacus-postgres` and
  `aeacus-sqlite` use nothing of `aeacus` that a host's own store, or a third backend, cannot: of
  everything that is `pub(crate)` or narrower, the stores used nothing from outside themselves, so
  the split made nothing public. `Core::sign_in` is still the only way to a session.
- **A host builds one backend's code and dependencies.** That was so with features; it is now so by
  the crate it names, and `aeacus` itself has no `sqlx`.
- **Rebuilds.** A clean build is 61 s (283 s of processor time over 367 crates), 18 s of it the
  crate's own code and 30 s `aws-lc-sys`: the dependencies', mostly, which no split changes. With
  incremental compilation a change anywhere rebuilds in about 2 s, before and after. Without it, the
  worst case, a change anywhere cost 15 s as one crate; split, a change in the core or a method costs
  11 s and a change in a store 3 to 4 s.

What it costs, and what holds it together:

- **The methods are not split.** Each store implements each method's store trait: a crate to a method
  would have every store depend on every method behind the same features, more manifests for the
  same coupling.
- **One version, one changelog**: the workspace's (`[workspace.package]`), bumped by `cargo xtask
  release` for all three.
- **A change to what a store does is still made in both**, and the tests still say if they agree: the
  API's tests and the store suite stay in `aeacus`, which depends on both stores for its tests alone.
- **The glue for hosts** (`axum`, `tokio`, `smtp`, `logout`) stays a feature of `aeacus`.

To look at again: a method that needs its own version, or a store whose own tests should live with it.
