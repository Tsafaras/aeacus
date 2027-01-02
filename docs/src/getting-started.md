# Getting started

The host builds an `AuthService` from the pieces it wants, and serves it as an
`axum` router. The crate starts no task, reads no file and no environment
variable by itself: every piece is named in code, and the settings may be read
[from a file](#settings-from-a-file).

## The smallest server

One provider, SQLite, no mail server, on one machine:

```rust
// aeacus = { version = "...", features = ["axum", "oidc", "sqlite", "tokio"] }
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aeacus::core::allow::AllowList;
use aeacus::core::emails::Emails;
use aeacus::core::ports::LogMailer;
use aeacus::core::service::Required;
use aeacus::runtime::{Spawn, delete_expired_every};
use aeacus::store::sqlite::{self, SqliteStore};
use aeacus::{AuthConfig, AuthService, JwkKeys, Oidc, OidcSettings, Provider, Secret};
use axum::Router;
use tokio::signal::unix::{SignalKind, signal};

// The file is made if it is missing; a write waits five seconds at most.
let pool = sqlite::connect("sqlite://auth.db", 5).await?;
// The core's tables, and those of the methods named.
sqlite::migrate(&pool, &[sqlite::OIDC]).await?;
let store = Arc::new(SqliteStore::new(pool));

// Registered at Google with the redirection URI `https://example.com/auth/v1/oidc/google/callback`.
let google = Provider::google("<client id>", Secret::new(std::env::var("GOOGLE_CLIENT_SECRET")?));

// The issuer (where the API is served), the site, and the host's services that take the tokens.
let config = AuthConfig::new("https://example.com/auth/v1", "https://example.com", "https://api.example.com");
// Runs what an answer leaves to do, an e-mail above all. Kept, to wait for it as the server stops.
let work = Spawn::default();
let required = Required {
    store: store.clone(),
    // The signing key: made in this file at the first start, readable by its owner alone.
    keys: Arc::new(JwkKeys::from_file(Path::new("signing.jwks"), None)?),
    background: Arc::new(work.clone()),
    // What tells a user of a change to its account. `LogMailer` sends nothing, and logs that it did not.
    mailer: Arc::new(LogMailer),
    // The crate's own texts, in English and in Greek: "The e-mails" says how to change them.
    emails: Emails::default(),
};
let service = Arc::new(
    AuthService::builder(config, required)
        .method(Arc::new(Oidc::new(store, OidcSettings::new(vec![google]))?))
        // Sign-up is on by default: only this domain's verified addresses become users.
        .hook(Arc::new(AllowList::new(&["example.com"])?))
        .build()?,
);
// What has run out is deleted at once, then every hour.
tokio::spawn(delete_expired_every(service.clone(), Duration::from_secs(3600)));
let app = Router::new().nest("/auth/v1", aeacus::http::router(service));

let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
// Told to stop, by systemd or Docker, it answers the requests it has and takes no more.
let mut stop = signal(SignalKind::terminate())?;
axum::serve(listener, app)
    .with_graceful_shutdown(async move {
        stop.recv().await;
    })
    .await?;
// Then the work those answers left ends: ten seconds at most.
tokio::time::timeout(Duration::from_secs(10), work.finish()).await.ok();
```

## Features

The core has no feature. The rest is optional:

| Feature | Adds |
|---|---|
| `postgres` | `store::postgres`: `connect`, `PgStore` on the `auth` schema, `migrate` and `pending`, and `PgFunctionHook`: a claims hook, or what says who is invited, written as a database function |
| `sqlite` | `store::sqlite`: `connect`, `SqliteStore` on tables named `auth_`, in a file, `migrate` and `pending`. SQLite is built in |
| `axum` | `http::router`: the API as a `Router`; `cookies::SessionCookies`: a session kept in cookies |
| `smtp` | `SmtpMailer`: sends each e-mail as HTML |
| `totp` | `Totp`: a second step by an authenticator app |
| `passkeys` | `Passkeys`: signing in with a passkey |
| `oidc` | `Oidc`: signing in with an account at a provider |
| `clients` | `Clients`: a user's scripts, services and CI jobs |
| `logout` | `HttpLogoutReceiver`: tells a back end of the host's over HTTPS that a session ended |
| `tokio` | `runtime`: `Spawn` and `delete_expired_every`, for a host on tokio |
| `testing` | the suite every store must pass, and `testing::sign_in`, for tests alone |

E-mailed codes (`EmailCode`) and links (`MagicLink`) need no feature.

## Adding to it

**PostgreSQL** in place of SQLite changes the store alone:

```rust
let pool = postgres::connect(&database_url, 10).await?;
postgres::migrate(&pool, &[postgres::EMAIL_CODE, postgres::MAGIC_LINK]).await?;
let store = Arc::new(PgStore::new(pool.clone()));
```

**E-mailed codes and links** need a mail server, named in `Required`.
[What they say](emails.md) is written already:

```rust
let code = EmailCode::new(store.clone(), EmailCodeSettings::default())?;
let link = MagicLink::new(store.clone(), MagicLinkSettings::default())?;
let required = Required {
    mailer: Arc::new(SmtpMailer::new("smtp://mail:25", "App <app@example.com>")?),
    emails: Emails { app_name: Some("Acme".to_owned()), ..Emails::default() },
    // ... the rest as above.
};
```

**Everything else is a line of the builder.** At least one method is needed;
each has its tables, passed to `migrate`:

```rust
let service = AuthService::builder(config, required)
    .method(Arc::new(code))
    .method(Arc::new(link))
    // `postgres::PASSKEYS`: the site's id and its origins.
    .method(Arc::new(Passkeys::new(store.clone(), PasskeySettings::new("example.com", &["https://example.com"]))?))
    // `postgres::OIDC`: each provider registered with `{issuer}/oidc/{name}/callback`.
    .method(Arc::new(Oidc::new(store.clone(), OidcSettings::new(vec![
        Provider::google("<client id>", google_secret),
        Provider::github("<client id>", github_secret),
        Provider::openid_connect("corp", "https://login.corp.example", "<client id>", corp_secret),
    ]))?))
    // `postgres::CLIENTS`: the scopes there are, and the issuers whose tokens a client may trade.
    .method(Arc::new(Clients::new(store.clone(), ClientSettings {
        issuers: vec!["https://gitlab.com".to_owned()],
        ..ClientSettings::new(&["deploy", "read"])
    })?))
    // `postgres::TOTP`: offered to users, or asked of everyone with `required: true`. Its secrets are
    // encrypted under keys of the host's: 32 random bytes each, with an id, oldest first.
    .second_step(Arc::new(Totp::new(
        store.clone(),
        TotpKeys::new(vec![("2026-12".to_owned(), totp_key)])?,
        TotpSettings::new("Example"),
    )?))
    // Back ends to tell when a session ends, any number of them.
    .logout_receiver(Arc::new(HttpLogoutReceiver::new("https://api.example.com/logout", None)?))
    // The host's say over a token's claims, and over who may sign in.
    .hook(Arc::new(PgFunctionHook::new(pool.clone(), "public.access_token_hook")?))
    // With `config.sign_up = SignUp::Invitation`, and then alone: who may sign up.
    .invitations(Arc::new(PgFunctionHook::new(pool, "public.is_invited")?))
    .build()?;
```

**Keys on more than one server**: make a JWKS once with `JwkKeys::generate()`,
keep it where the host's other secrets are, and load it with
`JwkKeys::from_json(&jwks, Some(&admin_keys))`. `admin_keys` is the public half
of the key that signs the host's [admin keys](holds/tokens.md), or `None` for a
host that serves no `/admin/*`.

## Pages rendered on the server

The session can live in cookies, so that no script holds a token and the host
writes no token code. The host names the cookies, says where a browser goes
after a provider (`Landing`), and puts its own routes behind the guard. A route
of its own for any other way in calls the method (`EmailCode::verify`, say) and
hands what it answers to `keep`, as `Landed` does here. The rules are under
[Sessions in cookies](holds/sessions.md#sessions-in-cookies).

```rust
use aeacus::cookies::SessionCookies;
use aeacus::core::model::SignedIn;
use aeacus::core::service::{Authenticated, Core};
use aeacus::http::see_other;
use aeacus::methods::oidc::Landing;
use axum::extract::{Extension, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::{get, post};

struct Landed(SessionCookies);

#[async_trait::async_trait]
impl Landing for Landed {
    async fn landed(
        &self,
        core: &Core,
        headers: &HeaderMap,
        outcome: Result<SignedIn, aeacus::AuthError>,
        redirect_to: &str,
    ) -> Response {
        let Ok(signed_in) = outcome else {
            return see_other("/sign-in?refused");
        };
        let mut response = see_other(match signed_in {
            // For a host with a second step: its page that asks for the code, and sends it with `ticket`.
            SignedIn::SecondStep { .. } => "/second-step",
            SignedIn::Session(_) | SignedIn::Step { .. } => redirect_to,
        });
        // The session's cookies, or the ticket's: what the sign-in got.
        self.0.keep(core, headers, &signed_in, response.headers_mut()).await;
        response
    }
}

let cookies = SessionCookies::new(&config)
    // Where a page's refusal goes. Without it, a 401 problem, for an API.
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
    // With a link to `/auth/v1/oidc/google/start`.
    .route("/sign-in", get(|| async { "..." }))
    .merge(cookies.guard(service.clone(), pages))
    .nest("/auth/v1", cookies.api(service));
```

## Settings from a file

`Settings::load()` reads every setting from `aeacus.toml`, in the folder the
server runs in, and `Settings::read(path)` from any other file:

```toml
[auth]                    # `AuthConfig`
issuer = "https://example.com/auth/v1"
site_url = "https://example.com"
audience = "https://api.example.com"
access_token_lifetime = 600

[emails]                  # `Emails`: see "The e-mails"
app_name = "Acme"

[email_code]              # `EmailCodeSettings`
attempts = 3

[totp]                    # `TotpSettings`
issuer = "Acme"
```

```rust
let settings = aeacus::Settings::load()?;
let required = Required { emails: settings.emails, /* ... the rest as above */ };
let service = AuthService::builder(settings.auth, required)
    .method(Arc::new(EmailCode::new(store.clone(), settings.email_code)?))
```

The sections are `auth`, `emails`, `email_code`, `magic_link`, and with their
features `passkeys`, `totp`, `oidc` and `clients`.

- **A section turns nothing on.** The host names its methods in code, and gives
  each its settings. `[auth]` must be there. `passkeys` and `totp`, in which the
  host names something, are `None` without their section.
- A field has its Rust name. An unknown field is an error, and so is an unknown
  section, or one of a feature that is off.
- A length of time is in whole seconds.
- A field left out has the default of the type's `new` or `default`. What `new`
  takes is refused if missing, but for `ClientSettings`' scopes: without them
  there are none.
- What is read is checked as what is built in code is, when the service or the
  method is made.
- Nothing secret is read. A file that names `OidcSettings::providers`, which
  hold client secrets, is refused: add them in code
  (`OidcSettings { providers, ..settings.oidc }`).

**In a file of the host's own**, whatever its format, each type is nested as it
is: `AuthConfig`, `Emails` and each method's settings implement
`serde::Deserialize`. A relative path in `Emails` then starts where the server
runs, or at the `folder` the host sets.

## In the host's tests

With the `testing` feature, in `[dev-dependencies]` alone,
`aeacus::testing::sign_in(&service, "ann@example.com")` gives a `Session` as any
sign-in makes it, and makes the user if there is none. It refuses a banned user
and one with a second step. A server must never be built with this feature.

## A token of the host's own

A host that issues a token beside the crate's (an invitation, say) can make it
the same way: `core::secret::random_hex::<32>()` is 256 random bits in hex, a
`Secret` (`None` if the system's generator fails), and
`core::secret::sha256_hex` is what to store of it: SHA-256 in lower-case hex,
which will not change. Checking such a token and limiting its use are the
host's.
