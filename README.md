<p align="center"><img src="assets/logo.svg" alt="aeacus logo" width="160" height="160"></p>

# aeacus

A sign-in server as a library, with its HTTP API and its tables in PostgreSQL's `auth` schema or in a
SQLite file: users who sign up
by e-mail or are made by an admin, who sign in by e-mail (a code sent to the user's address and typed
into the app, or a link sent there, opened, and its code traded for a session with PKCE: the host names
which, or both), with a passkey they added once signed in, or with their account at a provider
(OpenID Connect: Google, GitLab or any other; GitHub), a second step by an authenticator app
for those who turn it on, or for everyone, sessions renewed with refresh tokens used once, ES256 access tokens whose claims a hook of the host
application completes; and a user's clients (scripts, services, CI jobs) that act for it, each proving
itself with a key of its own or a token of an issuer the host trusts, for a short-lived token and no
session.

## Shape

```
core                              framework-free: what every way to sign in shares
 ├─ AuthService (service.rs)      the methods the host named, and the use cases they share: a session
 │                                renewed and ended, a user's metadata, the admin's calls, the settings
 │   └─ Core                      what a method is given: Core::sign_in, the one way to a session
 │                                (banned check, second step, claims hook, tokens, audit entry), and
 │                                the one way to add a proof to a session that exists;
 │                                Core::sign_in_vouched, the same for a method that vouches for an
 │                                address, with the rules of linking; Core::add_identity and
 │                                require_fresh_proof, for a way in added; Core::sign_in_client,
 │                                the one way to a client's token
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
     └─ ClaimsHook                the host's say over a token's claims              store::postgres::PgFunctionHook, core::ports::NoHook,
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
 ├─ testing::suite                the suite every store must pass, and each method's part
 │                                (methods::*::store::testing::suite): the `testing` feature
 ├─ postgres::PgStore             all of them, and each method's, a file to each; migrate, and each owner's
 │                                steps (migrations/postgres/)
 └─ sqlite::SqliteStore           the same on SQLite, in a file and with no server: tables named
                                  `auth_`, migrate, and each owner's steps (migrations/sqlite/)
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

The core has no feature. What a server is made of is optional:

| Feature | Adds |
|---|---|
| `postgres` | `store::postgres`: `PgStore` on the `auth` schema's tables; `migrate`, which brings them up to date (below); `PgFunctionHook` |
| `sqlite` | `store::sqlite`: `SqliteStore` on tables named `auth_`, in a file and with no server (SQLite is built in); `connect` (WAL mode, a busy timeout) and `migrate` ("The schema"). The claims hook is a `ClaimsHook` the host writes in Rust |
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
use aeacus::core::service::{NOTICE_VARIABLES, Notice};
use aeacus::core::template::EmailTemplate;
use aeacus::logout::HttpLogoutReceiver;
use aeacus::methods::{email_code, magic_link};
use aeacus::runtime::Spawn;
use aeacus::smtp::SmtpMailer;
use aeacus::store::postgres::{self, PgFunctionHook, PgStore};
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
let service = AuthService::builder(config)
    .store(store)
    .method(Arc::new(code))
    .method(Arc::new(link))
    // A JWKS of private ES256 keys, kept where the host's other secrets are: `JwkKeys::generate()` makes
    // one. On one server, `JwkKeys::from_file(path, None)` keeps it in a file, made the first time.
    .keys(Arc::new(JwkKeys::from_json(&jwks, Some(&admin_secret))?))
    // A `core::ports::Background`: on tokio, `runtime::Spawn` (the `tokio` feature), or the host's own.
    .background(Arc::new(Spawn))
    // The e-mail that tells a user a way in was added or removed: not optional.
    .notice(Notice {
        mailer,
        template: EmailTemplate::new("Your ways in", &std::fs::read_to_string("notice.html")?, NOTICE_VARIABLES)?,
    })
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

The same on SQLite, with the `sqlite` feature: only the store's three lines change, and the hook, which
is the host's own `core::ports::ClaimsHook` in Rust (or none).

```rust
use aeacus::store::sqlite::{self, SqliteStore};

// The file is made if it is missing. WAL mode, a five-second wait for another writer, foreign keys on.
let pool = sqlite::connect("sqlite://auth.db", 5).await?;
sqlite::migrate(&pool, &[sqlite::EMAIL_CODE, sqlite::MAGIC_LINK]).await?;
let store = Arc::new(SqliteStore::new(pool.clone()));
let app = Router::new().nest("/auth/v1", aeacus::http::router(Arc::new(service)));
```

The smallest server: one provider, SQLite, no mail server, on one machine. Every piece is the crate's,
and each is optional: a host that has its own names it instead.

```rust
// aeacus = { version = "...", features = ["axum", "oidc", "sqlite", "tokio"] }
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aeacus::core::allow::AllowList;
use aeacus::core::ports::LogMailer;
use aeacus::core::service::{NOTICE_VARIABLES, Notice};
use aeacus::core::template::EmailTemplate;
use aeacus::runtime::{Spawn, delete_expired_every};
use aeacus::store::sqlite::{self, SqliteStore};
use aeacus::{AuthConfig, AuthService, JwkKeys, Oidc, OidcSettings, Provider, Secret};

let pool = sqlite::connect("sqlite://auth.db", 5).await?;
sqlite::migrate(&pool, &[sqlite::OIDC]).await?;
let store = Arc::new(SqliteStore::new(pool));
// Registered at Google with the redirection URI `https://example.com/auth/v1/oidc/google/callback`.
let google = Provider::google("<client id>", Secret::new(std::env::var("GOOGLE_CLIENT_SECRET")?));
let config = AuthConfig::new("https://example.com/auth/v1", "https://example.com", "https://api.example.com");
let service = Arc::new(
    AuthService::builder(config)
        .store(store.clone())
        .method(Arc::new(Oidc::new(store, OidcSettings::new(vec![google]))?))
        // The signing key, made in this file at the first start and kept, readable by the owner alone.
        .keys(Arc::new(JwkKeys::from_file(Path::new("signing.jwks"), None)?))
        .background(Arc::new(Spawn))
        // No mail server, by name: the notice of a way in added or removed is logged, without its body
        // or its address. Its template is still checked.
        .notice(Notice {
            mailer: Arc::new(LogMailer),
            template: EmailTemplate::new("Your ways in", "{{ kind }} {{ change }}", NOTICE_VARIABLES)?,
        })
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

## The API

`openapi.json` describes it (OpenAPI 3.1), and `tests/openapi.rs` holds the router to it, route for route.

| Route | What it does |
|---|---|
| `GET /health` | the server's name and version |
| `GET /settings` | the ways to sign in that are on, each with its terms, whether sign-up is, and the second step if there is one: `{"methods": {"email_code": {...}, "magic_link": {...}}, "sign_up": true, "second_step": {"totp": {...}}}` |
| `GET /.well-known/jwks.json` | the public keys |
| `POST /session/refresh` | `{"refresh_token", "account_role"?}`: the session renewed |
| `POST /session/revoke` | a form, `token=…&token_type_hint=…`: RFC 7009's revocation, the way to sign out (below); 200, no body |
| `DELETE /session?scope=others\|all` | ends the caller's other sessions, or all the user's (`all` unless named), after a fresh proof; 204 |
| `GET /session` | the caller's sessions, the newest made first: `{"sessions": [{"id", "created_at", "refreshed_at", "auth_time", "amr", "current"}]}` |
| `DELETE /session/{id}` | one of the caller's sessions ended, whichever, after a fresh proof; 204 |
| `PATCH /me` | `{"user_metadata"}`: the caller's metadata, over the keys held |
| `GET /me/identities` | the caller's ways in: `{"identities": [{"id", "kind", "subject", "created_at"}]}`, oldest first |
| `DELETE /me/identities/{id}` | one of them removed, after a fresh proof, never the last (204) |
| `POST /email-code` | `{"email"}`: a code e-mailed; answers the code's terms; with the caller's token and its own address, a code to prove it again, at once (below) |
| `POST /email-code/resend` | `{"email"}`: the confirmation's code again |
| `POST /email-code/verify` | `{"email", "code", "confirmation"?, "account_role"?}`: a session; with the caller's token, the caller proved again (below) |
| `POST /magic-link` | `{"email", "code_challenge", "code_challenge_method": "S256", "redirect_to"?}`: a link e-mailed; answers the link's terms; with the caller's token and its own address, a link to prove it again, at once (below) |
| `POST /magic-link/resend` | the same: the confirmation's link again |
| `GET /magic-link/open?token&confirmation?&redirect_to` | the link opened: a 303 to the landing page, with a code or why not |
| `POST /magic-link/session` | `{"code", "code_verifier", "account_role"?}`: an opened link's code, for a session, or the caller proved again |
| `POST /magic-link/verify` | `{"token", "confirmation"?, "account_role"?}`: an admin's link's token, for a session, or the caller proved again |
| `GET /totp` | whether the caller has a second step, and its recovery codes left: `{"on", "recovery_codes"}` |
| `POST /totp/enroll` | `{"ticket"?}`: a secret for an authenticator app, shown once: `{"secret", "uri"}` |
| `POST /totp/verify` | `{"ticket"?, "code"}` or `{"ticket"?, "recovery_code"}`: the second step, for the session, or as a step of the caller's; the first code of a secret turns it on and answers `recovery_codes` too |
| `POST /totp/recovery-codes` | `{"code"}` or `{"recovery_code"}`: ten new recovery codes for the caller, shown once, the old ones stopped: `{"recovery_codes"}` |
| `POST /totp/disable` | `{"code"}` or `{"recovery_code"}`: the caller's second step turned off (204) |
| `DELETE /admin/users/{id}/totp` | a user's second step removed (204) |
| `POST /passkeys/challenge` | a sign-in's challenge, for anyone: `{"challenge_id", "options"}`, `options` WebAuthn's `{"publicKey"}` in JSON |
| `POST /passkeys/verify` | `{"challenge_id", "credential", "account_role"?}`: the device's answer, for a session, or the caller proved again |
| `POST /passkeys/register` | a registration's challenge for the caller, after a fresh proof: `{"challenge_id", "options"}` |
| `GET`, `POST /passkeys` | the caller's passkeys, `{"passkeys": [{"id", "name", "created_at"}]}`, oldest first; `{"challenge_id", "credential", "name"}`, the device's answer to a registration: the passkey added, after a fresh proof |
| `PATCH /passkeys/{id}` | `{"name"}`: one of the caller's passkeys named again (204); removed as any way in (`DELETE /me/identities/{id}`) |
| `GET /oidc/{provider}/authorize?code_challenge&code_challenge_method=S256&redirect_to?&intent?` | a sign-in at the provider: a 303 there, and the browser's cookie; with `intent=again`, a flow to prove again the user whose token its code is traded with |
| `GET /oidc/{provider}/callback` | the provider's answer: a 303 to the landing page with a code, or the one refusal |
| `POST /oidc/session` | `{"code", "code_verifier", "account_role"?}`: the code traded for a session, or, the code of a flow started with `intent=again`, the caller proved again |
| `GET /oidc/{provider}/start?redirect_to?&account_role?&intent?` | for a host that renders its pages on the server (with `Oidc::landing`): as `authorize`, the PKCE verifier made by the server and kept in a second cookie of the browser's; with `intent=again` to prove again the user signed in on the browser, with `intent=link` to link an account to it |
| `GET /oidc/{provider}/landing?code&redirect_to?&account_role?&intent?` | where such a flow lands: the code traded with the cookie's verifier, and the session, the step added, the account linked, or the refusal, given to the host's `Landing`, which answers |
| `POST /oidc/{provider}/link` | `{"code_challenge", "code_challenge_method": "S256", "redirect_to"?}`: the caller starts linking an account at the provider, after a fresh proof: `{"url", "expires_in"}`, where to send the browser |
| `GET /oidc/{provider}/link?start` | the browser sent with a link's start: a 303 to the provider, and the browser's cookie, or the callback's one refusal |
| `POST /oidc/link` | `{"code", "code_verifier"}`: a link's code, with the token that started it, for the account added as a way in: the identity, after a fresh proof |
| `GET`, `POST /admin/users` | a page of users (`?email&per_page&after`), `{"users", "total", "next"?}` (below); a user made, with its `roles` if given |
| `GET`, `PATCH`, `DELETE /admin/users/{id}` | a user; changed (a ban, `banned` and `ban_duration`, ends its sessions; `roles` replaces its roles; below); deleted (204) |
| `GET /admin/users/{id}/identities` | a user's ways in, as `/me/identities` |
| `DELETE /admin/users/{id}/identities/{identity}` | one of them removed, never the last (204) |
| `GET`, `DELETE /admin/users/{id}/sessions` | a user's sessions, as `GET /session`; every one of them ended: `{"sessions_ended"}` |
| `DELETE /admin/users/{id}/sessions/{session}` | one of them ended (204) |
| `DELETE /admin/sessions` | every session of every user ended: `{"sessions_ended"}` |
| `POST /admin/magic-links` | `{"email", "redirect_to"?}`: a link's token for a user, answered and e-mailed to nobody, for `/magic-link/verify` |
| `POST /clients/token` | a form: a client's proof, its key's assertion (`client_credentials`) or an issuer's token (token exchange), for `{"access_token", "token_type": "bearer", "expires_in", "scope"?}` and no refresh token (below) |
| `GET`, `POST /clients` | the caller's clients, `{"clients": [...]}`, oldest first; `{"name", "scope"?, "jwk"}` or `{"name", "scope"?, "issuer", "subject"}`, and `"expires_at"?`: a client made, after a fresh proof |
| `DELETE /clients/{id}` | one of the caller's clients revoked, at once (204) |
| `GET`, `POST /admin/users/{id}/clients`; `DELETE /admin/users/{id}/clients/{client}` | a user's clients; one made; one revoked |

`/admin/*` take the admin key, or the session of a user who holds the role `admin`; from such a user,
every route there that is not a `GET` asks a fresh proof first (Roles, below).

Every route that takes a bearer takes the session's cookie in its place, for a host that serves
the routes with `SessionCookies::api` and for no other ("A session can be kept in the browser's
cookies", below).

A method's routes exist only when the host names the method: `/email-code*` with `EmailCode`,
`/magic-link*` and `/admin/magic-links` with `MagicLink`, `/passkeys*` with `Passkeys`, `/oidc/*` with `Oidc`, `/totp/*` and
`/admin/users/{id}/totp` with a second step (`Totp`), `/clients*` and `/admin/users/{id}/clients*` with
`Clients`. A `MagicLink` made by
`MagicLink::admin_links(store, settings)`, with no mailer or templates, e-mails nothing, has
`/admin/magic-links` and `/magic-link/verify` alone, and `GET /settings` does not list it: a host that
signs users in by code alone keeps an admin's way to a session. Any route that does not exist is a 404 with no body: there is no password, anonymous or phone
sign-in, no implicit flow, and no route of sign-up's own (below).

A session is `{"access_token", "token_type": "bearer", "expires_in", "expires_at", "refresh_token",
"user"}`. A user is `{"id", "email", "confirmed_at", "user_metadata", "app_metadata",
"banned", "ban_seconds_left", "roles", "last_sign_in_at", "created_at", "updated_at"}`, the times RFC
3339 or `null`. `banned` says whether the user is banned now; `ban_seconds_left` is what a timed ban
has left, rounded up so that one still on never reads 0, and 0 for a ban with no end or for none.
`roles` is the list of roles an admin gave the user, empty for most (Roles, below).

`GET /admin/users` lists the users newest first, and by id, highest first, among those made at once:
the same order on every call. `email` keeps only the users whose address holds it, in any case, as
written (`%` and `_` are no wildcards). `per_page` is 1 to 1000, 50 if not given. The answer has
`total`, how many users the filter holds in all, and `next` unless the page is the last: given back
as `after`, it asks for the page that follows, from the last user of this one, so a user made while
an admin reads neither repeats one nor hides one, and a host never asks for an empty page. There
are no page numbers: a host counts pages from `total` and `per_page`, and goes from one to the next.
A `page` in the query is refused (`invalid_request`, 400), not ignored: ignored, every number would
answer the first page, and a host that counts pages up would never reach the last.

A route that takes a proof (`/email-code/verify`, `/magic-link/session`, `/magic-link/verify`, a
method's own) answers one of three things, each a 200:

- a session, as above;
- `{"second_step", "ticket", "expires_in", "enroll"}` when the user has a second step to make first
  (below): no session, and nothing a host could take for one;
- `{"auth_time"}` when the request carried the token of a user signed in (`Authorization: Bearer`):
  the proof was added to that session as a step, the user **proving itself again**. Nothing new is
  issued: the session's next renewal gives a token whose `auth_time` and `amr` say so, and the crate's
  own check reads the session, so the token already held is good for what needed the proof. A proof
  that is another user's is refused (`other_user`, 403), and a token that is no good as any bearer's
  is (`token_invalid` and the rest); neither uses the proof up. A provider's code is one only if its
  flow was started for it (`intent=again`, below): what a provider answers to a sign-in may be a
  session still open there, where a code e-mailed or a passkey's answer is made as it is given.

A refusal is an RFC 9457 problem, `Content-Type: application/problem+json`, of type `about:blank`:
its `title` is the HTTP status phrase, the same at every occurrence (RFC 9457 sections 3.1.3 and
4.2.1: "the title SHOULD be the same as the recommended HTTP status phrase"), and what is said of this
one is its `detail`:

```json
{"type": "about:blank", "status": 401, "title": "Unauthorized", "code": "code_invalid", "detail": "The code is wrong or has run out"}
```

`code` is what a client switches on: `invalid_request`, `invalid_json`, `token_missing`,
`token_invalid`, `user_not_found`, `session_ended`, `user_banned`, `not_admin`, `code_invalid`, `second_step_invalid`, `second_step_on`, `second_step_not_found`,
`passkey_invalid`, `link_invalid`, `link_without_flow`, `provider_not_found`, `provider_unavailable`, `invalid_grant`, `refresh_token_invalid`, `refresh_token_reused`,
`email_taken`, `no_user`, `other_user`, `insufficient_user_authentication`, `identity_not_found`, `session_not_found`,
`identity_taken`, `identity_linked`, `last_identity`, `last_admin`, `hook_refused`, `too_many_emails`, `too_many_clients`, `client_token`,
`client_revoked`, `client_not_found`, `invalid_client`, `invalid_scope`, `invalid_target`,
`unsupported_grant_type`, `server_error`. A refusal that must not tell its causes apart is the
same to the byte, `detail` too, for every cause. A `detail` never quotes what the client sent: a body
that is not the JSON asked for is told where and of what kind, not with the parser's words, which
would quote it. A database's own refusal is told under `database` (`{"code", "message", "detail"?,
"hint"?}`) of a `server_error` only when a function of the host application (a trigger's) raised it on
purpose (SQLSTATE `P0001`, `RAISE EXCEPTION`'s, or `PTxxx`): a constraint's own error names the row it
met, a user's id among them, and is not told. On SQLite a trigger's `RAISE(ABORT, 'message')` is such a
refusal, told under the same code, `P0001`: the answer is the same on both backends.

Every answer of a route that can carry a token or a code (`/session/refresh`, `/session/revoke`,
`/email-code/verify`, `/magic-link/open`, `/magic-link/session`, `/magic-link/verify`,
`/admin/magic-links`, `/totp/enroll`, `/totp/verify`, `/totp/recovery-codes`, `/totp/disable`, and a passkey's
challenges and sign-in, `/passkeys/challenge`, `/passkeys/register`, `/passkeys/verify`, and a provider's
routes, `/oidc/{provider}/authorize`, `/oidc/{provider}/callback`, `/oidc/session`, `/oidc/{provider}/start`, `/oidc/{provider}/landing`, `/oidc/{provider}/link`, `/oidc/link`, and `/clients/token`), its refusals too, has `Cache-Control: no-store` and `Pragma: no-cache` (RFC 6749
section 5.1: "in any response containing tokens, credentials, or other sensitive information"), so its
headers say nothing of which it was. A list of ways in carries no secret (an address, a credential's id, an account at a provider)
and is not marked: it answers only a request with `Authorization`, and a shared cache "MUST NOT use a
cached response to a request with an Authorization header field to satisfy any subsequent request"
(RFC 9111 section 3.5).

**Signing out is revoking a token** (RFC 7009). `POST /session/revoke` takes a form
(`application/x-www-form-urlencoded`, as section 2.1 defines the request, unlike the rest of the API):
`token`, once, and `token_type_hint`, which is ignored, since the type is told by the token itself
(section 2.1: the server "MAY ignore this parameter"). A refresh token of a session (live, or revoked
by a renewal) ends that session: its refresh tokens go with it, and the bearer check refuses its access
tokens (`session_ended`), as section 2.1 says the server "SHOULD also invalidate all access tokens
based on the same authorization grant". An access token ends its session too ("the server MAY revoke
the respective refresh token as well"), once verified exactly as the bearer check verifies one (key,
algorithm, `typ`, `iss`, `aud`, an `exp` not passed); an admin key is no access token. **An expired
access token ends nothing**: it is already "an invalid token", for which section 2.2 answers 200
because "the purpose of the revocation request, invalidating the particular token, is already
achieved"; its session is ended with its refresh token. Every token, live, already revoked, expired,
malformed or unknown, is answered the same 200 with no body (section 2.2), `no-store`; a token nobody
has is looked for once, by its hash, whatever its shape. Both types are supported, so
`unsupported_token_type` (section 2.2.1) is never answered. A request without exactly one `token` is
refused, `invalid_request` (400; RFC 6749 section 5.2: "missing a required parameter", "repeats a
parameter").

**There is no client authentication.** Section 2.1 has the server validate "the client credentials
(in case of a confidential client)" and check that the token "was issued to the client making the
revocation request". The clients of sessions are public, with no registration and no credentials
(their one `client_id` is a setting, above), so there is nothing to validate, and every session's
token was issued to the one client there is: holding the token is what allows revoking it. A refresh
token's holder could end its session anyway, by using it twice. A user's client (below) is revoked as
a client, by its user or an admin; its token is no session's, and revoking it ends nothing.

`DELETE /session` keeps what RFC 7009 does not cover: ending the caller's other sessions (`others`)
or all of them (`all`), with its bearer token and after a fresh proof (below). OWASP ASVS 5.0
requirement 7.4.3 asks for "the option to terminate all other active sessions after a successful
change or removal of any authentication factor": the user who has just changed one has just proved
itself, so the option needs no second proof.

## The access token

A JWT access token as RFC 9068 profiles it, signed with ES256.

| Part | Name | Value | Standard |
|---|---|---|---|
| header | `alg` | `ES256`, the signing key's | RFC 7515 section 4.1.1; RFC 8725 section 3.1 |
| header | `kid` | the signing key's, in the JWKS | RFC 7515 section 4.1.4 |
| header | `typ` | `at+jwt` | RFC 9068 section 2.1; RFC 8725 section 3.11 |
| claim | `iss` | `AuthConfig::issuer` | RFC 9068 section 2.2; RFC 7519 section 4.1.1 |
| claim | `exp` | `iat` plus `access_token_lifetime` | RFC 9068 section 2.2; RFC 7519 section 4.1.4 |
| claim | `aud` | `AuthConfig::audience`: the host's services | RFC 9068 sections 2.2 and 3; RFC 7519 section 4.1.3 |
| claim | `sub` | the user's id | RFC 9068 section 2.2; RFC 7519 section 4.1.2 |
| claim | `client_id` | `AuthConfig::client_id`, the site URL unless named | RFC 9068 section 2.2; RFC 8693 section 4.3 |
| claim | `iat` | when the token was signed | RFC 9068 section 2.2; RFC 7519 section 4.1.6 |
| claim | `jti` | a random UUID, new to each token | RFC 9068 section 2.2; RFC 7519 section 4.1.7 |
| claim | `auth_time` | when the user last proved itself: the session's newest step, the same at every renewal | RFC 9068 section 2.2.1; OpenID Connect Core section 2; RFC 9470 section 6.1 |
| claim | `amr` | the RFC 8176 value of each step of the session, in the order they were made: `otp` for a code and for a link, `pop` for a passkey; `oidc:{provider}` for an account at a provider, `oidc:{provider}:session` for the weaker proof again a host may take from a provider with no ID token (below) | RFC 9068 section 2.2.1; OpenID Connect Core section 2; RFC 8176 section 2; OpenID Connect EAP ACR Values 1.0 section 3 |
| claim | `acr` | only when the session has a second step, or a passkey's: the issuer followed by `/acr/second-step` | RFC 9068 section 2.2.1; OpenID Connect Core section 2; RFC 9470 section 6.1 |
| claim | `sid` | the session's id | OpenID Connect Front-Channel Logout 1.0 section 3 (IANA JWT claims registry) |
| claim | `email` | the user's address | OpenID Connect Core section 5.1 |
| claim | `email_verified` | whether the address is confirmed (`confirmed_at` set); never the user's own metadata | OpenID Connect Core section 5.1 |
| claim | `app_metadata`, `user_metadata` | the user's, as the hook leaves them | RFC 9068 section 2.2.2: the host's own, for its services alone |
| claim | `roles` | only when the user holds a role: each as `{"value": <its name>}`, in order | RFC 9068 section 2.2.3.1; RFC 7643 section 4.1.2 |

**`roles`** is the user's own list (Roles, below), which RFC 9068 section 2.2.3.1 has an
authorization server put in the claim of that name, encoded as RFC 7643 has the attribute: section
4.1.2's `roles` is a list of values each with a `value`, "a String or label", so `[{"value":
"admin"}]` and not `["admin"]`. It is absent for a user with none, so a host that gives no role has
the token it had, and its hook may still write a `roles` of its own. It is as old as the token: a
service that must know at once reads the user (`AuthService::authorize_admin` does).

A session keeps its steps in `auth.sessions.amr`, newest first, each `{"method", "amr", "at"}`: the
method's name, its RFC 8176 value, its time; and `"again": true` when it was made while signed in,
`"factor": "second"` for a second step (`"both"` for a way in that is two factors by itself). A proof
made again takes the place of its method's step before, so a session holds each method's newest. The
token's `amr` lists each step's value, oldest first, and is not made unique: a code e-mailed and a
code of an authenticator app are two `otp`, since the claim names "authentication methods used in
the authentication" (OpenID Connect Core section 2) and both were. Its `auth_time` is the newest
step's. A token is not changed by a step added after it was signed (RFC 9470 section 6.1: the two
"are established at user-authentication time and will not change in the event of access token
renewals"; here the authentication is the session's newest, which a renewal reads).

**`acr`** is absent from a session with one step, and for a session with a second step is one
absolute URI, the issuer's own (`https://example.com/auth/v1/acr/second-step`): OpenID Connect Core
section 2 asks for "an absolute URI or an RFC 6711 registered name", and leaves the meaning to the
parties ("will need to agree upon the meanings of the values used"). It means: a way in, then a second
step by something else, or a way in that is two factors by itself. It claims no level of a
registry's: an e-mailed proof is the first step, and OWASP ASVS 5.0 requirement 6.3.6 does not count
e-mail as a factor, so the class is not "multi-factor" and `amr` never says `mfa`. The hook may put
the host's own name for the class in its place. A resource that needs the second step answers as RFC
9470 section 3 says, with `acr_values`.

**Checking a token**, as a host's services should (RFC 9068 section 4, RFC 8725), and as the crate's own
bearer check does: the key is the JWKS's by `kid`, and the algorithm the key's (ES256), never the
header's to choose, so `none` and HS256 are refused; `typ` is `at+jwt` or `application/at+jwt`, in any
case; `iss` is exactly the issuer; `aud` holds the audience; `exp`, `sub` and `sid` are present and `exp`
not passed, or for a client's token (below) `client_id` and `act` in place of `sid`. The crate's own check further finds the user and the session still there and the user not
banned. An admin key (HS256, the shared secret) is a kind of its own, told apart by its key (RFC 8725
section 3.12): it is never a user's token, and a user's token is never an admin key, whatever its claims
(a user who is an admin is one by its role in the store, and its token stays a user's).
It too must have an `exp`, a number (RFC 7519 section 4.1.4: a NumericDate), not passed: a key without
one would never expire.

**A client's token** (`POST /clients/token`) is the same kind of token, signed and checked the same way
and completed by the same hook (told `authentication_method: clients`), with these differences:

| Claim | Value | Standard |
|---|---|---|
| `sub` | the user the client acts for: the user arranged the client beforehand, which RFC 6749 section 4.4 allows ("previously arranged with the authorization server"), so a resource owner is involved | RFC 9068 section 2.2 |
| `client_id` | the client's id | RFC 9068 section 2.2; RFC 8693 section 4.3 |
| `act` | `{"sub": <the client's id>}`: the client acting for the user | RFC 8693 section 4.1 |
| `scope` | the words the client was given, or the part of them asked for; absent when none | RFC 9068 section 2.2.3; RFC 8693 section 4.2 |
| `sid`, `auth_time`, `amr`, `acr` | absent: no user authenticated, and no session is there to end | RFC 9068 section 2.2.1 ("MAY be issued in the context of authorization grants involving the resource owner") |
| `roles` | absent, whatever roles the user holds: a client acts within its scope, and is never an admin | RFC 9068 section 2.2.3 |

The hook may change none of `client_id`, `act` or `scope`, nor add `sid`, `auth_time`, `amr` or `acr`.
The crate's own routes refuse a client's token (`client_token`, 403): a client never makes a client,
changes a way in or the second step, nor ends a session. A host's service that checks the token
alone takes it until it runs out (`access_token_lifetime`); a host's route that must see a revocation at
once asks `Clients::authenticate`, at the cost of a store call, which finds the client still good and its
user there and not banned, and answers the user, the client and the token's scope.

**A host's service holds a client to its scope.** A client's token has its user's `sub`: a service
that checks the signature and `sub` alone would let a client do all its user can. A token with `act`
is a client's, and is allowed only what its `scope` names; one with neither `sid` nor `act` is refused.

**Deviations from the standards**, each for a reason:

- **ES256 only**, where RFC 9068 section 2.1 says servers "MUST include RS256" among their algorithms:
  one asymmetric algorithm, chosen by the key, is the smaller surface (RFC 8725 section 3.2 lets an
  application choose); a resource server's library that verifies ES256 needs nothing more.
- **`client_id` names no registered OAuth client**: the API has no client registration, and the one
  client there is, the host's application, is named by a setting. RFC 8693 section 4.3 defines it as
  "the client identifier of the OAuth 2.0 client that requested the token"; the host's application is
  that client, under a name the host chooses.
- **`amr` is `otp` for a link too.** RFC 8176's registry has no value for a secret e-mailed and opened.
  A code is a one-time password as RFC 4949 defines one ("each password is used only once as
  authentication information"); a link's token is the same kind of secret, carried in a URL instead of
  typed, so `otp` is the least wrong of the registered values (OpenID Connect Core section 2: values
  "SHOULD be from those registered").
- **A passkey's user handle is the user's id**, 16 random bytes, where WebAuthn Level 3 section 14.6.1
  finds it "RECOMMENDED to let the user handle be 64 random bytes": webauthn-rs takes a UUID for it,
  and the user's id is random and names nothing personal, which is what the section asks ("MUST NOT
  include personally identifying information").
- **`amr` is `oidc:{provider}` for an account at a provider**, a value of no registry. OpenID Connect
  Core section 2 says the values "SHOULD be from those registered", and IANA's registry (RFC 8176
  section 6.1, last updated 2024-10-04) has none for a sign-in vouched for by another server: its
  values say how a user proved itself (`pwd`, `otp`, `hwk`, `pop`, ...), which the provider knows and
  does not say. Naming the method and the provider is what the server knows; the `:` keeps the value
  from ever being a registered one, none of which has it. RFC 8176 section 1 leaves room for it: its
  values "are not intended to be an exhaustive set", and those who use the claim "will need to
  agree upon the meanings of the values used, which may be context-specific". The weaker proof again
  of a provider with no ID token (`Provider::weak_proof_again`, below) is `oidc:{provider}:session`:
  what was shown is a session at the provider, not an authentication, and a resource server that
  asks for more than that reads it there.
- **No `acr` for one e-mailed step.** OpenID Connect Core section 2 asks for a value with an agreed
  meaning, an absolute URI or an RFC 6711 name; `0` there means "no confidence that the same person is
  actually there", which is not true either. OWASP ASVS 5.0 requirement 6.3.6 asks "that email is not
  used as either a single-factor or multi-factor authentication mechanism", so no assurance level is
  honest for an e-mailed code or link alone. A second step gives it the one value above.
- **`aud` is a setting, not a `resource` parameter** (RFC 9068 section 3): there is no authorization
  request to carry one. The host names its services in `AuthConfig::audience`, which has no default.
- **A token endpoint's refusal is a problem** (`/clients/token`), where RFC 6749 section 5.2 says it is
  a JSON object with `error`: it carries `error` too, the same value as its `code`, which an OAuth
  client's library reads, and is `application/problem+json`, as every refusal of the API is. Every
  refusal is a 400: `invalid_client` "MAY" be a 401, which would need a `WWW-Authenticate` for an
  `Authorization` header no client sends.
- **A revocation's refusal is a problem**, where RFC 7009 section 2.2.1 says its "error presentation
  conforms to" RFC 6749 section 5.2 (a JSON object with `error`): its `code` is the `error` value
  (`invalid_request`), as every refusal of the API carries it, so a client switches on one field
  everywhere.

## What it holds to

- **No password, no anonymous user.** There is no setting and no route for either; a password given to
  the admin API is not kept.
- **Sign-up is asking for an e-mail, or a provider's verified address** (`AuthConfig::sign_up`, on by
  default; off, only an admin makes users). A first sign-in with a provider is the linking rules'
  (below). `POST /email-code` or `POST /magic-link` with an address no user has makes one, unconfirmed,
  with the address as its way in, and e-mails it a code or a link to sign in with; using it confirms the
  address and makes the session. A user never confirmed asks again the same way. Nothing in the answer
  differs (below), and the work is the background's. The hour's allowance is taken before the user is
  made, so no request past it makes one, and given back when none is made; the user is made with its interval claimed, and of two
  requests at once for one address, the unique index makes one user and the interval lets one e-mail
  go. A user signed up and never confirmed is deleted by `delete_expired` (below), and its owner can
  sign up again. A confirmation (`/resend`) signs nobody up. The request takes no metadata: a user's
  is its own to set once signed in (`PATCH /me`).
- **Asking for an e-mail tells nothing about the address.** `POST /email-code`, `POST /magic-link` and
  their `/resend` refuse a malformed request (400: what the request is, not whose address it names) and
  give every other the same 200, to the byte: whether the address has a user, whether it is confirmed
  or banned, whether it asked too soon, whether the hour's allowance is spent, whether the mail server
  answered. The body is the method's terms, the same for everyone (below). **Nor does the time it
  takes**: the answer is made before the address is looked at. The calls are not `async`
  (`EmailCode::request`, `MagicLink::request`, and their `resend`); they hand the rest (finding the user,
  the limits, the token saved, the e-mail, the audit entry) to `core::ports::Background`, which the host
  runs on its runtime, since the library starts no task. So no address answers slower than another by a
  query, a write or an SMTP exchange. The limits hold all the same, silently, and the audit log records
  what truly became of each request: that is where to look when someone says no e-mail came. A send
  that fails is logged as an error too. The hour's allowance is never an answer either: it is consulted
  only when an e-mail would be sent, so a refusal would say the address has a user. A request with a
  bearer token is held to all this unless the token is a good one of a user signed in and the address
  that user's own way in, which asks to prove the user again (below): a token missing, malformed,
  expired, of a session ended or a user banned, or with another address, makes the request anyone's,
  answered as above. Another address is never looked up for it, and the bearer check depends on the
  token alone.
- **One way to a session.** A method checks its proof and hands it to `Core::sign_in`, which refuses a
  banned user, signs the token (the hook having its say), has the proof used up as the session is made,
  and writes the audit entry. A method has no other way to a session; its proof is its own type, taken
  only by its own routes, so a proof made for one method is never accepted by another.
- **A second step is asked there, once, for every way in.** When the host names one
  (`AuthServiceBuilder::second_step`) and the user has it, a first step makes no session: the store's
  step that uses the proof up makes a ticket instead (`auth.second_step_tickets`, its token 256 random
  bits of which only the hash is kept), good for `AuthConfig::second_step_lifetime` (five minutes; one
  to ten) and for one thing, being traded with the second step for the session. There is no session
  half made for a host to mistake for a whole one. The session then has both steps, and its role is
  the one the first step's client named. That a user has a second step is told only to whoever passed
  the first. A way in that is two factors by itself (`Proof::factor`: a passkey that verified its
  user) is asked none.
- **A proof can be added to a session that exists.** Any route that takes a proof takes it from a user
  signed in too (above), and `Core::sign_in` adds it to the caller's session as a step marked as made
  while signed in, in the store's step that uses the proof up. If the user has a second step, the
  first again leaves a ticket, bound to the session, and both steps are added together: proving
  oneself again is what signing in is.
- **A user has one or more ways in, its identities** (`auth.identities`, the store's `Identities`): its
  own address (kind `email`, the core's, which both e-mail methods sign in by), and those a method owns
  (kind the method's name: a passkey, an account at a provider), each one user's. A user is made with its
  address as its first. The address stays on the user too (`users.email`, its contact and the token's
  `email`), so that one address is one user by one unique index, and a match by address locks the one
  row that says whether it is confirmed: the row every step that touches the user locks first. A user's
  ways in are listed and removed by the user (`/me/identities`) and by an admin (OWASP ASVS 5.0
  requirement 6.5.6: "any authentication factor (including physical devices) can be revoked in case
  of theft or other loss").
- **Adding or removing a way in needs the user to prove itself again** (`Core::require_fresh_proof`,
  for any method to ask): a step of the session made while signed in, by a way in the user has, at
  most `AuthConfig::fresh_proof` old (five minutes; one to fifteen). The sign-in that opened the
  session does not count, however recent; nor does a renewal, which adds no step; nor does a second
  step alone, which is no way in. OWASP ASVS 5.0 requirement 7.5.1 asks for "full re-authentication
  before allowing modifications to sensitive account attributes which may affect authentication such
  as email address, phone number, MFA configuration, or other information used in account recovery";
  it names no window, and the setting is how long the proof is taken to be for the change. Refused as
  RFC 9470 section 3 says: a 401 `insufficient_user_authentication` with `WWW-Authenticate: Bearer
  error="insufficient_user_authentication", error_description="...", max_age="300"`, for the client to
  have the user prove itself and retry. `max_age` there is "the allowable elapsed time in seconds
  since the last active authentication event"; ours is counted from a proof made while signed in. The
  admin key needs none: the key is the proof. A user signed in as an admin needs one for every change
  (Roles, below).
- **Proving oneself again by e-mail is never kept waiting.** A user signed in asks for a code or a link
  with its token and its own address (`EmailCode::request_again`, `MagicLink::request_again`), and it is
  sent at once, whatever was sent before: a user who has just signed up adds a passkey or turns its
  second step on in the same minute. The address's interval is for requests anyone can make, to keep
  strangers' inboxes quiet and say nothing of who has a user; this one is the user's own, who has proved
  who it is, so it neither waits for the interval, nor claims it, nor moves it (`email_sent_at` is left as
  it was): it can't send an anonymous request sooner, nor hold one back. Its answer is made once the
  e-mail is sent, or refused (below). A code or link sent so is taken only with the session that asked
  for it (`email_codes.session_id`, `magic_link_flows.asked_by`): with no token or any other, it is as
  if it were not there. A code's guessing is held by the user's own count of tries instead of the
  interval (the odds, below). The hour's allowance holds it too.
- **The last way in is never removed.** The store counts and removes under the user's lock: of two
  removals at once, the second counts what the first left.
- **Linking is the core's, once** (`Core::sign_in_vouched`, for a method that vouches for an address, a
  provider; its account is found by itself first, the issuer and `sub` together, OpenID Connect Core
  section 5.7, so one issuer's account never matches another's, RFC 9700 section 4.4):
  - an address the method does not say is verified (OpenID Connect Core section 5.1's `email_verified`)
    is never the user's and is not looked up: refused as a way in no user has, the same to the byte and
    after the same store calls whether or not a user has the address;
  - a verified address matches the user that has it, and the account is added to it as a way in;
  - if that user's address was never confirmed, the method's proof confirms it ("affirmative steps to
    ensure that this e-mail address was controlled by the End-User", section 5.1), and every session
    (with its refresh tokens) and every other way in it had is removed: whoever made the user for an
    address not theirs is locked out, and the owner gets it;
  - a verified address no user has signs a user up when `AuthConfig::sign_up` is on, as an e-mailed
    proof does: the provider's word that it verified the address is that proof (section 5.1). The user
    is made confirmed, with two ways in, the address and the account; whose addresses may sign up is
    the claims hook's to say (below). The audit log says `signed_up`, with the method and the provider; the user is
    sent no notice, since none of its ways in changed. With sign-up off, or for a caller signed in
    (who proves itself again, and is never another user), it is refused: `no_user`, told only to
    whoever proved the account; an unverified address gets the same, sign-up on or off.

  The match, the user made, the confirmation, the removals and the session are one step of the store
  (`Identities::link_identity`), under the user's lock, decided by what holds under it: of two sign-ins
  at once, the second finds the account linked and only signs in, and of two sign-ups at once one
  makes the user and the other, its step having made nothing, finds it and only signs in. The claims
  hook is asked for a new user's claims before that step makes the user.
- **Who may sign up is the claims hook's to restrict.** With `sign_up` on, any account at a provider
  with a verified address becomes a user. A hook that refuses restricts that: it is asked after the
  proof and before anything is made of it, so a user it refuses is never made by a provider, and gets
  no token (an e-mailed code's sign-up leaves only a user never confirmed, which `delete_expired`
  removes). It is asked at every token, so it restricts who signs in as well, renewals included. The
  crate has one ready, `core::allow::AllowList`: `AllowList::new(&["ann@other.example", "example.com"])`
  lets in an address listed, or one whose domain is listed, compared whole in lower case (as the crate
  keeps addresses): `example.com` lets in `bob@example.com`, not `bob@eu.example.com` (a subdomain is
  listed by itself), nor `evil-example.com` or `example.com.evil.org`. Only an address someone proved
  counts (`email_verified`, OpenID Connect Core section 5.1): the core never takes a provider's
  unverified address as a user's, and the list refuses a token whose address was never confirmed. An
  empty list, `*` and a leading or trailing dot are refused when it is made. `.then(hook)` asks the
  host's own hook after it, with the same input: `.hook(Arc::new(AllowList::new(&domains)?.then(mine)))`.
  Its refusal is the hook's (403 `hook_refused`, "This address may not sign in here"), and comes only to
  whoever has just proved the address: it is about the address, the same whether or not it has a user,
  and tells nobody else anything.
- **Every way in added or removed is told**: an audit entry, and an e-mail to the user's address
  (`Notice`, its template the host's and not optional; OWASP ASVS 5.0 requirement 6.3.7: "users are
  notified after updates to authentication details"). The address is told even while unconfirmed: it
  is where its owner learns of a user made for it.

  A host with no mail server (its ways in a provider, or passkeys) names that by name: the notice's
  mailer is `core::ports::LogMailer`, which sends nothing and logs, at `warn`, that an e-mail of this
  subject was not sent. It never logs the body, which a method's e-mail fills with a code or a link, nor
  the address, which is a person's (OWASP ASVS 5.0 requirement 16.2.5, as guidance: "it may not be
  allowed to log certain data, such as credentials"); the audit log's entry of the change names the
  user.
  Named as an e-mail method's mailer by mistake, it leaks nothing: that method's codes and links are
  never delivered, and nobody signs in by it.
- **Asymmetric tokens only.** Access tokens are signed with ES256. A shared secret only verifies an admin
  key, and a token signed with it is nobody's; the algorithm is the key's, never the token's to choose.
  A user's token is never an admin key, whatever claims its hook gives it.
- **Roles: three things have the name, and only one is a user's.**
  - **A user's roles** (`User::roles`, `roles` in the API, the column `users.roles`): a short list of
    plain words (lower-case letters, digits, `_`; 16 at most, each once, in order), empty for most
    users and never null. Only an admin sets it (`POST /admin/users`, `PATCH /admin/users/{id}`, the
    list given taking the place of the one held); a user never changes its own, since `PATCH /me`
    writes `user_metadata` only. It is in the user's tokens as `roles` (above). The crate knows one
    name, `admin`; any other is the host's to read. This is who is an admin, not a permission system:
    there are no permissions, groups or scopes of a role.
  - **`AuthConfig::admin_key_roles`** is nothing of a user's: the values of the `role` claim that make
    a token signed with the shared secret an admin key (`service_role` by default).
  - **`account_role`** is nothing a user holds either: what one session is for, named by the client
    where the session is made or renewed, kept with the session and told to the hook, which alone
    says what it means (Behaviour to know).
- **A user who holds `admin` is an admin with its own session.** `/admin/*` take it beside the admin
  key, and `AuthService::authorize_admin` answers the same for a host's own routes (who the admin is:
  `Admin::Key`, or `Admin::User` with the caller), so no host writes the check. The session is checked
  as any is (never a client's token, an ended session's or a banned user's), and the role is read
  from the user in the store at the time of the call, never from the token: a role taken away, and a
  ban, hold at once, with the token the user still has (OWASP ASVS 5.0, 8.3.2: "changes to values on
  which authorization decisions are made are applied immediately"). Every caller with a token of ours
  who is not an admin has one refusal, `not_admin`, the same whether or not the user asked about
  exists, and the audit log says why.
- **An admin signed in proves itself again before a change.** Reading (`GET`) needs nothing more.
  Everything else under `/admin/*` (a user made, changed, banned, deleted, its roles, its sessions
  ended, a way in, a second step or a client removed, a client or a link made) needs a fresh proof
  (`AuthService::authorize_admin_change`, `Core::require_fresh_proof`), refused without one as RFC
  9470 section 3 says. No standard asks for it; OWASP ASVS 5.0, 7.5.3, does: "further authentication
  with at least one factor or secondary verification before performing highly sensitive transactions
  or operations". The admin key is asked nothing.
- **The first admin is named in the settings; no admin removes the last.**
  `AuthConfig::first_admin` is an address. Its user is given `admin` as it signs in, in the step
  before its session's token is signed, if its address is confirmed (by that proof or one before) and
  no admin not banned is there. So whoever only claims the address gets nothing: a user made for it
  by signing up holds no role until the address is proved, and if no user has it yet nothing happens
  until one signs in. (A user a provider's sign-in has just made is given it at its next sign-in.)
  Once there is an admin the setting does nothing: the first admin is an admin like any other, which
  another may make one no longer. With no address named, the default, no user becomes an admin but
  by an admin's word, and a host that gives none has no roles: its users' `roles` is `[]`, its
  tokens have no `roles`, and `/admin/*` take the admin key alone, as before.
  A user signed in as an admin never leaves the host without an admin: taking the role from the
  last admin not banned, banning it, or deleting it, itself or another, is refused (`last_admin`,
  409). A banned admin does not count, and a timed ban run out bans no one. The store decides it in
  the step that would make the change (`store::UserChange::keep_an_admin`): PostgreSQL has such
  steps, and the one that makes the first admin, take one advisory lock of the transaction first
  and so go one at a time, each seeing what the one before left; SQLite's steps hold its write lock.
  Of two admins removing each other at once, one is refused. The first admin named in the settings
  counts as any admin does, by the role it holds. The admin key is held to none of this: it is the
  host itself, and it removes the last admin if asked, as a host does that wants its roles gone.
- **A key the crate makes is as good as one brought.** `JwkKeys::generate()` gives a JWKS of one new
  key, to keep and load with `from_json`: P-256 from the operating system's generator (RFC 8725
  section 3.5, by RFC 7515 section 10.1), `x`, `y` and `d` each its full 32 bytes (RFC 7518 sections
  6.2.1.2, 6.2.1.3 and 6.2.2.1), `alg` `ES256`, `key_ops` `sign` and `verify` and no `use` (RFC 7517
  section 4.3: they "SHOULD NOT be used together"; the half published at the JWKS route has `use` `sig`
  and no `key_ops`, by the same rule), and its JWK Thumbprint as its `kid` (RFC 7638
  section 3.4), so two keys never share one. `JwkKeys::from_file(path, shared_secret)` loads the JWKS
  in a file, and makes it there if there is none: written whole to a file of its own beside it, readable
  by its owner alone from its creation (mode 0600, on Unix), then hard-linked to the path, which never
  writes over a file; of two processes starting at once, both load the key kept first. A file that is
  there and is not keys is refused, not replaced, and no error quotes it. The file system must have hard
  links; a host on more than one server brings one JWKS to all of them instead.
- **Single use, decided by the database.** A link's token, a code, a link's code and a refresh token are
  each used up by the statement that deletes or locks their row: of two requests at once, one wins. Each
  method keeps its proofs in tables of its own, which no other method's store reads. A
  token is signed before its proof is used up and thrown away if that fails, so a hook's refusal uses
  nothing up.
- **One lock order.** A step that locks rows takes them in one order: the user's row, then what is the
  user's (a code, a link, a flow, a way in), then a session, then its refresh tokens. A sign-in's use of its proof,
  a sign-out and a code used twice lock the user's row first, as a user's deletion does; a renewal finds
  its session unlocked, locks it, then locks and reads its token again. So no two of them deadlock, and
  none answers a 500 for it.
- **Refresh token reuse is detected.** A token is revoked as it is first used, and has been used when
  a token was issued from it. A used token sent again:
  - within the reuse interval of its first use (requests racing), gets a new token, a sibling of the
    one issued before, and nothing is revoked: only hashes are kept, so that token can't be given again,
    and every racer holds a live one;
  - after the interval, while none of the tokens issued from it has been used (the answer was lost),
    gets a new token, and the unused tokens issued from it before are revoked: a token has one live
    child at most outside the interval, however often it is sent;
  - otherwise it is reuse, and so is a token that was revoked without being used (one that gave way to
    a newer one): the session is ended, deleted with its refresh tokens, so nothing of it renews, and
    the bearer check refuses its access tokens (`session_ended`). RFC 9700 section 4.14.2: the server
    "cannot determine which party submitted the invalid refresh token, but it will revoke the active
    refresh token", which forces the client to sign in again. A thief who renews at once after reuse
    is detected finds no session.
- **A session ends for being unused, and for being old if the host says so.** Two settings of
  `AuthConfig`, both counted by the store's own columns (`sessions.refreshed_at`, `created_at`):
  - `session_inactivity`, a week by default (five minutes to a year, and longer than an access token
    lasts, since a renewal is the only use of a session the server sees): how long a session may go
    unrenewed. Each renewal starts it over. RFC 9700 section 4.14.2: "Refresh tokens SHOULD expire if
    the client has been inactive for some time", and "the expiration time is at the discretion of the
    authorization server"; a week is the figure of OAuth 2.1's own example (draft 17, section 1.3.2:
    "extended as long as the refresh token is used at least once every 7 days"). It is also OWASP
    ASVS 5.0, 7.3.1. A device put away, or a token stolen and not yet used, is out in a week.
  - `session_lifetime`, none by default (when set: no shorter than `session_inactivity`, ten years
    at most): how long a session may live at all, from the sign-in that made it. Nothing starts it
    over, neither a renewal nor a proof made again. **A deliberate deviation from guidance**: OWASP
    ASVS 5.0, 7.3.2, asks for "an absolute maximum session lifetime", and NIST SP 800-63B-4 section
    2.1.3 for an overall timeout of 30 days at most at AAL1 (24 hours at AAL2). No standard asks for
    one: RFC 9700 names inactivity alone. With none, a session renewed at least weekly lives until it
    is revoked, and what bounds a stolen token is reuse detection (above), which ends the session the
    first time thief and owner both renew. A host that follows ASVS or NIST sets it.

  A renewal of a session past either is refused as any session that has ended is (`session_ended`,
  told only to whoever holds its token; the audit log says `session_unused` or `session_too_old`),
  and the session is deleted in that step, the step that would have renewed it
  (`Sessions::rotate_refresh_token`). Reuse is still told as reuse, first. The bearer check refuses
  its access tokens the same (`session_ended`), and `delete_expired` deletes such sessions, so none
  waits to be tried.
- **The host's back ends are told when a session ends** (`core/logout.rs`): OpenID Connect
  Back-Channel Logout 1.0. An access token is signed and self-contained: the crate's own check reads
  the session and refuses a revoked one's token at once, but a host's service that checks the
  signature alone goes on taking it until it runs out, an hour by default (RFC 7009 section 3 leaves
  that to the deployment). So each receiver the host names (`AuthServiceBuilder::logout_receiver`, a
  `LogoutReceiver`) is given a logout token for every session that ends, and drops what it holds of
  that session.
  - **Every session that ends, however it ended**: revoked, signed out, ended by its user or an
    admin, reused, past a limit of its age, given way to a new one, or gone with a ban or with its
    user. The store records it itself, in the step that ends the session (a trigger on `sessions`
    writes `ended_sessions`), so no step, and no cascade, can forget to; the suite holds a store to
    it. What is to be told therefore survives a restart.
  - **The logout token** is section 2.4's: `iss`, `aud` (the host's application, `client_id`), `iat`,
    `exp`, `jti`, `events` with the one member `http://schemas.openid.net/event/backchannel-logout`
    and an empty object, and both `sub` and `sid`, the `sid` every access token of the session
    carries. No `nonce` ("PROHIBITED"). Its header is typed `logout+jwt` ("It is RECOMMENDED that
    Logout Tokens be explicitly typed"), and it is signed with the key the access tokens are, found in
    the same JWKS. It is good for two minutes (section 4: "preferably at most two minutes in the
    future"). Its type is what keeps it from being taken for an access token: the bearer check takes
    `at+jwt` alone. The claims hook has no say in it, and it holds nothing of the session's tokens.
  - **A receiver** validates the token as section 2.6 says (signature, `iss`, `aud`, `iat`, `exp`,
    the event, no `nonce`), ends what it holds for the `sid`, and answers. Over HTTPS
    (`logout::HttpLogoutReceiver`, the `logout` feature) it is section 2.5's request: a POST of the
    form `logout_token=…` to the receiver's URL, HTTPS only and with no fragment (section 2.2), no
    redirect followed, ten seconds waited. 200 or 204 is a logout that succeeded (section 2.8), 400
    one that was refused. A host whose services are in this process implements the trait itself.
  - **Sent once the request is answered** (`ports::Background`), and again at each
    `delete_expired`. A receiver that refuses a token is not sent it again. One that is away, or
    answers anything else, is sent it again a minute later at the soonest, five times in all
    (section 2.5: the OP "SHOULD delay retransmission", and sends again only when the failure may
    pass); then the session is given up, and the audit log says which (`logout_not_told`). Of two
    servers at once, one tells of a session (the store's claim is one step). A receiver may be told
    twice of one session, when another receiver was away: section 2.7 has it answer the same ("the
    logout is considered to have succeeded"). A receiver found away is asked once in a run, not once
    for each session.
  - With no receiver, nobody is told, and what ended is forgotten at each `delete_expired`.

  **Deviations**, each for a reason. The crate is no OpenID Provider: it issues no ID Token, serves no
  discovery document, and registers no clients, so there is no `backchannel_logout_uri` registered
  (section 2.2) and no `backchannel_logout_supported` published (section 2.1): the receivers are the
  host's own back ends, named where the service is built. The `sid` is in the access token, where the
  specification puts it in the ID Token. And every receiver is told of every session, since the crate
  keeps no record of which back end saw which session (section 2.3).
- **A user sees its sessions, and ends any one after proving itself again.** OWASP ASVS 5.0, 7.5.2:
  "users are able to view and (having authenticated again with at least one factor) terminate any or
  all currently active sessions". `GET /session` lists the caller's user's sessions, the newest made
  first: each one's id (its tokens' `sid`), when it was made and last renewed, its `auth_time` and
  `amr` as its tokens say them, and which is the caller's. Nothing else is kept of a session to show:
  no device's name, no address (the audit log has the address of each sign-in, where the host names a
  header for it). `DELETE /session/{id}` ends one of them, the caller's own or another, with its
  refresh tokens, after a fresh proof (`Core::require_fresh_proof`; refused as RFC 9470 section 3
  says, as a way in's removal is): whoever holds a stolen session does not pick off the user's others
  by it. A session of another user's is no session (`session_not_found`), as one that never was. The
  audit entry says which session ended and from which (`signed_out`: `session_id`, `by_session`).
  `DELETE /session?scope=others|all` asks the same fresh proof: 7.5.2 says "any or all", and a proof
  asked for one session and not for all of them would stop nobody. The requirement names no window,
  and does not say a proof is spent by its use: a proof is fresh for `AuthConfig::fresh_proof` (five
  minutes; one to fifteen), as for a way in changed, so a user who has proved itself ends one session
  after another within it, from the session the proof was made in, and is asked again after. Only
  `POST /session/revoke` needs none: whoever holds a token may give it up (RFC 7009), and it ends
  that token's session alone.
- **An admin sees a user's sessions, ends one, all, or everyone's.** OWASP ASVS 5.0, 7.4.5:
  "application administrators are able to terminate active sessions for an individual user or for all
  users". `GET /admin/users/{id}/sessions` lists a user's sessions as `GET /session` does (`current`
  marks the admin's own, when it lists its own), and `DELETE /admin/users/{id}/sessions/{session}`
  ends one of them, with its refresh tokens, in the step `DELETE /session/{id}` takes: the laptop
  stolen, the phone's session stays. A session of another user's is no session
  (`session_not_found`), as one that never was, so no id guessed says anything of another user, and
  none is ended through the wrong user's path. Its audit entry says which (`signed_out`:
  `session_id`, `by: admin`, `admin_id`), or why nothing ended (`sign_out_refused`). A host's own
  routes call `AuthService::admin_sessions` and `AuthService::admin_end_session` with the `Admin`
  that `authorize_admin` (the list) or `authorize_admin_change` (the end) answered.
  `DELETE /admin/users/{id}/sessions` ends every session of one user, with their refresh tokens, and
  leaves the user and its ways in as they were: for a device lost, when a ban or a deletion is too
  much. `DELETE /admin/sessions` ends every session of every user, for a signing key or a database
  feared read: the sessions made by the time of the request, a user at a time, each under the user's
  lock as any sign-out is, so none is skipped for being renewed just then and no request waits for
  the whole of it. A sign-in made while it runs is a new session, which may stay. Both answer how
  many ended, and leave an audit entry (`signed_out` with `by: admin`; `all_signed_out`). As after
  any revocation, the crate's own check refuses the sessions' access tokens at once, and the host's
  back ends are told (above).
- **A ban ends the user's sessions.** OWASP ASVS 5.0, 7.4.2: "the application terminates all active
  sessions when a user account is disabled or deleted". A ban set (`PATCH /admin/users/{id}`,
  `"banned": true`) deletes the user's sessions and their refresh tokens in the step that sets it, as a
  deletion does, so none works again when the ban is over: the user signs in again. No session is
  made behind a ban either: the store's step that uses a proof up makes none for a user banned since
  the proof was checked, and uses nothing up. A ban is timed, with `ban_duration` (`1h30m`), or has
  no end, without one (or with `0s`): it lasts until an admin lifts it (`"banned": false`, which
  lifts either kind), and no host has to make one up out of a very long time. `ban_duration` without
  `"banned": true` is refused. Either kind is refused at sign-in the same way. The audit entry is the
  ban's (`user_changed`, `banned` and `ban: timed` or `no_end`; `ban_lifted`).
- **A user may have any number of sessions at once, unless the host sets a limit.** OWASP ASVS 5.0,
  7.1.2, asks that this be decided and written down, with what happens at the maximum. The default is
  no limit: a phone, a laptop and a tablet are three sessions already, a limit set too low signs
  people out for no reason they understand, and what bounds the number is that sessions unused end
  (above). A host may name one, `AuthConfig::max_sessions` (at least one). A sign-in past it is never
  refused, or whoever holds one session could lock the user out: the sessions last used longest ago
  (renewed, or made if never renewed) are ended to make room, in the step that makes the new one and
  under the user's lock, so sign-ins at once never pass the limit together. Each is an audit entry
  (`session_ended`, `too_many_sessions`), written in the same step by the store, which alone knows
  which they were.
- **A session can be kept in the browser's cookies** (`cookies.rs`, the `axum` feature), for a host
  that renders its pages on the server, or whose pages' script must never hold a token. The glue is
  the same in every host and each mistake in it a security bug, so the crate has it:
  `cookies::SessionCookies`, made from the settings (`SessionCookies::new(&config)`). A host that
  keeps tokens its own way names none of it, and nothing of it runs: `http::router` never reads a
  cookie.
  - **The two cookies**, one for the access token and one for the refresh token: `aeacus_access`
    and `aeacus_refresh`, or the host's names (`named`). Nothing else is the host's to set. Both
    are `HttpOnly` (RFC 6265 section 4.1.2.6: no script reads them), `SameSite=Lax`, host-only,
    with `Path=/`. Over `https` they are `Secure` and carry the `__Host-` prefix
    (`__Host-aeacus_access`), which has a browser take them only with `Secure`, `Path=/` and no
    `Domain`: no other host, and no page in the clear, sets them. With an issuer in the clear,
    which the settings allow on this machine alone (`http://localhost`), they are neither: what
    is a secure channel "is defined by the user agent", and not every browser takes a `Secure`
    cookie there. `SameSite` and the prefix are not RFC 6265's but those of the draft that is to
    replace it (draft-ietf-httpbis-rfc6265bis-22 sections 4.1.2.7 and 4.1.3.2, in the RFC Editor's
    queue and not yet an RFC), which browsers follow. `Lax`, not `Strict`: a provider's redirect
    back is a navigation from another site, and must carry them. The access token's cookie lasts
    as its token does, the refresh token's as long as a session may go unrenewed
    (`session_inactivity`). OWASP ASVS 5.0 asks the same as guidance (3.3.1 to 3.3.4). A token
    with so many claims that its cookie passes 4096 bytes is not kept by a browser (RFC 6265
    section 6.1; ASVS 3.3.5): that is logged, and such a session renews at every request.
  - **Three layers, one set of rules.** `cookies.guard(service, routes)` is for the host's routes
    for users signed in: a request passes with its caller in its extensions
    (`core::service::Authenticated`, so the route authenticates nothing) and its access token as
    its bearer, for what the host calls with one; anyone else gets the host's refusal
    (`refusing`: a redirect to its sign-in page, for pages; by default the 401 problem a bearer's
    route answers). `cookies.open(service, routes)` is the same for routes anyone may ask: nobody
    signed in passes, with no caller. `cookies.api(service)` is the crate's own routes
    (`http::router`) taking the cookie beside the bearer: `/session`, `/me`, `/totp/*`,
    `/admin/*` for a signed-in admin, and every method's route that takes a bearer, each judging
    the cookie's token exactly as it judges a bearer's.
  - **A bearer comes first.** A request with an `Authorization` header is judged by it alone, as
    without the layer: its cookies are not read, renewed or cleared. A good cookie does not
    rescue a bad bearer.
  - **A request that changes something comes from the host's own pages.** `SameSite=Lax` keeps
    another site's `POST` from carrying the cookies, and the draft itself says not to stop there
    (section 8.8.1: it should not be "the extent of a site's defense against CSRF"; a sibling
    host of the same site is not another site). So a request that carries either cookie with a
    method that is not safe (RFC 9110 section 9.2.1: any but `GET`, `HEAD`, `OPTIONS`, `TRACE`)
    must pass one check, `http::from_the_host`, the same on the host's routes and the crate's:
    its `Origin` (RFC 6454 section 7; Fetch section 3.2 has a browser send it with every request
    whose method is neither `GET` nor `HEAD`) is exactly the origin of `site_url` or of the
    issuer; or, with no `Origin`, its `Sec-Fetch-Site` is `same-origin` or `same-site` (Fetch
    Metadata Request Headers section 2.3). Anything else is a 403 `cross_site_request`, the
    cookies left as they are: `null`, another origin, `cross-site`, `none`, and **neither header
    at all**, which is a browser too old to send them or no browser, and a client that is no
    browser sends a bearer. A request with a bearer is not checked: no other site's page can
    make a browser send one. `GET /oidc/{provider}/start?intent=link`, a safe method that acts,
    is held to the same check. No standard asks for it; OWASP ASVS 5.0 does, as guidance (3.5.1,
    3.5.3). **No answer is readable from another origin**: the crate sets no CORS header
    anywhere, and a host must not add one that allows credentials to these routes (ASVS 3.4.2).
  - **A session is renewed when its access token ran out**, or its cookie did, by any of the
    three layers, exactly as `POST /session/refresh` renews one: the refresh token rotated, its
    reuse detected, the audit entry written. The new pair is set with the answer and the route
    is handed the new token. Only a token that is missing, has run out or is not this server's
    is renewed: a client's token (`act`) is refused as everywhere (`client_token`), whatever
    refresh token is beside it.
  - **Two requests racing with one run-out token are each renewed.** A browser sends them with
    the same refresh token; within `refresh_reuse_interval` (ten seconds) each is given a pair
    that is good, the browser keeps whichever answer came last, and nothing is revoked ("Refresh
    token reuse is detected", above). A request that arrives with the old token after the
    interval, once the new one was used, is reuse as for any client (RFC 9700 section 4.14.2):
    the session ends and the cookies are cleared. An answer lost on the way costs nothing: the
    old token renews again.
  - **Cookies that are no good are cleared, both**, with the refusal: a forged token, a client's,
    a session ended (a ban ends them), a refresh token reused or unknown. `guard` answers the
    host's refusal; `open` passes the request as nobody's; `api` hands the route the access
    token it came with, so that the route says why, as of a bearer.
  - **A request that could not be checked is never passed, and never taken for a sign-out.**
    When the store cannot be asked, every layer answers the server's failure (a 500 problem),
    keeps the cookies, and does not ask the host's refusal: a database that is down sends
    nobody to the sign-in page, and signs nobody out.
  - **An answer to a caller its cookies named is not stored**: `Cache-Control: no-store`, unless
    the route set a `Cache-Control` of its own. RFC 9111 section 3.5 keeps a shared cache from
    reusing an answer to a request with `Authorization`, and says nothing of a cookie.
  - **Signing in** is the host's route, on its server: it calls the method (`EmailCode::verify`,
    ...) or is given the session by `Landing::landed`, and keeps it with
    `cookies.set(response.headers_mut(), &session)`, so no token is in a body a script reads, or
    in a URL. **Signing out** is `cookies.sign_out(&service, &request_headers,
    response.headers_mut())` in a route of the host's behind `guard` or `open` (a `POST`, so
    held to the check above): the session ended as `POST /session/revoke` ends one, both cookies
    cleared. If the session could not be ended the cookies stay, and signing out is tried again.
  - **Proving a user again, and linking an account, need no token code** (below, "A host that
    renders its pages on the server"): the provider's two routes are among those `api` serves,
    so they know who is signed in, renewed if need be; `Landing::signed_in` is the trait's own.
    A code or a link to prove the user again is asked for and traded by the page's own requests
    to the crate's routes, which the cookie authenticates.
  - **What the host still decides**: its pages and its sign-in routes; how a refusal looks;
    where a second step's ticket is kept between the two steps; that its pages and the API are
    on one host (the cookies are host-only), the API's routes reached through `api`; and its
    own `Content-Security-Policy`, since a script injected into a page cannot read the cookies
    but can still ask with them.
- **A user's account is the hook's to name.** The hook is told the token's claims (above). It may add
  claims and change the user's own; it may not change `sub`, `iss`, `exp`, `iat`, `jti`, `sid`, `amr`
  or `auth_time`, nor add a `typ` (the header's) or an `act`, which marks a client's token; it may name more audiences in `aud` but not drop
  ours, and must leave a `client_id`. Otherwise the token is not signed (`server_error`).
- **What has run out is deleted, and nothing a session needs.** `AuthService::delete_expired` applies
  the rules of `core/expiry.rs`, then each method deletes from its own tables by its own
  (`SignInMethod::delete_expired`), a batch at a time; a host
  calls it on a schedule (the library starts no task). On tokio, with the `tokio` feature,
  `tokio::spawn(runtime::delete_expired_every(service.clone(), Duration::from_secs(3600)))` is that
  schedule: a run at once, then one an hour (a second at least) for as long as the task lives, each
  told the hour as `next_run_in`; a run that fails is logged and the next goes on, and a run late moves
  the next ones on rather than making up for it, so audit entries may outlive `audit_retention` by that
  lateness. Aborting the task, or dropping the future, stops it. A revoked refresh token's hash is kept a year by
  default, because detecting reuse needs its row: for that long, a revoked token sent again ends its
  session, and the client of a stolen session may come back only after months away. Once deleted it is a
  token nobody knows, which gets no session either. A token that is not revoked is never deleted while
  its session lives, and a session goes when it has no refresh token left, or is past a limit of its
  age (above), its tokens with it, or at once, when reuse ends it. A link's code
  used is kept until it would have run out, so that its second use is told apart. A ticket for a
  second step goes as it runs out. A user signed up and
  never confirmed goes `expired_retention` after the last proof e-mailed to it ran out (ten minutes
  after it was sent, the longest either method allows); a user an admin made is never deleted by it.
- **An e-mailed code is six digits made safe by everything around it** (`methods/email_code/`): it
  comes from the operating system's generator, every code as likely as any; only its hash is stored, in
  `auth.email_codes`; it
  is good once, for `EmailCodeSettings::lifetime` (ten minutes, and no more: OWASP ASVS 5.0
  requirement 6.5.5, "Out of band requests must have a maximum lifetime of 10 minutes"); a new code replaces the one before; it
  allows `EmailCodeSettings::attempts` tries (five), each counted by the database before the code is
  compared, so tries made at once are each counted, and after them the right code is refused too; the
  comparison takes the same time whatever the code, and is made whatever the cause; and every refusal is the same `code_invalid`, to
  the byte, whether the address has no user, no code is waiting, or the code is wrong, expired, used,
  dead, or used up by another request a moment before. A banned user is told so only for the right
  code. A dead code is not told apart either: to say so without saying the address has a user, an
  address without one would have to die of the same tries, which means keeping tries for every address
  anyone types. A client is told the tries a code allows when it asks for one, and counts. The hash of a
  code is no link's token: posted to `/magic-link/verify` or opened at `/magic-link/open`, where tries
  are not counted, it is refused (`link_invalid`), since links are looked for among links alone.
  **The odds**, a code by a code: one guess is right one time in a million, and a code's five tries one
  time in 200 000. Two paths give new codes, and each is held by its own bound:
  - *Asked for by anyone* (no token): a new code for an address once in `email_interval` (a minute), so
    whoever keeps asking and guessing gets five tries a minute, 300 an hour: 0.03 % an hour, 0.7 % in a
    day of it, each minute an e-mail in the user's inbox. All addresses together are held to
    `emails_per_hour` e-mails in any hour (a sliding window, not a bucket that refills, which would allow
    twice as many in some hours), which at 30 is 150 tries an hour, for each instance of the server (the
    count is in memory, starts over at a restart, and is not shared).
  - *Asked for to prove oneself again* (the user's token): no interval, so a new code at any time; but
    such a code is bound to the session that asked for it (`email_codes.session_id`), and reached only
    by a try with that session's token: so only whoever holds the session guesses at it. A try without
    it (no token, a token no good, another session's, another user's) is at the address's sign-in code,
    as if this one were not waiting: it is not compared, not counted, and refused as at an address with
    no code, to the byte (the audit log says `other_session`). Such a code waits beside the address's
    sign-in code, and neither replaces the other, so a stranger asking for a sign-in code takes it away
    no more. Every try with the session is also counted for the user, by the store before the code is
    compared, whichever code it is at (`auth.email_code_tries`; RFC 4226 section 7.3 counts "across
    login sessions to prevent attacks based on multiple parallel guessing"): this bounds a stolen
    session. After `EmailCodeSettings::attempts` (five) every such code is refused, the right one too,
    until no try was made for `EmailCodeSettings::again_quiet` (five minutes; one to sixty): five tries
    in five minutes at best, 60 an hour: 0.006 % an hour, 0.14 % in a day of it. At the shortest quiet
    spell allowed, a minute, it is the anonymous path's 300 an hour, no more. And each new code needs
    the user's live session, and goes to the user's inbox. The right code starts the count over.
    Whoever has the session and asks anonymously too adds the two: 360 an hour, 0.036 %. Strangers
    can't spend the count, so they can't lock a user out of proving itself again: only the session's
    holder can, the user or its thief.

  The count is not kept for links: a link's token is 224 random bits, its code 256, each tried once
  (a wrong verifier uses the code up), so a guess is right one time in 2^224 at best and nothing is
  gained by counting. The interval never held a link's guessing; it keeps strangers from filling an
  inbox, and a user asking for its own link is no stranger. A link asked for to prove oneself again is
  bound too, by its flow (`magic_link_flows.asked_by`): it is opened in a browser, which carries no
  token, so opening it gives its code as for any link, and the binding is where the proof counts, at
  `/magic-link/session`, which trades the code only with the token of the session that asked. Without
  it the code is refused as an unknown one (`invalid_grant`; the audit log says `other_session`) and
  not used up. Its token, a PKCE link's, is never taken at `/magic-link/verify`.
- **A second step is a code from an authenticator app** (`methods/totp/`, the `totp` feature), after any
  first step and never a way in by itself. The codes are RFC 6238's as the apps make them: HMAC-SHA-1
  (RFC 4226 section 5.3), six digits, a time step of thirty seconds. They are computed here, in a few
  lines over the `hmac` and `sha1` crates, and held to the test vectors of RFC 4226 Appendix D and RFC
  6238 Appendix B.
  - **Off, offered or required.** Off is a host that names none. Named, it is asked of every user who
    turned it on; with `TotpSettings::required`, of every user, and one without it is given a ticket
    that says `"enroll": true`, good for `/totp/enroll` and then `/totp/verify`: its secret is made and
    confirmed before it has any session.
  - **Turning it on** is for a user who has just proved itself again (above; OWASP ASVS 5.0 requirement
    7.5.1 names "MFA configuration"): `POST /totp/enroll` answers the secret once, as text and as the
    `otpauth://` URI of a QR code (the Key URI format the apps share, which no standard defines). It
    counts only once a code made from it is typed at `/totp/verify`; the answer then has ten recovery
    codes, once. A secret never confirmed is replaced by the next and deleted by `delete_expired`; one
    turned on is never made over (`second_step_on`).
  - **The secret** is 160 bits from the operating system's generator (RFC 4226 section 4, R6; the
    length of the HMAC's output, RFC 6238 section 5.1), a `Secret` in memory, and stored encrypted under
    a key the host gives (section 5.1: "storing the keys securely in the validation system"):
    XChaCha20-Poly1305 with a random nonce, bound to the user's id, so that a row copied to another
    user opens nothing. Whoever reads `auth.totp_secrets` makes no code.
  - **The key can change** (`TotpKeys`; OWASP ASVS 5.0 requirement 11.2.2: "possible to replace keys
    ... and re-encrypt data"). The host gives its keys, each with an id (letters, digits, `.`, `_`, `-`),
    oldest first; the last, the newest, seals new secrets. A secret is stored with its key's id and read
    with that key. When a code or a recovery code from it is accepted and its key is not the newest, it
    is sealed again under the newest, and the statement that uses the code up puts it in place of the
    one checked: one row, replaced in one step, never left readable by neither key.
    `Totp::secrets_by_key` counts the secrets under each key id: once an old key's count is zero, it is
    never needed again and the host drops it. A user who never signs in keeps its secret under its old
    key; an admin removes that second step to be done with the key. A secret whose key is not given
    opens under none, every code of it is refused as any wrong code is, and the server logs an error
    naming the user.
  - **A code is accepted once.** The store keeps the time step of the last code accepted and takes only
    a later one, in the statement that uses the code up: the same code sent again is refused, even
    inside its thirty seconds, and of two requests at once one wins (RFC 6238 section 5.2: the verifier
    "MUST NOT accept the second attempt"; OWASP ASVS 5.0 requirement 6.5.1).
  - **A code of the step before or after the server's is accepted, no more** (RFC 6238 section 5.2: "at
    most one time step is allowed as the network delay"; section 6, for a clock that runs ahead). So a
    code is good for up to ninety seconds, not the thirty OWASP ASVS 5.0 requirement 6.5.5 would allow
    a TOTP: phones' clocks drift, and the single use above is what bounds a code seen by someone else.
    The time is the server's (requirement 6.5.8).
  - **Tries are counted by the store before the code is compared**, in one statement, so tries made at
    once are each counted; and for the user, whatever ticket or session they come with, as RFC 4226
    section 7.3 asks ("across login sessions to prevent attacks based on multiple parallel guessing").
    After `TotpSettings::attempts` (five), every code is refused, the right one too, until no try was
    made for `second_step_lifetime`: longer than the ticket that made the last try has left, so that
    ticket is dead. Recovery codes are tried on the same count.
  - **Every refusal of the step is the same**, `second_step_invalid`, to the byte and after the same
    store calls and the same comparisons: a ticket unknown, used or run out, a code wrong, used or out
    of its steps, the tries spent, no second step. A banned user is told so only with the right code.
    That a user has a second step is told only to whoever passed the first: `tests/totp.rs` holds every
    route to it with the harness, the first step's included.
  - **A recovery code** is 120 random bits, shown as six groups of four letters and digits, and stored
    as its SHA-256 alone (OWASP ASVS 5.0 requirement 6.5.2 takes a plain hash to be enough from 112
    bits). It works once, in place of a code, and is used up by the statement that deletes its row.
  - **Knowing and keeping it.** `GET /totp` tells a user signed in whether it has a second step and how
    many recovery codes it has left, so a client knows whether to offer turning it on or off. It is the
    user's own: the bearer of a session, which has passed every step the user has, never a ticket, and
    without a token the route is refused before the store is asked. `POST /totp/recovery-codes` makes
    ten new recovery codes, shown once, with a code or a recovery code (OWASP ASVS 5.0 requirement
    7.5.1), not just a session: the code is used up, the old recovery codes deleted and the new stored in
    one step. Its refusals are the step's one. It is an audit entry (`recovery_codes_renewed`).
  - **Turning it off needs a code or a recovery code** (`POST /totp/disable`), not just a session, used
    up in the step that removes the secret and its recovery codes. An admin removes a user's second
    step (`DELETE /admin/users/{id}/totp`: a phone lost; OWASP ASVS 5.0 requirement 6.5.6). Either is
    an audit entry and an e-mail to the user (`Notice`, its `kind` `totp`).
  - **The token says so**: `amr` has the step's `otp` after the first step's (RFC 8176 section 2 names
    `otp` for RFC 4226 and RFC 6238; a recovery code, used once, is one too), and `acr` its one value
    (above).
  - **The odds**: three codes are right at any time, so a guess is right three times in a million, and
    five tries one time in 66 667. Then nothing is compared until five minutes pass without a try, so
    whoever keeps at it gets five tries in five minutes at best: 0.018 % an hour, 0.43 % in a day of
    it. And each try needs the ticket of a first step, or the user's session: whoever guesses has the
    user's inbox already, where each ticket cost an e-mail.
- **A passkey is a key pair made on the user's device and bound to the site** (`methods/passkeys/`, the
  `passkeys` feature): WebAuthn Level 3, a W3C Recommendation of 25 August 2026, its ceremonies (section
  7.1, registering; 7.2, verifying an assertion) done by the `webauthn-rs` crate (0.6), not by hand.
  Nothing is typed, nothing can be phished, and the server keeps a public key.
  - **The settings** (`PasskeySettings`): the site's id (the RP ID, section 4: the origins' domain or a
    suffix of it), its origins, exactly (section 13.4.9: "exactly equal some element of a list of
    allowed origins"; `https://`, or `http://localhost`), the name a device shows, and how long a
    challenge is good for (five minutes; five to ten, section 15.1's range, which section 13.4.3 holds
    challenges to). Checked when the method is made: an origin of another site, over plain HTTP, or with
    a path is refused.
  - **A passkey is never how a user is made**: a user starts with its address, signs in by it, and adds
    a passkey as a way in (an identity of kind `passkeys`, its subject the credential's id, base64url).
    Adding one (`POST /passkeys/register`, then `POST /passkeys` with the device's answer and a name) is
    for a user who has just proved itself again (above), as any way in added is; the answer is an
    audit entry and an e-mail to the user. A credential's id that is a user's already is refused
    (section 7.1 step 26: `identity_taken`), and so is one over 1023 bytes (step 25). The registration
    asks for a discoverable credential (section 5.4.6, `residentKey: "required"`) and the user verified,
    and excludes the user's passkeys, so one device is not added twice. Attestation is not asked
    (`none`): the server trusts no maker of devices, and keeps no claim about one.
  - **Signing in names nobody.** `POST /passkeys/challenge` gives anyone a challenge with no
    `allowCredentials`: the device offers the passkeys it keeps for the site, and its answer's user
    handle (the user's id) names the user, which must be the passkey's owner (section 7.2 step 6). So
    there is no address to try. The answer goes to `POST /passkeys/verify`; with the token of a user
    signed in, it proves the user again.
  - **The user is verified by the device** (a fingerprint, a face, a PIN), not merely present:
    `userVerification: "required"`, and an answer without the UV flag is refused (section 7.2 step 17).
    Such a passkey is two factors by itself: no second step is asked after it, and the token has `acr`
    as for a second step. Its `amr` is `pop`, "Proof-of-possession of a key", which OpenID Connect EAP
    ACR Values 1.0 section 3 registered for a key that may be hardware- or software-secured, as a passkey
    synced between devices is: not RFC 8176's `hwk` or `swk`, since the server can't tell which without
    attestation; not `user`, a presence test, which is less; not `pin`, `fpt` or `face`, which the device
    does not say.
  - **A challenge is 32 random bytes** (section 13.4.3: "at least 16 bytes"), made by the server, and good
    once: its ceremony's state is kept by the store (`auth.passkey_challenges`; section 13.4.3: "store the
    challenge temporarily until the operation is complete"), and used up in the step that makes the
    session, or for a registration as the answer is read. It is never sent to the client to keep. Asking
    for one is the one answer to an unknown caller that waits on the store: it keeps the challenge, for
    whoever asks, and looks at no user.
  - **An answer for another origin or another site's id is refused** (section 7.2 steps 12 and 15), and so
    is one for another challenge or ceremony.
  - **A counter that goes backwards is refused** (section 7.2 step 22, which leaves it to the server):
    "a cloned authenticator may exist" (section 6.1.1). The audit log says `counter_backwards`, and a
    warning is logged. A counter is kept apart and set by the statement that uses the challenge up, only
    if it went up (or both are zero, a device that keeps none): of two answers at once, one counts.
  - **Every refusal of a sign-in is the same**, `passkey_invalid`, to the byte and after the same store
    calls: a challenge unknown, used or run out, a credential nobody has, a bad signature, another
    origin or site's id, a user not verified, a counter gone backwards. A credential nobody has is checked
    against a record of nobody's, so its answer is checked as fully (section 14.6.2: "indistinguishable
    whether verification failed because the signature is invalid or because no such user or credential
    is registered"). The library stops at the first check that fails, so a wrong origin is refused
    sooner than a bad signature; neither depends on whose the credential is. A banned user is told so
    only for a right answer. `tests/passkeys.rs` holds the routes to it with the harness.
  - **What is kept** (`auth.passkeys`): the credential record (section 7.1 step 27: the public key, the
    counter, the flags, as webauthn-rs keeps it), the counter, a name the user gives it, and when it was
    added. It is removed as any way in is (`DELETE /me/identities/{id}`, never the last), and by an admin.
- **An account at a provider is a way in** (`methods/oidc/`, the `oidc` feature): OpenID Connect Core
  1.0 (incorporating errata set 2) with any provider set up from its discovery document (OpenID Connect
  Discovery 1.0, errata set 2), and GitHub by OAuth 2.0 and its API, with the `openidconnect` (4.1) and
  `oauth2` (5) crates, not by hand. The authorization code flow with PKCE `S256` (RFC 7636 section 4.2)
  and nothing else: no implicit flow (RFC 9700 section 2.1.2), no password grant.
  - **The settings** (`OidcSettings`): the providers, each a `Provider` with its name (in the routes and
    `amr`), its client id, its client secret (a `Secret`) and its scopes; how long a sign-in at the
    provider is good for (`lifetime`, ten minutes; one to thirty), its code once answered
    (`code_lifetime`, five minutes; thirty seconds to ten, RFC 6749 section 4.1.2), and a call to a
    provider (`timeout`, ten seconds; one to sixty); and `roots`, the root certificates (PEM) a
    provider's certificate is checked against in place of the system's, for a provider under the host's
    own authority. A provider has two more settings, for a flow that proves a user again (below):
    `weak_proof_again` (off), by which a host takes a weaker proof from a provider with no ID token,
    and `again_parameters`, what more its authorization endpoint is sent for such a flow;
    `sign_in_parameters` is what more it is sent for every other flow (a sign-in, a link), and
    `Provider::google` sets `prompt=select_account` there (OpenID Connect Core section 3.1.2.1: the
    provider "SHOULD prompt the End-User to select a user account"), since a browser holds several
    Google accounts at once and Google otherwise picks one with no way to another. An issuer
    or endpoint not `https://`, two providers of one name, a name not of lower-case letters, digits,
    `-` and `_`, an OpenID Connect provider not asked for `openid`, `weak_proof_again` for a provider
    with an ID token, or an `again_parameters` or `sign_in_parameters` that names what the crate sends itself (`state`,
    `max_age`, ...; RFC 6749 section 3.1: a parameter "MUST NOT be included more than once"), is
    refused when the method is made.
  - **The presets**: `Provider::google` (the issuer `https://accounts.google.com`, the scopes `openid
    email`: [Google's OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect)),
    `Provider::gitlab` (`https://gitlab.com`, `openid email`: [GitLab as an OpenID Connect
    provider](https://docs.gitlab.com/integration/openid_connect_provider/); a GitLab of the host's own is
    `Provider::openid_connect` with its URL), and `Provider::github`: GitHub's OAuth apps have no ID
    token, so the account is its user's id (`GET /user`) and the address the one its emails API marks
    `primary`, counted as verified only if it is marked `verified` too (`GET /user/emails`, the scope
    `user:email`; [authorizing OAuth apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps),
    which takes PKCE `S256` since July 2025; [the emails API](https://docs.github.com/en/rest/users/emails)).
    **Adding a provider** is `Provider::openid_connect(name, issuer, client_id, secret)` for any OpenID
    Connect provider, or a `Provider` with `Protocol::GitHub` and its URLs for a GitHub Enterprise
    Server; register `{issuer}/oidc/{name}/callback` with it as the redirection URI.
  - **The flow.** The app sends the browser to `GET /oidc/{provider}/authorize` with its own PKCE
    challenge and the page to land on (held to the allow list, as a link is). The server keeps the flow
    and sends the browser on to the provider with a `state` (256 random bits), a PKCE challenge of its
    own and, for OpenID Connect, a `nonce`; the browser keeps a random key in a cookie (`aeacus_oidc`:
    `HttpOnly`, `Secure`, `SameSite=Lax`, its path the provider routes'), which is that PKCE verifier,
    and whose hash the nonce is (OpenID Connect Core section 15.5.2): only hashes are stored. Asking is,
    as a passkey's challenge, an answer to anyone that waits on the store (to keep the flow) and on the
    provider's discovery document, about no user. The provider answers at `GET
    /oidc/{provider}/callback`; the browser lands on the page with a code (256 random bits, its hash
    kept), which the app trades with its verifier at `POST /oidc/session`. A page that merely saw a
    redirect holds neither verifier.
  - **A proof again is asked for as the flow is started**, by one rule on both routes that start
    one: `authorize?intent=again` for an app, `start?intent=again` for a host that renders its pages
    on the server (below). The flow is kept as such on the server, and what its code is for is the
    flow's to say, never the request that trades it:
    - Its code never makes a session. Traded with the token of a user signed in (`POST
      /oidc/session` with the bearer; at the landing, the token `Landing::signed_in` names), it is
      added to that session as a step. Without one it is `token_missing`; a token that is no good is
      refused as a bearer's is everywhere; a proof that is another user's is `other_user` (403).
      None uses the code up, and none falls back to a new sign-in.
    - **A sign-in's code is no proof again.** `POST /oidc/session` with a bearer and the code of a
      flow started without the intent is refused (`invalid_request`, 400; `not_started_again` in
      the audit log), and the code is not used up: without the bearer it is still the sign-in it
      was started as. The provider was not asked to authenticate the user, so its answer may be a
      session still open there; and a session made in place of the proof the app asked for is
      what the app would not expect. At the landing, where a cookie is there at any sign-in and
      names nobody on purpose, such a code is a new sign-in and the cookie is not looked at.
    - **The provider is asked to authenticate the user**, not only to say a session is still open
      there: the flow is sent with `max_age=0` (OpenID Connect Core section 3.1.2.1: past `max_age`
      "the OP MUST attempt to actively re-authenticate the End-User", and "max_age=0 is equivalent
      to prompt=login"). `max_age` is the one sent because of what it lets this server check: with
      it "the ID Token returned MUST include an auth_time Claim Value" (and section 2: the claim is
      then "REQUIRED"), where `prompt=login` alone promises nothing in the answer. The answer is
      taken only if its ID token has an `auth_time` not before the flow was started (section
      3.1.3.7, step 13: "the Client SHOULD check the auth_time Claim value"; a minute between the
      two clocks is allowed, the claim being in whole seconds): without one, or with an older one,
      it is refused as any answer of the provider's (`provider_invalid`; the audit log says
      `not_authenticated_again`). RFC 9700 says nothing of authenticating again.
    - **A provider with no ID token cannot say when the user authenticated**: plain OAuth 2.0 has
      no `auth_time` (of the presets, GitHub; any `Protocol::GitHub` of the host's own). So
      `intent=again` is refused for it at the start (`invalid_request`), from the settings: a
      session still open there would pass for a proof, and a proof made again is to be the user
      authenticating again (OWASP ASVS 5.0 requirements 7.5.1, "full re-authentication", and
      7.5.2, "having authenticated again with at least one factor", as guidance). The users of
      such a provider prove themselves again another way (a passkey, an e-mailed code).
    - **A host whose users have no other way may take a weaker proof from such a provider**:
      `Provider { weak_proof_again: true, ..Provider::github(id, secret) }`, for each provider,
      off unless set. **A deliberate deviation from guidance**, the host's to choose and named for
      what it is. The flow is the same one, started with `intent=again`, bound to its browser,
      its code traded with the user's token; what is taken for the proof is that this new round
      trip came back as **an account the user already has as a way in**. The account's address is
      not looked at, so an account the user does not have yet is `no_user` (403) and links
      nothing, though its verified address be the user's. What that shows: the browser that holds
      the user's session here also holds a session at the provider for the user's account there,
      now. A token or a cookie of this server's, stolen alone, does not pass. What it does not
      show: that the user typed anything. Someone at a browser left signed in at both passes, which
      is what ASVS 7.5.1 and 7.5.2 ask a proof again to stop; a host that follows them leaves the
      setting off and gives its users a passkey or an e-mailed code. No standard is departed from:
      OpenID Connect's `max_age` and `auth_time` are an ID token's, and the provider has none.
      The proof is told apart wherever it is recorded: its step's `amr` is
      `oidc:{provider}:session` (above), and its audit entry (`proved_again`) has `"weak": true`.
      `require_fresh_proof` takes it as any proof again: that is what the host turned on.
    - **A provider with an ID token is never held to less.** `weak_proof_again` is refused for it
      when the method is made, and its flow is held to `auth_time` whatever the settings say.
    - `again_parameters` is what more the provider is sent for such a flow, when it has a
      parameter that makes the user pick the account or act. `Provider::github` sets
      `prompt=select_account`, which GitHub's documentation says "forces the account picker to
      appear" ([authorizing OAuth apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps));
      it documents none that makes the user authenticate, and nothing in its answer says the
      picker was shown, so this is a nudge to the user and not part of the proof.
  - **A host that renders its pages on the server** (axum with Leptos, askama, ...) has no client to
    hold that verifier, and the glue that holds it on the server is the same in every host, each
    mistake in it a security bug. With `Oidc::new(...).landing(hook)` (the `axum` feature) the crate
    has it, as two more routes, and the host writes a link and the hook:
    1. The host links to `GET /oidc/{provider}/start?redirect_to=...`, opened by a navigation (a full
       page load, never a client-side route). Without a `redirect_to` the allow list has, the
       sign-in lands on the site: never on the page the link was on (the `Referer`), which is the
       host's sign-in page. It is `authorize` with the verifier made by the server
       (RFC 7636 section 4.1: 256 random bits) and kept in a cookie of its own, `aeacus_oidc_verifier`
       (`HttpOnly`, `Secure`, `SameSite=Lax`, its path the provider routes', gone with the flow's
       lifetime). Only its challenge is kept; the verifier never leaves the server and that cookie.
       The answer depends on the request's shape and the settings, as `authorize`'s.
    2. The callback lands the code on `GET /oidc/{provider}/landing`, which trades it with the
       cookie's verifier exactly as `POST /oidc/session` does (the linking rules, sign-up, the second
       step; the code used up in the step that makes the session), clears the cookie whatever the
       answer, and gives what it came to to the host's `methods::oidc::Landing`:
       `landed(outcome, redirect_to)`. For `Ok(SignedIn::Session)` the host keeps the session in
       cookies (`SessionCookies::set`, above) and answers a 303 to `redirect_to`; for `Ok(SignedIn::SecondStep)` it keeps the
       ticket and shows the page that asks for the step; for `Err` it shows its own page.
       `redirect_to` is held to the allow list at the start and again at the landing (its query is
       the browser's to change): a page not allowed is the site.

    A refusal reaches the hook as one of two errors, each the same whatever the cause, the audit log
    saying which: `provider_invalid` for the provider's answer (for a browser that has the verifier's
    cookie the callback gives it to the hook, with the site as `redirect_to`, in place of the
    redirect with the error in its query), and `invalid_grant` for the code (`no_verifier` and
    `no_code` in the audit log for a landing without its cookie or its code). `start` gives the hook
    its own refusals too (`provider_not_found`, `provider_unavailable`). Every answer of the hook's is
    sent with `Cache-Control: no-store`. `start` takes an `account_role` as `POST /oidc/session` does (the role the session is for, the claims
    hook's to grant), and carries it to the landing in its query. The two routes are
    there only with a hook; an app that holds its own verifier uses `authorize` and `session` as
    before, beside them.

    **A user signed in on such a host proves itself again, and links an account, by the same two
    routes.** Its browser holds no token to send, so the hook says who is signed in on it:
    `Landing::signed_in(&headers)`, the user's access token as the host keeps it. By default it
    is the request's bearer: nobody, for a browser's navigation; and, for a host that serves the
    routes with `SessionCookies::api` (above), the user its cookies name, the session renewed
    first if its access token ran out. Such a host writes nothing here. One that keeps its
    session another way reads it there. What a flow is for is said at the start, in `intent`, and **kept with the
    flow on the server**, beside the state and the challenge: the landing's query does not decide
    it. A host that names nobody, and sends no `intent`, gets what it got before.
    - `start?intent=again` **proves the user again**, by the rule above ("A proof again is asked
      for as the flow is started"): the provider asked to authenticate the user and held to its
      `auth_time`, or, for a provider with no ID token, refused unless the host takes the weaker
      proof. At the landing its code is added as a step to the session of the token `signed_in`
      names, exactly as `POST /oidc/session` adds one for a bearer, and the hook's `landed` is
      given `SignedIn::Step`: what asks for a fresh proof (ending a session, removing a way in, a
      link, a passkey or a client added) is then open to that session. Such a flow never makes a
      session. A proof that is another user's is refused (`other_user`, 403); a token that is no
      good as a bearer's is refused as it is everywhere (`token_invalid` and the rest), and nobody
      named as a route without its bearer is (`token_missing`); none falls back to a new sign-in,
      and none uses the code up. A sign-in started without `intent` is a new sign-in, whoever's
      cookie the browser still has: `signed_in` is not looked at for it.
    - `start?intent=link` **links an account at the provider to the user signed in**, in the place
      of `POST /oidc/{provider}/link` and `POST /oidc/link`, whose bearer a navigation cannot
      carry. It is the same flow of the link's kind: kept bound to the user and the session
      `signed_in` names, after a fresh proof, with its browser bound by the cookie at once. The
      landing adds the account as `POST /oidc/link` does (the same token, a fresh proof still, the
      code used up in the step that adds it) and gives the outcome to the hook's
      `linked(outcome, redirect_to)`: by default a 303 to `redirect_to` for an account added, and
      `landed`'s page for a refusal, the start's too. So a host takes its user through two
      navigations: `start?intent=again` at a provider the user has, then, within the fresh
      proof's window, `start?intent=link` at the other. This start acts for whoever the browser's
      cookies name, by a `GET`, so it is taken only by a navigation from a page of the host's own
      (`http::from_the_host`, the check of every request that acts by a cookie, above):
      `Sec-Fetch-Site: same-origin` or `same-site` (Fetch Metadata Request Headers, section 2.3),
      and `invalid_request` without the header, from another site, or from a link outside the
      browser (`none`). That is what OWASP ASVS 5.0 requirement 3.5.3 asks, as guidance, of a
      safe method used so: "strict validation of the Sec-Fetch-* request header fields". The
      landing's query carries `intent=link` only to say where the code is looked for: a link's
      code is of its own kind in the store, so a sign-in's code landed with it, or a link's
      without it, is `invalid_grant`, and neither is used up.

    The two refusals of the landing stay the two: what such a user is refused beside them is its
    own (`other_user`, a bearer's refusals, `insufficient_user_authentication`, `identity_taken`,
    `identity_linked`), as on the routes that take a bearer.
  - **The answer is checked** before anything is kept: the `state` is one the store has, made for this
    provider, not run out, for the browser that sent it (its cookie's hash); then the code is traded at
    the provider's token endpoint with the verifier, and the ID token taken only with a good signature by
    the provider's published keys, its `iss` exactly the issuer, this client in `aud` and no audience it
    does not trust, an `exp` not passed and this sign-in's `nonce` (OpenID Connect Core section 3.1.3.7,
    steps 2, 3, 6, 9 and 11). The address and whether it is verified are the ID token's when it has both;
    else, both are asked of the provider's UserInfo endpoint with its access token (section 5.4: with an
    access token issued, the `email` scope's claims "are returned from the UserInfo Endpoint"), whose
    `sub` must be the ID token's exactly, or nothing of it is used and the answer refused (section 5.3.2:
    "MUST be verified to exactly match"). GitLab's documentation has `email` and `email_verified` in
    both, when the application has the `email` scope and the user a public address; any provider that
    gives them at UserInfo alone is served the same. The provider's tokens are then thrown away, never
    stored: what they open is not this server's business.
  - **The answer is taken only from the provider it was asked of** (RFC 9700 section 4.4.2, against
    mix-up): each provider has its own redirection URI (section 4.4.2.2) and the flow names its
    provider; the answer's `iss` (RFC 9207 section 2.4) must be the issuer, compared as strings, and is
    required of a provider whose discovery document says it sends one
    (`authorization_response_iss_parameter_supported`); and the ID token's `iss` is the issuer's.
    GitHub, which publishes no issuer and sends no `iss`, is held apart by its redirection URI alone,
    the defense section 4.4.2.2 leaves for a server without either. A provider's `error` is not taken
    to be its own (RFC 9207 section 2.4) and is refused as any answer.
    Discovery's `issuer` must be the one asked for (Discovery section 4.3), so Google's ID tokens are
    taken with the `iss` its document names, `https://accounts.google.com`, never the bare
    `accounts.google.com` its documentation also allows.
  - **A `state` is good once**: the store uses it up in the one statement that issues the code, so of
    two answers with one state one gets a code; the code is used up in the store's step that links the
    account and makes the session (`OidcStore::redeem`), of two trades one wins. A state is never a
    link's token nor the other way round: each method keeps its own in its own table, which no other
    method's store reads.
  - **Every refusal of the callback is the same**, to the byte: a 303 to the site with `error=access_denied`,
    `error_code=provider_invalid` and its `error_description`, the cookie cleared, whatever went wrong
    (a state unknown, used, run out, of another provider or another browser; the provider's error; a
    token refused; an ID token of another key, issuer, audience or nonce, or run out; a UserInfo of
    another `sub`; the provider unreachable). The audit log says why. Every refusal of a code is
    `invalid_grant` (400): unknown, run out, used, or a wrong verifier. A traded code is remembered until
    it would have run out, with the session it made: traded again, it is refused and that session ended,
    with its refresh tokens (RFC 6749 section 4.1.2: the server "SHOULD revoke (when possible) all tokens
    previously issued based on that authorization code"), the audit log saying `code_reused`. The account
    it vouched for is forgotten as it is traded.
  - **Whose account it is, is the core's** (`Core::sign_in_vouched_with`, the linking rules above): the
    account is the issuer and `sub` together (GitHub's: its origin and the user's id), an address
    counts only if the provider says it is verified (`email_verified`), and a verified address no user
    has signs one up when sign-up is on. Then as any first step: the ban check, the second step if the user has one, the
    tokens. With the token of a user signed in, the account of a flow started for it proves the user
    again (above).
  - **A user signed in links an account to itself**, whatever address the account has: the user has
    proved itself, so the provider's address is not looked at, verified or not. A browser's redirect
    carries no bearer, so the flow is started by the app and taken to the browser by a token:
    1. `POST /oidc/{provider}/link` with the user's token and a fresh proof (refused as RFC 9470 section
       3 says, `insufficient_user_authentication`; OWASP ASVS 5.0 requirement 7.5.1), the app's PKCE
       challenge and the page to land on. The flow is kept **bound to the user and to the caller's
       session** (it goes with either), and answered is `{"url", "expires_in"}`: `GET
       /oidc/{provider}/link?start=...`, a start token of 256 random bits, its hash kept, good once and
       for `lifetime`.
    2. The app sends the browser there by a navigation. The start is used up in the statement that
       keeps the state's and the browser key's hashes in its place, and the browser is **bound by the
       cookie** and sent to the provider exactly as a sign-in's: the same `state`, PKCE and `nonce`
       (RFC 9700 section 4.7.1: a CSRF token "that links the request to the redirection URI to the user
       agent session"). A start unknown, used, run out or of another provider lands the browser where the
       callback's refusal does, the same to the byte.
    3. The provider answers at the same `/oidc/{provider}/callback`, with every check of a sign-in's
       (the state, the browser, `iss`, the ID token and its nonce, UserInfo's `sub`); the browser lands
       on the link's page with a code, or the one refusal, the same to the byte as a sign-in's.
    4. `POST /oidc/link` with the code, the app's verifier and the token of **the same user and
       session**: the account is added to the user as a way in (`Core::add_identity_with`: a fresh proof
       still, `identity_added` with `by: user`, the notice e-mailed), the code used up in the one step
       of the store that adds it (`OidcStore::add_linked`, under the user's lock). Every refusal of the
       code is `invalid_grant`, as a sign-in's: unknown, a sign-in's, another session's or user's, run
       out, used, or a wrong verifier. An account that is another user's way in is refused,
       `identity_taken` (409); one that is the caller's already is told so, `identity_linked` (409),
       rather than answered as if added: nothing was, and no notice goes. Neither, nor a stale proof,
       uses the code up.

    **A link's flow and a sign-in's are two kinds** (`oidc_flows.kind`), and every statement about a
    code reads its own kind alone: a link's code traded at `/oidc/session`, or a sign-in's posted to
    `/oidc/link`, finds nothing. The state is the one thing they share, at the one redirection URI
    each provider has, and the code it issues keeps the flow's kind. The account a link's code carries
    is forgotten as it is used. Removing it is removing any way in (`DELETE /me/identities/{id}`, after
    a fresh proof, never the last).
  - **Calls to a provider** go over HTTPS only, follow no redirect (openidconnect's documentation:
    following one "opens the client up to SSRF"), have the timeout, and each goes only to the URL it is
    for, the discovery document's: the document itself, its `jwks_uri`, its `token_endpoint` and its
    `userinfo_endpoint` (for GitHub, its settings' three URLs). The client authenticates with `client_secret_basic`, Discovery's default, unless
    the provider lists only `client_secret_post`; to GitHub, in the body.
  - **What is kept of a provider**: its discovery document and its keys, in memory, each for its
    answer's `Cache-Control: max-age` (RFC 9111 sections 4.2.1 and 5.2.2.1) held between five minutes
    and a day, an hour without one, and five minutes for `no-store` or `no-cache`. A fresh document
    is always fetched from the issuer, so a changed one points no call elsewhere. Sign-ins at once share
    one fetch (a lock to each issuer), and a fetch that fails keeps nothing and leaves what was kept as
    it was: those that waited on it make no fetch of their own (what is kept and fresh serves them, else
    they are refused as it was), and the next tries again, so a provider that is down never has
    sign-ins wait one behind another, each on a fetch of its own. An ID token whose `kid` the kept keys lack has them fetched again from `jwks_uri` (OpenID
    Connect Core section 10.1.1, a key rotated in), at most once a minute for each issuer, so tokens of
    made-up `kid`s can't have the provider asked at every request.
- **A user's clients act for it, within a scope** (`methods/clients/`, the `clients` feature): a script,
  a service or a CI job calls the host's API as the user, with no person at an inbox or a device. No
  shared secret is ever made: a client proves itself in one of two ways, each traded at
  `POST /clients/token` for a token (above) and never a session or a refresh token (RFC 6749 section
  4.4.3: one "SHOULD NOT be included").
  - **A client is made by its user, after a fresh proof**, as a way in is added (`POST /clients`), or by
    an admin (the admin key with none; an admin signed in after its own); its user is told by the notice (`kind` `clients`). It has a name, a scope (of
    `ClientSettings::scopes`, the host's words, which its services read), when it runs out if it does,
    and what it proves itself by. A user has `ClientSettings::most` clients not revoked at most
    (twenty), counted by the store in the step that adds one, so requests at once add none more: else
    a 409 `too_many_clients`, and revoking one makes room. It is revoked by its user (no fresh proof: revoking takes a way to
    act for the user away, and a leaked key must stop at once) or by an admin, and stops at once: the
    store's step that uses it checks it under its row's lock.
  - **A key of its own** (`grant_type=client_credentials` with `client_assertion_type`
    `urn:ietf:params:oauth:client-assertion-type:jwt-bearer`: RFC 6749 section 4.4, RFC 7523 section 2.2,
    as RFC 10070 updates them). The client is made with the public half of an EC P-256 key (a JWK, ES256,
    the crate's one algorithm); a JWK with its private part is refused and written nowhere. The server
    keeps no secret of the client's (RFC 9700 section 2.5: "authorization servers do not need to store
    sensitive symmetric keys"). The client signs an assertion: `iss` and `sub` its id (RFC 7523 section
    3, items 1 and 2), `aud` this server's issuer as its sole value (RFC 10070 section 4: "the token
    endpoint URL of the authorization server MUST NOT be used"), an `exp` at most an hour ahead (item 4
    lets the server refuse one "unreasonably far in the future"), `nbf` if any passed, and a `jti`, which
    the store remembers until the `exp` (item 7), in the step that issues the token: an assertion is good
    once, and of two requests with one, one gets a token. Its `typ` is `client-authentication+jwt` (RFC
    10070), `JWT`, or none, never another kind's (RFC 8725 section 3.11): RFC 10070 finds it "NOT
    RECOMMENDED for servers to reject JWTs that do not have explicit types".
  - **A token of an issuer the host trusts** (`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
    RFC 8693): a CI job's token signed by its platform. The host names the issuers
    (`ClientSettings::issuers`: `https://gitlab.com` for GitLab's `id_tokens`,
    `https://token.actions.githubusercontent.com` for GitHub Actions, a Kubernetes cluster's); a client is
    made with one of them and the `sub` its tokens have (GitLab's
    `project_path:group/project:ref_type:branch:ref:main`), and the request names the client by
    `client_id`. The token (`subject_token_type` `urn:ietf:params:oauth:token-type:jwt` or `id_token`) is
    taken only with a good signature by a key of the issuer's (its discovery document, OpenID Connect
    Discovery 1.0 section 4, and its `jwks_uri`, over HTTPS only, kept as a provider's are, above), by
    that key's algorithm, its `iss` and `sub` exactly the client's, this server's issuer in its `aud`
    (RFC 7519 section 4.1.3), its `exp` not passed and `nbf` passed. Nothing is stored that could be
    stolen. It is not used up: the exchange "has no impact on the validity of the subject token" (RFC
    8693 section 2.1), and a job may trade its token more than once while it is good. `resource` and
    `audience`, if sent, must be the host's services (`invalid_target`, section 2.2.2); an actor token is
    not taken. Without client authentication "a compromised token [can] be leveraged ... by anyone
    possessing" it (section 2.1): a job's token is good for its job's time, and its `aud` must name this
    server.
  - **Every refusal of a proof is the same**, to the byte, after the same store calls: a client nobody
    has, revoked, run out, of a banned or deleted user, of the other kind, a bad signature, a wrong
    audience or issuer or subject, a token run out, an assertion used: `invalid_client` for an assertion
    (RFC 7523 section 3.2), `invalid_request` for a subject token (RFC 8693 section 2.2.2: "MUST be the
    invalid_request error code"). An assertion of a client nobody has is checked against a key nobody
    holds, so it is checked as fully; a client is asked of the store whatever the proof. The audit log
    says why. A scope asked for beyond the client's is `invalid_scope`, told only to whoever proved the
    client.
  - **When a client was last used** is kept to the hour (`used_at`): the stamp is moved only once it is an
    hour old, so a client used often is not a write each time.
- **A link's token is 224 random bits**, from the same generator: nothing of it follows from the address.
  Only its hash (SHA-256) is stored, in `auth.magic_link_tokens`: whoever reads the table holds no link.
  It is good for `MagicLinkSettings::lifetime` (ten minutes, and no more, as a code: OWASP ASVS 5.0
  requirement 6.5.5).
- **A refresh token is 256 random bits**, from the same generator, and likewise only its hash is stored,
  in `auth.refresh_tokens`, with its parent's hash: whoever reads the table holds no session. A token is
  looked for by its hash.
- **E-mail is limited**: one e-mail to an address in an interval, whichever method sends it, and
  `emails_per_hour` in any hour in all. Past either, nothing is sent and nothing is said, but to a user
  signed in proving itself again, which no interval holds (above) and which the hour's allowance refuses
  with a 429 `too_many_emails` and `Retry-After`, the seconds until the hour has room for one (RFC 6585
  section 4: a 429 "MAY include a Retry-After header indicating how long to wait before making a new
  request"; RFC 9110 section 10.2.3's delay-seconds). That caller has proved who it is and learns of
  nobody else. The allowance is shared: whoever names enough users can spend it and keep the others' e-mails from going out until
  the hour is out (the audit log says `hourly_limit`). Limiting each client is the host's, in front of
  the server: the crate knows a client's address only from a header the host trusts.
  **`emails_per_hour` is each instance's**, counted in its memory from its start: a host running *n*
  instances behind a balancer allows up to *n* times it in all, and a restart starts the count over.
  It has no upper bound: a host sizes it to what its mail provider allows each hour, divided by the
  instances, and to its users' sign-ins and sign-ups in its busiest hour, since past it they get
  nothing (anonymously) or a 429 (proving themselves again). The anonymous odds above grow with it:
  at 30, 150 tries an hour across all addresses. The interval is claimed by one
  statement on the user's `email_sent_at` (`Users::claim_email`), before what is sent is saved: of
  requests for one address at once, one claims it and the others find it too soon. The hour's allowance
  is asked under that row's lock, and only once the interval is claimed: a request refused by one limit
  uses up neither. An admin's link, e-mailed to nobody, holds the address to its interval too.
- **Links land only where allowed**: on the site, or a page of the allow list.
- **Nothing secret is logged.** Tokens, codes, links, hashes, e-mails' bodies and keys are `Secret`s,
  which print as `[redacted]`; spans record ids and outcomes. `tests/logs.rs` listens to a whole run,
  the second step's and a provider's routes included, and looks for them.
- **An unsafe configuration is refused** (`AuthConfig::validate`, each method's settings when it is
  made, `JwkKeys::from_json`): no ES256 signing key, a short shared secret, an issuer over plain HTTP
  that isn't local, lifetimes and tries out of range, no method named, two methods of one name, a
  method named `email`, a template with a variable its e-mail does not have, a method's template without
  its `{{ code }}` or `{{ link }}`.

## The audit log

An entry in `auth.audit_log_entries` for each event below: `created_at` is its time, `payload` its JSON
(`action`, `user_id`, `reason` and the details named here), `ip_address` the client's address or empty.
They answer whether someone tried to get in, and why someone who should get in can't. Every sign-in
entry names its method (`email_code`, `magic_link`, `passkeys`, `oidc`, or the host's own) as `method`, and
a provider's sign-in its provider as `provider`.

| `action` | Written when | `reason`, details |
|---|---|---|
| `sign_in_requested` | a sign-in or confirmation e-mail was sent | `method`; `sent: confirmation` for a confirmation; `again: true` for one asked for by the user signed in, to prove itself again |
| `signed_up` | an address no user had asked for an e-mail, or was verified by a provider as it signed in, and a user was made for it | `method`; `provider` for a provider's |
| `sign_in_request_refused` | one was asked for and not sent (the answer was the same, but a 429 for `again: true`) | `no_user` (sign-up off, or the address no longer a way in), `not_confirmed` (sign-up off), `too_soon` (the address's interval), `hourly_limit` (about the address when no user was made), `send_failed`, `nothing_to_confirm` |
| `link_opened` | an e-mailed link was opened, and landed with its code | `method` |
| `provider_answered` | a provider's answer was taken, and the browser landed with its code: a sign-in's names nobody yet, a link's its user | `method`, `provider`; a link's `by: user`, `kind` |
| `signed_in` | a session was made | `session_id`, `method` (the second step's, when one was made); `account_role` if one was named; `sessions_ended` when a method's proof confirmed the address and the user's other sessions ended; `first_admin: true` when the sign-in made the user the first admin |
| `second_step_asked` | a first step was passed by a user with a second: a ticket was given, and no session | `method`, `second_step`; `session_id` when the user was signed in already |
| `proved_again` | a proof was added to the session of a user signed in | `session_id`, `method`; `weak: true` for the weaker proof of a provider with no ID token (`Provider::weak_proof_again`) |
| `proof_again_refused` | a proof sent with a user's token got no step | as `sign_in_refused`; `other_user` (the proof is not the caller's); `not_started_again` (a provider's code of a flow not started to prove a user again, sent with a token: not used up) |
| `sign_in_refused` | a proof got no session | `banned` and `unknown_or_used` (used up by another request first), for any method; for an e-mailed code or link, `way_in_removed` (the user's address is no longer a way in); a code: `wrong_code`, `too_many_attempts`, `too_many_attempts_again` (the user's tries at codes to prove itself again are spent), `other_session` (only a code to prove the user again waits, for another session's token: not tried), `no_code` (none waiting, or used), `no_user`, `expired`; a link: `unknown_or_used`, `expired`, `link_token_posted` (a PKCE link's token posted), `no_flow` (no flow, or no such link's code), `link_not_opened`, `flow_expired`, `other_session` (a link to prove the user again traded without the token of the session that asked: not used up), `wrong_verifier` (the code is used up by it), `code_reused` (a link's code used again: the session it made is ended); a second step (`method: totp`): `no_ticket` (unknown, used or run out: it names nobody), `no_second_step`, `wrong_code`, `code_reused`, `too_many_attempts`; `with: recovery_code` when one was tried; a passkey: `no_challenge` (unknown, used or run out), `expired`, `unknown_credential` (it names nobody), `wrong_origin`, `wrong_rp_id`, `wrong_challenge`, `wrong_ceremony`, `bad_signature`, `user_not_present`, `user_not_verified`, `counter_backwards`, `other_user_handle`, `invalid_answer`; a provider's answer (`provider`): `no_state`, `no_flow` (unknown or used), `wrong_provider`, `expired`, `other_browser`, `provider_error`, `no_code`, `discovery_failed`, `token_refused`, `no_id_token`, `wrong_issuer`, `no_issuer`, `wrong_audience`, `wrong_nonce`, `expired_token`, `bad_signature`, `invalid_id_token`, `not_authenticated_again` (asked to authenticate the user again, the ID token has no `auth_time`, or one from before the flow was started), `wrong_subject` (UserInfo's `sub` is not the ID token's), `userinfo_failed`, `api_failed` (GitHub's), `provider_not_found`; a provider's code: `no_flow`, `wrong_verifier`, `flow_expired`, `no_code` and `no_verifier` (a landing without its code, or without the cookie that keeps its verifier), `code_reused` (traded again: `sessions_ended` says if the session it made was ended), `not_signed_in` (a flow started to prove a user again landed with nobody signed in: not used up); a method that vouches for an address: `unverified_address`, `no_user` (no user has the account, nor the verified address, and sign-up is off: the address is kept), `unknown_or_used` (what matched changed meanwhile); or the error code answered (a hook's refusal: `hook_refused`) |
| `token_refreshed` | a session was renewed | `session_id`; `account_role` if one was named |
| `token_refresh_refused` | a refresh token got no session | `banned`, `session_unused` or `session_too_old` (the session was past a limit of its age, and was ended), or the error code answered |
| `refresh_token_reuse_detected` | a used refresh token was sent again, and the session was ended | `session_id` |
| `user_metadata_changed` | a user saved metadata | `keys`: the names of the keys, not their values |
| `session_ended` | a session was ended by the store to make room for a new one | `too_many_sessions`; `session_id`, and `for_session`, the one it gave way to |
| `signed_out` | a session ended: revoked, or by `DELETE /session`, or by `DELETE /session/{id}`; or an admin ended a user's | `session_id`; `revoked` (`refresh_token`, `access_token`) for a revocation that ended one, `scope` (`others`, `all`) for `DELETE /session`, `by_session` (the caller's) for `DELETE /session/{id}`; an admin's: `by: admin`, `admin_id` if a user, and `session_id` for one session, or `scope: all` and `sessions_ended` (how many) |
| `sign_out_refused` | `DELETE /session`, `DELETE /session/{id}` or `DELETE /admin/users/{id}/sessions/{session}` ended nothing | `session_id` and `scope`, `by_session`, or `by: admin`; `insufficient_user_authentication` (no fresh proof), `session_not_found` |
| `all_signed_out` | an admin ended every session of every user | `by: admin`, `users`, `sessions_ended` (how many of each) |
| `logout_not_told` | a back end of the host's was not told that a session ended | `session_id`; `refused` (it answered so; `receiver` names it), `unreachable` (given up after five tries) |
| `second_step_added` | a user turned its second step on: the first code of a secret was right | `by: user` |
| `second_step_add_refused` | a secret was asked for and not made | `no_ticket`, or the error code: `insufficient_user_authentication`, `second_step_on`, `second_step_invalid` (a ticket's user has one on) |
| `second_step_removed`, `second_step_remove_refused` | a second step was turned off by its user, or removed by an admin; or was not | `by`: `user`, `admin`; a refusal's reason as a second step's below, or `second_step_not_found` |
| `recovery_codes_renewed`, `recovery_codes_renew_refused` | a user got new recovery codes; or did not | `by: user`; `with: recovery_code` when one was tried; a refusal's reason as a second step's |
| `identity_added`, `identity_removed` | a way in was added to a user or removed | `kind`, `identity_id`, `by`: `user`, `admin`, `sign_in` (a vouched address linked it), `address_confirmed` (removed as a vouched address confirmed the user's) |
| `identity_add_refused`, `identity_remove_refused` | one was asked for and refused | `by`; the error code: `insufficient_user_authentication`, `identity_taken`, `identity_linked`, `identity_not_found`, `last_identity`; a passkey's answer refused, as a passkey's sign-in (`no_challenge`, `wrong_origin`, ...); a provider's link (`provider`): its start (`no_start`, `no_flow`: unknown, used, run out or another provider's, naming nobody; `provider_unavailable`), its answer as a sign-in's (`other_browser`, `wrong_nonce`, ...), its code (`no_flow`, `other_session`, `wrong_verifier`, `flow_expired`, `code_reused`; `no_code` and `no_verifier` for a landing without its code or its cookie) |
| `passkey_renamed`, `passkey_rename_refused` | a user named one of its passkeys again; or did not | `identity_id`; `identity_not_found` |
| `admin_refused` | the admin API was called by no admin, or for a change without a fresh proof | the user, if the bearer was a user's token; the reason: `not_admin`, or what the bearer check refused (`client_token`, `session_ended`, `user_banned`, `user_not_found`, `token_invalid`, `token_missing`), or `insufficient_user_authentication` |
| `client_added`, `client_add_refused` | a client was made for a user; or was not | `by`: `user`, `admin`; `client_id`, `kind` (`key`, `issuer`); the error code (`insufficient_user_authentication`, `too_many_clients`) |
| `client_revoked`, `client_revoke_refused` | a client was revoked; or was not | `by`, `client_id`; `client_not_found` |
| `client_token_issued`, `client_token_refused` | a client got a token; or did not | `method: clients`, `grant`, `client_id`, `issuer` for a token exchange; `no_client`, `wrong_kind`, `revoked`, `expired`, `banned`, `unknown_or_used` (an assertion used, or the client revoked or its user banned meanwhile), `malformed`, `bad_signature`, `wrong_algorithm`, `wrong_type`, `wrong_issuer`, `wrong_audience`, `no_exp`, `expired_assertion`, `assertion_too_long`, `not_yet`, `no_jti`; a subject token's `unknown_issuer`, `wrong_subject`, `expired_token`, `unknown_key`, `discovery_failed`, `keys_failed`; `invalid_scope` |
| `user_created`, `user_changed`, `user_deleted`, `link_generated` | an admin did so | `by: admin`; `changed`: what, by name; `ban`: a ban's kind, `timed` or `no_end`; `roles`: the roles given |
| `user_change_refused`, `user_delete_refused` | an admin signed in would have left no admin | `by: admin`, `admin_id`; `last_admin` |

Every entry with `by: admin` says which admin: `admin_id` is the id of the user signed in who did it,
and an entry without one was the admin key's.

- **Nothing secret is in an entry**: no token, code, link, hash or e-mail text, and no metadata value.
- **An e-mail address only for want of an id.** An entry about a user names it by `user_id`. Only where
  no user has the address someone typed is the address itself kept, as `email`: without it, "nothing
  arrives" and "someone is trying addresses" could not be told from the log.
- **A link or token nobody knows names nobody**: it is recorded, with no user.
- **A malformed request leaves no entry**: it attempted nothing.
- **The client's address only from a header the host trusts** (`AuthConfig::client_address_header`; by
  default none is recorded). A client writes any header it likes, so a header says where a request came
  from only if the proxy in front of the server sets it itself on every request, replacing what came in;
  trusted blindly, it lets whoever is being logged choose the address the log shows, their own hidden or
  someone else's framed. Behind Envoy with `use_remote_address`, `x-envoy-external-address` is such a
  header. Of a list of addresses the last is taken (the nearest proxy's), and a value that is not an
  address is dropped.
- **An entry is never older than `audit_retention`** (90 days) while a host runs `delete_expired` on its
  schedule: each run deletes what would pass that age before the next, so an entry goes at an age between
  the retention less the schedule's interval, and the retention. (Deleting only what is already past it
  would leave entries up to an interval older.)
- If an entry can't be written, that is logged as an error and the request's answer stands.

## Behaviour to know

- There are two backends, PostgreSQL and SQLite, and every way to sign in is on both. Each passes the
  store suite ("Writing a store"), and the API's tests run on both, with the same answers to the byte.
  They differ in what a host sees of the database, not in what a client sees:
  - **Where the tables are.** PostgreSQL: in the `auth` schema. SQLite has no schemas: the tables are
    named `auth_` (`auth_users`), in a file the host may share with its own tables, which may refer to
    `auth_users (id)` as they would to `auth.users`.
  - **How a step is atomic.** PostgreSQL: row locks, in one order. SQLite has one writer at a time: a
    step of several statements is a transaction that takes the write lock at its start (`BEGIN
    IMMEDIATE`), so what it reads holds until it ends; another writer waits for it, up to `connect`'s
    busy timeout of five seconds, and readers never wait (WAL mode). So `delete_expired`, which on
    PostgreSQL skips the rows a request holds, on SQLite waits its turn like any writer, a batch at a
    time.
  - **What a value is kept as.** On SQLite a time is the microseconds since the epoch, in UTC, as an
    integer: it sorts and compares as the time does whatever the host's time zone, and is as fine as
    PostgreSQL's `timestamptz`. An id is a UUID's 16 bytes (sqlx's `Uuid`), JSON is text, and the tables
    are `STRICT`.
  - **The claims hook.** PostgreSQL's may be a function (`PgFunctionHook`); SQLite has no functions of
    the host's, so its hook is a `ClaimsHook` in Rust, with the same say.
- The host names the ways to sign in (`AuthService::builder`), one or both e-mail methods; with none the
  service is refused. Asking for an e-mail answers the method's terms, in seconds, as `GET /settings`
  does: `{"lifetime", "max_attempts", "interval"}` for a code (how long it is good for, the tries it
  allows, the wait before another to the same address), `{"lifetime", "interval"}` for a link. A client
  shows and counts by these; none of it is about the address.
  - **By code**: the e-mail has the code and no link. `POST /email-code/verify` with `{"email", "code"}`
    answers a session. `POST /email-code/resend` e-mails the confirmation's code, which confirms the
    address when verified with `"confirmation": true`.
  - **By link**: the e-mail has a link to `/magic-link/open` (with `confirmation=true` for a
    confirmation's). A link is asked for with a PKCE challenge, always (`code_challenge` and
    `code_challenge_method: "S256"` are required): the opened link lands with `?code=`, which the app
    trades with its verifier at `POST /magic-link/session`. No link lands with tokens in its URL, the
    implicit grant's pattern RFC 9700 section 2.1.2 says not to use. A refusal lands with, in the query,
    `error`, a value of RFC 6749 section 4.1.2.1 (`access_denied`; `invalid_request` for a malformed
    one; `server_error`), `error_description` (the refusal's words) and `error_code` (the crate's
    `code`, such as `link_invalid`, `user_banned`, `link_without_flow`).
  - `POST /magic-link/verify` with `{"token"}` takes the token of an admin's link
    (`POST /admin/magic-links`), never the token of a PKCE link (which would give a session without the
    verifier) and never a code's hash. An admin's link has no PKCE flow: opened at `/magic-link/open`
    it lands refused (`link_without_flow`), and is not used up by that.
  - With both on, each keeps its own: a code asked for leaves a link not yet used as it was, and a link
    a code (the interval still allows one e-mail at a time). A new code replaces the code before, a new
    link the link before; using one ends the user's others of its method, not the other method's.
- A session's steps and the hook's `authentication_method` name its method (`email_code`,
  `magic_link`); a renewal tells the hook `token_refresh`. The token's `amr` is each method's RFC 8176
  value (`SignInMethod::amr`).
- A session may be for a role, which its client names as `account_role` where the session is made
  (`/email-code/verify`, `/magic-link/session`, `/magic-link/verify`) or renewed (`/session/refresh`: the
  session's from then on). It is a short plain word (lower-case letters, digits, `_`), kept with the
  session and told to the hook at every token of it; what roles there are is the hook's to say. A link
  opened in a browser names none.
- The hook's refusal keeps the hook's status and its message, as `detail`, under `hook_refused`.
- PKCE with `S256` only, spelled exactly so (RFC 7636 section 4.3; `plain`, and `s256`, are refused). A
  link's code is made when its link is opened, 256 random bits (RFC 6749 section 10.10), and the store
  keeps only its SHA-256; it is good for `MagicLinkSettings::code_lifetime` (300 seconds, 600 at most:
  RFC 6749 section 4.1.2) and trades for a session once. Every refusal of `POST /magic-link/session`'s
  code is one, `invalid_grant` (400), whatever the cause: a code unknown, expired, used, or a verifier
  that does not match (RFC 6749 section 5.2; RFC 7636 section 4.6 names `invalid_grant` for the last).
  A code allows one try at the verifier: the store decides it under the flow's lock, and a wrong one
  uses the code up. A used code is remembered until it would have run out, and used again it is
  refused and ends the session it made (RFC 6749 section 4.1.2: the server "MUST deny the request and
  SHOULD revoke (when possible) all tokens previously issued based on that authorization code"). Of two
  trades of one code at once, one makes a session and the other is that second use.
- The admin API changes no user's e-mail or password; `PATCH /me` changes user metadata only, never
  the user's roles.
- A user's `app_metadata` is the host's: the crate writes nothing in it. Its ways in are its identities.
- The notice of a way in added or removed (`Notice`) is e-mailed once the request is answered, without
  the address's interval or the hour's allowance: only the user, or an admin, makes it. Its template's
  variables (`core::service::NOTICE_VARIABLES`): `{{ email }}`, `{{ site_url }}`, `{{ kind }}` (the way
  in's: `email`, or the method's name), `{{ change }}` (`added` or `removed`).
- A user who removed its address as a way in is not found by the e-mail methods any more (as an address
  without a user), and what was e-mailed to it before stops working at once (OWASP ASVS 5.0 requirement
  6.5.6: a factor "can be revoked"): the store's step that uses up a code, a link's token or a link's
  code checks, under the user's lock, that the user still has its address as a way in, and if not uses
  nothing up and makes no session. The refusal is the method's one, to the byte; the audit log says
  `way_in_removed` (a code is mostly refused before, as an address without a user: `no_user`).
- A refresh token is 64 hex characters, of which `auth.refresh_tokens` keeps only the hash. One not
  sent is refused as malformed (400); anything else that is not a token of ours is one nobody has
  (`refresh_token_invalid`), whatever its shape.
- An address's interval is claimed, then a link's token or a code saved, then its e-mail sent: if
  sending fails, the address waits out its interval. An e-mail to prove the user again claims none; if
  sending it fails, the audit log says `send_failed` and the answer is the same 200.
- A host that stops should let `Background`'s work end first, or an e-mail it answered for is lost.
- No user agent or address is kept on a session.
- Each method declares its template variables, and a template using any other is refused when it is
  made (`EmailTemplate::new`), not a sent e-mail; values are HTML-escaped. `email_code::VARIABLES`:
  `{{ code }}`, `{{ email }}`, `{{ site_url }}`, `{{ lifetime_minutes }}`. `magic_link::VARIABLES`:
  `{{ link }}`, `{{ email }}`, `{{ site_url }}`, `{{ redirect_to }}`, `{{ lifetime_minutes }}`.
  `lifetime_minutes` is how long the code or the link is good for, in whole minutes, rounded down. The
  host gives a template's text, not a URL.

## The schema

Every table is in the `auth` schema (on SQLite: named `auth_`, so `auth_users`), and each has one owner,
whose numbered steps make it:

| Owner | Table | Columns |
|---|---|---|
| core | `migrations` | `owner`, `step`, `applied_at`: each step applied |
| core | `users` | `id`, `email` (one user to an address, kept as the crate normalises it, lower-cased, and looked up by equality, never by PostgreSQL's collation-bound `lower()`), `confirmed_at`, `email_sent_at`, `last_sign_in_at`, `user_metadata`, `app_metadata`, `banned` and `banned_until` (a timed ban's end; the zero time, the epoch, for a ban with no end), `roles` (a list of texts, never null: PostgreSQL's `text[]`, a JSON list on SQLite), `signed_up` (made by signing up, not by an admin), `created_at`, `updated_at` |
| core | `identities` | `id`, `user_id`, `kind` (`email`, or the method's name), `subject` (what that method knows it by), `created_at`: a user's ways in, each one user's (`kind`, `subject` unique) |
| core | `sessions` | `id`, `user_id`, `amr` (how it was authenticated: a step each, newest first, `{"method", "amr", "at", "again"?, "factor"?}`), `account_role`, `created_at`, `refreshed_at` |
| core | `ended_sessions` | `session_id`, `user_id`, `tries`, `claimed_at`: the sessions that ended, written by a trigger on `sessions`, kept until the host's back ends are told, then deleted |
| core | `second_step_tickets` | `token_hash`, `user_id`, `session_id` (when the first step was made while signed in), `step` (the first), `account_role`, `created_at`: what a first step leaves for the second |
| core | `refresh_tokens` | `id`, `token_hash`, `session_id`, `parent_hash`, `created_at`, `revoked_at`: hashes only (SHA-256) |
| core | `audit_log_entries` | `id`, `payload`, `ip_address`, `created_at` |
| `email_code` | `email_codes` | `user_id`, `confirmation`, `code_hash`, `attempts`, `again` (asked for to prove the user again), `session_id` (the session that asked, for such a code), `created_at`: a sign-in's code and a confirmation's, a user's one of each, and beside them one to prove the user again |
| `email_code` | `email_code_tries` | `user_id`, `attempts`, `attempted_at`: a user's tries at codes to prove itself again, since the last quiet spell, whichever codes; deleted with the right code, or by `delete_expired` once a quiet spell is past |
| `magic_link` | `magic_link_tokens` | `user_id`, `confirmation`, `again`, `token_hash`, `flow_id`, `created_at`: likewise, for links |
| `magic_link` | `magic_link_flows` | `id`, `user_id`, `code_challenge`, `created_at`, `auth_code_hash`, `code_issued_at`, `code_used_at`, `session_id` (the session its code made), `asked_by` (the session that asked, for a link to prove the user again): the PKCE flows |

| `totp` | `totp_secrets` | `user_id`, `secret` (encrypted: the nonce, then the ciphertext), `key_id` (the id of the host's key it is under), `confirmed_at`, `last_step` (the time step of the last code accepted), `attempts`, `attempted_at`, `created_at`: a user's one |
| `totp` | `totp_recovery_codes` | `user_id`, `code_hash`: hashes only (SHA-256), a row deleted as its code is used |
| `passkeys` | `passkeys` | `identity_id` (its way in, which it goes with), `credential` (the credential record, as webauthn-rs keeps it: the public key, the flags, the counter), `sign_count`, `name`, `created_at` |
| `passkeys` | `passkey_challenges` | `id`, `user_id` (a registration's; none for a sign-in's), `state` (the ceremony's, the challenge in it), `created_at`: a row deleted as its challenge is used |
| `clients` | `clients` | `id` (its `client_id`), `user_id`, `name`, `scope` (space-separated), `public_key` (a JWK, its public half) or `issuer` and `subject`, `created_at`, `expires_at`, `revoked_at`, `used_at` (to the hour): a row deleted `expired_retention` after it was revoked or ran out |
| `clients` | `client_assertions` | `client_id`, `jti_hash`, `expires_at`: the assertions of a client's key used, by the SHA-256 of their `jti`, each deleted as it runs out |
| `oidc` | `oidc_flows` | `id`, `kind` (`sign_in` or `link`), `start_hash` (a link's, until its browser is sent), `state_hash` (null once answered), `browser_hash`, `provider`, `code_challenge` (the app's), `redirect_to`, `again` (started to prove a user again: its code never makes a session), `created_at`, `code_hash`, `code_issued_at`, `subject`, `email`, `email_verified` (the account the provider vouched for, until the code is traded), `code_used_at`, `session_id` (the session a sign-in's code made), `user_id`, `link_session_id` (a link's user and session, the row going with either): hashes only (SHA-256), a row kept until its code would have run out; the provider's tokens never |

A user's rows go with it (`ON DELETE CASCADE`), a session's refresh tokens with the session. The steps
are SQL files, `migrations/<backend>/<owner>/NNNN_name.sql` (PostgreSQL's under `migrations/postgres/`,
SQLite's under `migrations/sqlite/`), built into the crate, and each is a `store::Migrations`:
`postgres::CORE`, `postgres::EMAIL_CODE`, `postgres::MAGIC_LINK`, `postgres::TOTP`, `postgres::PASSKEYS`,
`postgres::OIDC`, `postgres::CLIENTS`, and the same names in `sqlite`. A step once released never changes; a change is a step
added. Each backend numbers its own: SQLite's began later, with the tables as they were then, so its
first steps make what PostgreSQL's first and second do.

`store::postgres::migrate(&pool, methods)` applies the core's steps, always, and those of each set it is
given: the methods the host names, and a method of its own with its own steps. It applies what is not
recorded in `auth.migrations` yet, in order, each step in a transaction of its own together with its
record, under an advisory lock, so two servers starting at once apply each step once. The lock is held
by a connection that is closed when `migrate` ends, however it ends, never returned to the pool: a
`migrate` dropped midway (a start timed out) leaves no pooled connection holding it. It answers how
many it applied; run at every start, it applies none when there is nothing new. A method named later has
its tables made then. A host's own method:

```rust
const FAKE: Migrations = Migrations {
    owner: "fake", // its name
    steps: &[include_str!("migrations/postgres/0001_fake_tokens.sql")],
};
postgres::migrate(&pool, &[postgres::EMAIL_CODE, FAKE]).await?;
```

It refuses, and changes nothing, when the schema has a step recorded that this build does not know (a
newer build migrated it), and when the `auth` schema has tables but no record of migrations.

`store::sqlite::migrate(&pool, methods)` does the same for SQLite, recording in `auth_migrations`. All of
a run is one transaction that holds the write lock: it applies every step or none, and of two servers
starting at once the second waits and finds nothing left to do. It refuses a step recorded that the
build does not know; tables of the host's own in the same file are not its concern.

**There is no upgrade from 0.1.0.** Its schema was another server's (`schema/schema.sql`, 26 tables), made once
and never changed; `migrate` refuses it. A host on 0.1.0 starts from an empty `auth` schema, and its
users are made again.

## Writing a client

What a client must do for the rules above not to work against its own user. These move to the
documentation when there is one.

- **Trade a link's code once.** The page a link lands on gets `?code=…`; trade it at
  `POST /magic-link/session`, then take it out of the address bar. A second trade (a reload, a double
  click, an effect that runs twice) ends the session the first one made, as RFC 6749 section 4.1.2
  asks: a code seen twice may have been stolen.
- **Keep one refresh token per installation**, and share it between tabs. Two holders renewing with
  the same token look like a thief and the user; past the reuse interval the session is ended.
- **A refresh that got no answer may be sent again.** Use the token of the answer that arrives last.
- **Sign out by revoking the refresh token** (`POST /session/revoke`, a form with `token`, as any OAuth
  library sends it), then forget both tokens. The answer is 200 whatever the token was; a 500 means
  it may still be good: try again later, as RFC 7009 section 2.2.1 says of a 503.
- **Before a change to the user's ways in, have the user prove itself again**: a 401
  `insufficient_user_authentication` asks for it. Ask for the code or the link with the access token
  too (`POST /email-code`, `POST /magic-link`), so it is sent at once; send the proof (a code, a link's
  code) to the route that takes it, with the access token; the answer is `{"auth_time"}`, and the change
  may be sent again with the token already held. Renew the session if the host's services read
  `auth_time`. A 429 `too_many_emails` there means the server's e-mails for the hour are spent: show
  the wait its `Retry-After` gives, in seconds.
- **An answer with a `ticket` is not a session.** Ask the user for the code of its authenticator app
  and trade both at `POST /totp/verify`; with `"enroll": true`, show the secret of `POST /totp/enroll`
  first. Show the recovery codes when they are answered: they are not answered again. `GET /totp` says
  whether to offer turning it on or off, and when the recovery codes run low.
- **Hand the device what the server answers, and the server what the device gives.** With a
  passkey's challenge, `PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey)` (or
  `parseCreationOptionsFromJSON` to add one) makes the options, and `credential.toJSON()` the answer
  to send with the `challenge_id`. A sign-in's challenge names nobody: ask for it as the sign-in page
  opens, with `mediation: "conditional"` for the browser to offer passkeys in an address field's
  autofill, or without for a dialog. A challenge is good for five minutes, and once.
- **Sign in with a provider by a navigation**, not a fetch: send the browser to
  `/oidc/{provider}/authorize` with a PKCE challenge kept in the app and the page to land on; trade the
  `?code=` it lands with at `POST /oidc/session` with the verifier, then take it out of the address bar.
  One sign-in at a provider at a time in a browser: a second started in another tab takes the cookie.
  A host that renders its pages on the server links to `/oidc/{provider}/start` instead, by a full page
  load, and writes a `Landing` (above): no challenge, no verifier and no trade of its own.
- **Link an account at a provider to a user signed in** in three steps: once it has proved itself
  again, `POST /oidc/{provider}/link` with its token and a PKCE challenge kept in the app; send the
  browser to the `url` answered by a navigation; post the `?code=` it lands with to `POST /oidc/link`
  with the verifier and the same token, within the fresh proof's window (five minutes by default).
  A host that renders its pages on the server keeps its session in cookies (`SessionCookies`), or
  says who is signed in (`Landing::signed_in`), and links, from its own pages, to `/oidc/{provider}/start?intent=again` to prove the user again, then
  to `/oidc/{provider}/start?intent=link` at the other provider, within the same window.
- **Count the tries**: `GET /settings` says how many a user has. After them the right code is refused
  too, for five minutes after the last try; for codes asked for to prove the user again, the tries are
  the user's across those codes, so a new code does not bring them back.
- **Prove the user again with the token that asked**: a code or link asked for with a session's token
  is taken only with that same token (the access token renewed in the same session will do), at
  `/email-code/verify` and `/magic-link/session`; without it, it is refused as a wrong code.
- **After removing a way in that was compromised**, offer to sign the other sessions out
  (`DELETE /session` with the scope `others`): removing a way in ends no session it made.
- **A script, a service or a CI job is a client of its user's.** Make one with its public key (`jwk`)
  or with its CI's issuer and `sub`; then any OAuth library's client credentials with
  `private_key_jwt`, `aud` the issuer (not the token endpoint), or a token exchange with the job's
  token (in GitLab, `id_tokens` with `aud` the issuer), at `POST /clients/token`. Ask for a new token as
  the last runs out: there is no refresh token. A client's token is for the host's services, not the
  API's own routes.
- **A page whose host keeps the session in cookies sends no token**: it asks the API's routes from
  the host's own origin, and the browser sends the cookies. A 403 `cross_site_request` is a
  request that changes something from an origin the host did not name (`site_url`, the issuer).
  It never renews: the server does, and sets the new cookies with any answer.
- **A refusal is switched on by its `code`**, never by its `title` or `detail`.

## Writing a method

A way to sign in is a type that implements `methods::SignInMethod`, in the crate or in the host's own
code; the core and the router are not changed to add one. `tests/methods.rs` has a whole one, as short as a method
can be. A method gives:

- **its name** (`name`): what a session's steps, the audit log and `GET /settings` call it. Two methods
  of one name are refused when the service is made.
- **its `amr` value** (`amr`): what a token's `amr` says of it, a value of RFC 8176's registry.
- **its routes** (`routes`, with the `axum` feature): pairs of a path and a handler, under a prefix of
  its own. Each must be in `openapi.json`, or `tests/openapi.rs` fails.
- **its proof**: a type of its own that implements `methods::Proof`: whose it is, and `redeem`, the one
  store call that uses it up and makes what the core grants (`store::Grant`: a session, a ticket for
  the second step, a step of a session that exists), which the method's store passes on as it is given.
  Only the method's own routes can make one, so no other method's proof is taken for it. A proof that
  is two factors by itself says so (`Proof::factor`).
- **its records**: a store trait of its own, beside the method (`email_code::store::EmailCodeStore`),
  which a backend implements, on tables of its own; what runs out it deletes itself
  (`SignInMethod::delete_expired`, a batch at a time with `core::expiry::in_batches`). What the trait
  must do in one step (what is used once, what is counted) it states as its part of the store suite
  (`email_code::store::testing::suite`, "Writing a store"), which every backend's store then passes.
- **its tables**: a `store::Migrations` of its own per backend, the numbered steps that make them,
  which the host passes to `migrate` (below).
- **its settings** (`settings`): what a client may read of it, the same for everyone.
- **its kind of way in**, if it adds one (a passkey, an account at a provider): identities of the kind of
  its name, which it finds with `Identities::user_by_identity` and adds while signed in with
  `Core::add_identity` (a fresh proof is asked first), or `Core::add_identity_with` when its store keeps a
  record of its own with the way in, added in the same step (a passkey's credential). The core does not know the kind. A method that
  vouches for an address (a provider) signs in with `Core::sign_in_vouched` and a `Vouched` (the account,
  the address, whether the provider verified it, and the step's `amr` if not the method's), never by
  matching addresses itself; with `Core::sign_in_vouched_with` when its store uses a proof of its own up
  in the same step as the linking (a provider's code). A method may not
  be named `email`, the address's kind.

A handler checks what was sent and hands the proof, or the refusal, to `Core::sign_in`, with the
request's bearer token if it has one. That is the only way to a session, and to a step of one: the ban
check, the second step, the claims hook, the tokens and the audit entry are the core's, once, for
every method. What a method must hold to is under "What it holds to": one refusal for every
cause, the store deciding what is used once, and no answer that depends on whether an address has a
user. The rules of that last are written once, in the documentation of `methods` ("What no method
tells"), and `tests/leaks.rs` holds every route to them: a method supplies its part of the harness
(`common::leaks::Part`: a probe of each route and the rule it is held to, and what it keeps in each
situation of the address), and a route without a probe fails it. `tests/methods.rs` shows one for a
method of the host's own.

## Writing a store

A store is a type that implements the core's traits (`store::Users`, `Identities`, `Sessions`,
`AuditLog`, `Expiry`: together `store::Store`) and the store trait of each method the host names. The
crate's security rests on what a store does in one step, and a store that gets one subtly wrong still
signs users in. So **a store must pass the suite**, the crate's own and one a host writes: it is
written against the traits, with no database, behind the `testing` feature.

- `store::testing::suite(store)`: the core's part. One user to an address and one owner to a way in,
  whoever asks first; an address's interval claimed once; never a user's last way in removed; an
  account linked once, and what an unconfirmed address's confirmation removes; a session, a ticket and
  the steps of a session made as granted, or nothing; the rules of refresh token rotation (requests
  racing, the answer lost, reuse detected and the session ended with its tokens); a session past a
  limit of its age ended at its renewal; a sign-in past the limit of sessions making room, and never
  passing it at once; a ban ending the user's sessions, with none made behind it; the first admin
  made once, and the last never removed by a step asked to keep one, of two at once neither; a
  sign-out's scopes;
  every session that ended, however it ended, kept to be told of and claimed by one server at a time;
  and `delete_expired`, which deletes what has run out, a batch at a time, and nothing a session needs.
- `methods::<name>::store::testing::suite(store)`: each method's part, beside its store trait. An
  e-mailed code, a link's token, a link's code, a provider's state and code, a link's start, a
  passkey's challenge, an authenticator's code, a recovery code, a client's assertion and a ticket are each used once, by
  one of the requests that come with it at once, in the step that makes the session; a step that makes
  nothing uses nothing up; tries made at once are each counted; a new code or link replaces the one
  before; a proof of one kind is never taken for another's; and what has run out is deleted at its
  time, not before.

A check fails by panicking, as a test does, and says what the store got wrong. What is done at once is
done by `store::testing::TASKS` tasks: run the suite on a runtime with more than one thread, with a
pool wide enough for them to meet in the store. Give it a store of its own, because it deletes what
has run out, whoever made it:

```toml
[dev-dependencies]
aeacus = { version = "...", features = ["testing"] }
```

```rust
#[tokio::test(flavor = "multi_thread")]
async fn my_store_passes_the_suite() {
    let store = Arc::new(MyStore::new(/* a database of the test's own */));
    aeacus::store::testing::suite(store.clone()).await;
    aeacus::methods::email_code::store::testing::suite(store.clone()).await;
    aeacus::methods::magic_link::store::testing::suite(store).await;
}
```

`tests/store.rs` runs it on `PgStore`, a part to a database, and on a store with a deliberate fault
(a code deleted is put back, so it can be used twice), which the suite must fail. A method added to the
crate brings its part; a backend added passes them all.

## Trying it by hand

`demo/` is a host to try the ways to sign in by hand, on this machine only: a Leptos site rendered
by an axum server that also serves the API under `/auth/v1` (one origin, `http://localhost:3000`),
and a desktop app (Tauri 2, `demo/src-tauri/`) that opens the same pages. The pages are HTML forms
posted to the server, which calls the API and keeps the session in `HttpOnly` cookies, the crate's
(`cookies::SessionCookies`: its layer is in front of the pages, renews the session, hands a server
function its access token and holds a form's `POST` to the site's own origin; the API under
`/auth/v1` takes the cookies too; signing out is `SessionCookies::sign_out`). But for a
passkey's prompt, the pages work without JavaScript, and hydrated (wasm) they submit without a reload.
The signing key is made at each start, so an access token of an earlier run is refused.

```sh
cargo xtask init                # demo/.env from demo/.env.example: the values it has are kept, what only it has goes last
cargo xtask dev                 # PostgreSQL, Mailpit (http://localhost:58025), then the site, rebuilt on change, until Ctrl-C
cargo run -p aeacus-demo-app    # the app, in another terminal, once the site is up
cargo xtask dev --stop          # done: the services and their data removed
```

`cargo xtask dev` is `docker compose up -d --wait` and `cargo leptos watch` in `demo/` (`cargo install
cargo-leptos`, `rustup target add wasm32-unknown-unknown`), after `init` if there is no `demo/.env`,
which is local and ignored by git; `--stop` is `docker compose down -v`.

Sign in with any made-up address (`demo@example.test`): the code or the link is in Mailpit. A link
is traded where it was asked for, with the PKCE verifier kept in that browser's cookie; in the app,
paste the link into the magic link page rather than opening it from Mailpit in a browser.

The second step is offered: on the authenticator app page, signed in, prove yourself again with a
code e-mailed to you (asked for and sent with your access token, so it comes at once, even just after
signing up; past the hour's e-mails the page says how long to wait), turn it on, scan the QR code (drawn as SVG in the
server) or type the secret into an authenticator app, and type its first code: the recovery codes
are shown once. Signing in then asks for a code or a recovery code after the e-mail. The page also
makes new recovery codes and turns it off. Its secrets are encrypted under a key made at the first
start and kept in `demo/target/totp.key`, so an app's entry outlives a restart.

Passkeys are on, with the site's id `localhost` and the origin `http://localhost:3000` (WebAuthn Level
3 section 4 allows `http` for the host `localhost`): open the site as `localhost`, not `127.0.0.1`. On
the passkeys page, signed in, prove yourself again with an e-mailed code, name the passkey and add it:
the browser's prompt makes it on the device (Touch ID or iCloud Keychain on macOS, or a phone). Sign
out, then "Sign in with a passkey" on the e-mailed code page: no address is asked, and the token has
`amr` `pop` and `acr`. The passkeys page also names one again and removes one (after a fresh proof,
never your last way in). The prompt is asked by the hydrated wasm, through `web-sys` and
`PublicKeyCredential.parseCreationOptionsFromJSON`, `parseRequestOptionsFromJSON` and `toJSON`
(Chrome 129, Firefox 119, Safari 18.4); the options come from, and the device's answer goes to, the
demo's server functions, which call the API with the session's cookies. Without JavaScript the page
says passkeys need it, and the rest works. The desktop app offers none: on macOS a passkey needs a
real domain and the app's associated domains, so its web view refuses and the page says so.

A provider (Google, GitLab, GitHub) is on when `demo/.env` has its `_CLIENT_ID` and `_CLIENT_SECRET`
(`GOOGLE_`, `GITLAB_`, `GITHUB_`), of an OAuth client of your own with the redirect URI
`http://localhost:3000/auth/v1/oidc/{google|gitlab|github}/callback` (`demo/.env.example` says where
each is made); no client's secret is in the repository. The providers page is links to
`/auth/v1/oidc/{provider}/start` and nothing else, plain, with `?intent=again` to prove the user
again and with `?intent=link` to link the account: the server's `Landing` (`demo/src/server.rs`)
keeps the session in those cookies, or shows the refusal on the page. GitHub issues no ID token, so
the demo names `Provider::weak_proof_again` for it. An account whose address no user has signs one up. The flow's cookies are
`Secure`: a browser must take those on `http://localhost` (Chrome and Firefox do), and Google refuses
to sign in inside an embedded web view, so not in the desktop app.

## Working on it

The toolchain is pinned (`rust-toolchain.toml`) and the lockfile committed. `cargo xtask doctor` checks
the tools below are installed and the git hooks too (`prek install`: fmt and lint on commit, the
message a conventional commit, deny on a commit that changes the dependencies, test on push). A change passes all of these:

```sh
cargo fmt --all --check
cargo lint                  # clippy, all targets and features, warnings denied
cargo test --all-features
cargo deny check            # advisories, licences, sources (deny.toml); `cargo install cargo-deny`
cargo cov                   # the tests under cargo-llvm-cov, failing under 85 % of lines
```

`unsafe` is forbidden, and `unwrap`, `expect` and `panic!` are denied outside tests (the crate's lints,
`Cargo.toml` and `clippy.toml`).

The API's tests are its contract, with `openapi.json`, and they run against a real database of each
backend. A file of `tests/each/` is the tests of one part of the API; its root in `tests/` loads it as
two modules, `sqlite` and `postgres`, so each test runs once on each backend (`sqlite::a_link_is_...`,
`postgres::a_link_is_...`) and must pass on both with one set of assertions. A test reads what the
store keeps through `common::Db`, never in a backend's own SQL.

- **SQLite, always.** A database file of the run's own among the system's temporary files, deleted by
  a run an hour later. No server and no variable: `cargo test --features sqlite,axum` runs the API's
  tests with nothing else installed.
- **PostgreSQL, when `AUTH_TEST_DATABASE_URL` names a server.** They make a database of their own on
  it, as a superuser, `migrate` the `auth` schema in it and drop it at the next run. Without the
  variable the `postgres` copies pass without running, and nothing covers the PostgreSQL store.

`tests/migrations.rs` and the store suite (`tests/store.rs`) make more databases, one to a test, on
each backend. The pre-push hook runs `cargo test --all-features`: with the variable set, that is every
test on both backends, and there is no other pipeline.

```sh
export AUTH_TEST_DATABASE_URL="postgresql://postgres:$POSTGRES_PASSWORD@127.0.0.1:5432/postgres"
```
