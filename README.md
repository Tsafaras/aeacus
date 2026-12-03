# aeacus

A sign-in server as a library, with its HTTP API and its tables in
the `auth` schema: logins made by an admin, who sign in by e-mail (a code sent to the login's confirmed
address and typed into the app, or a link sent there, opened, and its code traded for a session with
PKCE: the settings say which), sessions renewed with refresh tokens used once, ES256 access tokens whose
claims a hook of the host application completes. Nothing in it is a host's own: names, URLs, templates and the hook are
configuration.

## Shape

```
core                              framework-free: what every way to sign in shares
 ├─ AuthService (service.rs)      every use case of the API
 │   └─ Core                      the one way to a session: banned check, claims hook, audit;
 │                                a second factor (TOTP) is planned here
 ├─ expiry                        what has run out, and when it is deleted: the rules
 ├─ audit                         what an audit entry is, and what it may hold
 └─ ports                         everything outside but the store, each a trait
     ├─ Mailer                    an e-mail with a code, or with a link             smtp::SmtpMailer
     ├─ Clock                     the time                                          core::ports::SystemClock
     ├─ Keys                      signs tokens, verifies them, publishes the JWKS   core::keys::JwkKeys
     ├─ Background                runs what a request leaves to do once answered    the host's runtime
     └─ ClaimsHook                the host's say over a token's claims              store::postgres::PgFunctionHook, core::ports::NoHook
methods::SignInMethod             how to sign in, each a module with a store trait for what only it keeps
 ├─ email_code                    a code e-mailed and typed                         email_code::store::EmailCodeStore
 ├─ magic_link                    a link e-mailed and opened, its code traded       magic_link::store::MagicLinkStore
 └─ passkey, OAuth/OIDC, API key  planned
store                             the core's store traits: Logins, Sessions, AuditLog, Expiry (together: Store)
 ├─ postgres::PgStore             all of them, and each method's, a file to each
 └─ SQLite                        planned
http::router                      the API (routes shared by the methods)
smtp::SmtpMailer                  the mailer
```

The core has no feature; it has the e-mail templates (`core::template::EmailTemplate`: a subject and the
template's text, checked when made, rendered by any `Mailer`). What a server is made of is optional:

| Feature | Adds |
|---|---|
| `postgres` | `store::postgres`: `PgStore` on the `auth` schema's tables; `migrate`, which makes the schema (`schema/schema.sql`) where there is none; `PgFunctionHook` |
| `smtp` | `SmtpMailer`: each e-mail its `core::template::EmailTemplate`, rendered, sent as HTML |
| `axum` | `http::router`: the API as an axum `Router`, to serve or to nest |

```rust
use aeacus::core::ports::{EmailKind, SystemClock};
use aeacus::core::template::EmailTemplate;
use aeacus::smtp::SmtpMailer;
use aeacus::store::postgres::{self, PgFunctionHook, PgStore};
use aeacus::{AuthConfig, AuthService, EmailSignIn, JwkKeys};

let code = EmailTemplate::new("Your code", &std::fs::read_to_string("code.html")?)?;
let mut config = AuthConfig::new("https://example.com/auth/v1", "https://example.com");
config.email_sign_in = EmailSignIn::Code; // or Link, with templates for MagicLink and Confirmation
let pool = postgres::connect(&database_url, 10).await?;
postgres::migrate(&pool).await?;
let service = AuthService::new(
    config,
    Arc::new(PgStore::new(pool.clone())),
    Arc::new(SmtpMailer::new("smtp://mail:25", "App <app@example.com>", HashMap::from([(EmailKind::Code, code)]))?),
    Arc::new(SystemClock),
    Arc::new(JwkKeys::from_json(&jwks, Some(&admin_secret))?),
    Arc::new(PgFunctionHook::new(pool, "public.access_token_hook")?),
    Arc::new(tasks), // a `core::ports::Background`: `fn run(&self, work: Work) { tokio::spawn(work); }`
)?;
let app = Router::new().nest("/auth/v1", aeacus::http::router(Arc::new(service)));
```

## The API

`POST /otp`, `GET /verify`, `POST /verify`, `POST /token?grant_type=pkce|refresh_token|password`, `PUT /user`,
`POST /logout`, `POST /resend`, `GET /health`, `GET /settings`, `GET /.well-known/jwks.json`, and for an admin
key `POST` and `GET /admin/users`, `GET`, `PUT` and `DELETE /admin/users/{id}`, `POST /admin/generate_link`.
`contracts/auth` in the host application's repository is the suite that holds its statuses, error codes, messages, headers
and bodies. Every other route is a 404: there is no sign-up, password, anonymous or phone sign-in, OAuth,
MFA or SSO.

## What it holds to

- **No password, no sign-up, no anonymous login.** There is no setting for any. A password grant gets
  `invalid_credentials`, the same for a login's address and for one nobody has (the hook is not asked);
  a password given to the admin API is thrown away.
- **Asking for an e-mail tells nothing about the address.** `POST /otp` and `POST /resend` refuse a
  malformed request (400: what the request is, not whose address it names) and give every other the
  same 200, to the byte: whether the address has a login, whether it is confirmed or banned, whether
  it asked too soon, whether the hour's allowance is spent, whether the mail server answered. The body
  is the settings', the same for everyone (below). **Nor does the time it takes**: the answer is made
  before the address is looked at. The two calls are not `async`; they hand the rest (finding the
  login, the limits, the code saved, the e-mail, the audit entry) to `core::ports::Background`, which the
  host runs on its runtime, since the library starts no task. So no address answers slower than
  another by a query, a write or an SMTP exchange. The limits hold all the same, silently, and the
  audit log records what truly became of each request: that is where to look when someone says no
  e-mail came. A send that fails is logged as an error too. The hour's allowance is never an answer
  either: it is consulted only when an e-mail would be sent, so a refusal would say the address has a
  login.
- **Asymmetric tokens only.** Access tokens are signed with ES256. A shared secret only verifies an admin
  key, and a token signed with it is nobody's login; the algorithm is the key's, never the token's to choose.
- **Single use, decided by the database.** A link's token, a code and a refresh token are each used up by
  the statement that deletes or locks their row: of two requests at once, one wins. A token is signed
  before its link or code is used up and thrown away if that fails, so a hook's refusal uses nothing up.
- **Refresh token reuse is detected.** A used token still renews as an answer lost (it is
  the parent of the current one) or within the reuse interval; otherwise every refresh token of the session
  is revoked.
- **A login's account is the hook's to name.** The hook may add claims and change the login's own; it may
  not change `sub`, `iss`, `exp`, `iat` or `session_id`.
- **What has run out is deleted, and nothing a session needs.** `AuthService::delete_expired` applies
  the rules of `core/expiry.rs`, a batch at a time; a host calls it on a schedule (the library starts no task).
  A revoked refresh token is kept a year by default, because detecting reuse needs its row: for that
  long, a revoked token sent again revokes the session's others, and the client of a stolen session may
  come back only after months away. Once deleted it is a token nobody knows, which gets no session either.
  A token that is not revoked is never deleted, and a session goes only when it has no refresh token left.
- **An e-mailed code is six digits made safe by everything around it** (`methods/email_code/`): it
  comes from the operating system's generator, every code as likely as any; only its hash is stored; it
  is good once, for `email_code_lifetime` (ten minutes); a new code replaces the one before; it allows
  `email_code_attempts` tries (five), each counted by the database before the code is compared, so tries
  made at once are each counted, and after them the right code is refused too; the comparison takes the
  same time whatever the code; and every refusal is the same `otp_expired`, to the byte, whether the
  address has no login, no code is waiting, or the code is wrong, expired, used or dead. A banned login
  is told so only for the right code. A dead code is not told apart either: to say so without saying
  the address has a login, an address without one would have to die of the same tries, which means
  keeping tries for every address anyone types. A client is told the tries a code allows when it asks
  for one, and counts. The hash of a code is no link token: it can't be posted to
  `/verify` as a `token_hash`, where tries are not counted.
  **The odds**: a code is guessed in its five tries one time in 200 000. A new code can be asked for an
  address once in `email_interval` (a minute), so whoever keeps asking and guessing gets five tries a
  minute: 0.03 % an hour, 0.7 % in a day of it, each minute an e-mail in the login's inbox; all addresses
  together are held to `emails_per_hour` e-mails, which at 30 is 150 tries an hour.
- **A link's token is 224 random bits**, from the same generator: nothing of it follows from the address
  or from the six digits a template may show beside the link, which open nothing.
- **E-mail is limited**: one e-mail to an address in an interval, and so many an hour in all. Past
  either, nothing is sent and nothing is said.
- **Links land only where allowed**: on the site, or a page of the allow list.
- **Nothing secret is logged.** Tokens, codes, links, hashes and keys are `Secret`s, which print as
  `[redacted]`; spans record ids and outcomes. `tests/logs.rs` listens to a whole run and looks for them.
- **An unsafe configuration is refused** (`AuthConfig::validate`, `JwkKeys::from_json`): no ES256 signing
  key, a short shared secret, an issuer over plain HTTP that isn't local, lifetimes out of range.

## The audit log

An entry in `auth.audit_log_entries` for each event below: `created_at` is its time, `payload` its JSON
(`action`, `login_id`, `reason` and the details named here), `ip_address` the client's address or empty.
They answer whether someone tried to get in, and why someone who should get in can't.

| `action` | Written when | `reason`, details |
|---|---|---|
| `sign_in_requested` | a sign-in or confirmation e-mail was sent | `method`; `sent: confirmation` for a confirmation |
| `sign_in_request_refused` | one was asked for and not sent (the answer was the same) | `no_login`, `not_confirmed`, `too_soon` (the address's interval), `hourly_limit`, `send_failed`, `nothing_to_confirm` |
| `link_opened` | an e-mailed link was opened, and landed with its code | |
| `signed_in` | a session was made | `session_id`, `method`; `account_role` if one was named |
| `sign_in_refused` | a link, a code or a password got no session | a code: `wrong_code`, `too_many_attempts`, `no_code` (none waiting, or used), `no_login`, `expired`, `banned`, `codes_off`; a link: `unknown_or_used`, `expired`, `banned`, `link_token_posted`, `no_flow`, `link_not_opened`, `flow_expired`, `wrong_verifier`, `links_off`; `password`; or the error code answered |
| `token_refreshed` | a session was renewed | `session_id`; `account_role` if one was named |
| `token_refresh_refused` | a refresh token got no session | `banned`, or the error code answered |
| `refresh_token_reuse_detected` | a used refresh token was sent again, and the session's were revoked | `session_id` |
| `user_metadata_changed` | a login saved metadata | `keys`: the names of the keys, not their values |
| `signed_out` | | `session_id`, `scope` |
| `admin_refused` | the admin API was called without an admin key | the error code; the login, if the bearer was a login's token |
| `login_created`, `login_changed`, `login_deleted`, `link_generated` | an admin did so | `by: admin`; `changed`: what, by name |

- **Nothing secret is in an entry**: no token, code, link, hash or e-mail text, and no metadata value.
- **An e-mail address only for want of an id.** An entry about a login names it by `login_id`. Only where
  no login has the address someone typed is the address itself kept, as `email`: without it, "nothing
  arrives" and "someone is trying addresses" could not be told from the log.
- **A link or token nobody knows names nobody**: it is recorded, with no login.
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

- One way to sign in by e-mail is on (`AuthConfig::email_sign_in`), and `POST /otp` sends its e-mail: a
  code, or a link. Its 200, and `POST /resend`'s, says what the settings say of any such e-mail, in
  seconds: `{"lifetime", "max_attempts", "interval"}` for a code (how long it is good for, the tries it
  allows, the wait before another to the same address), `{"lifetime", "interval"}` for a link. A client
  shows and counts by these; none of it is about the address.
  - **By code**: the e-mail has the code and no link. `POST /verify` with `{"type": "email", "email",
    "token"}` answers a session. A PKCE
    challenge and a `redirect_to` on `POST /otp` are accepted and not used: the code is typed into the
    app that asked, and nothing is handed over from a browser. `POST /resend` e-mails a code too, which
    confirms the address when verified with `"type": "signup"`. `GET /verify` opens no link: every one
    lands refused (`otp_disabled`).
  - **By link**: `GET /verify` opens the link; a code posted to `/verify` is refused (422 `otp_disabled`).
  - Either way `POST /verify` with `{"type": "magiclink", "token_hash"}` takes the token of an admin's
    generated link, never the token of a PKCE link (which would give a session without the verifier).
- A session may be for a role, which its client names as `account_role` where the session is made (`POST
  /verify`, `POST /token?grant_type=pkce`) or renewed (`grant_type=refresh_token`: the session's from then
  on). It is a short plain word (lower-case letters, digits, `_`), kept with the session and told to the
  hook at every token of it; what roles there are is the hook's to say. A link opened in a browser names
  none.
- A refusal is `{"code": <status>, "error_code", "msg"}`, its code in the `x-auth-error-code` header too;
  the hook's refusal keeps the hook's status and words, under `hook_refused`.
- PKCE with `S256` only (`plain` is refused). A link's code trades for a session only once its link was opened.
- A password is never stored or checked: `grant_type=password` answers `invalid_credentials`, whatever
  the password and the address.
- `POST /admin/generate_link` makes `magiclink` links only, and no login for an address without one (404).
- The admin API changes no login's e-mail, phone or password; `PUT /user` changes user metadata only.
- Refresh tokens are the twelve-character ones kept in `auth.refresh_tokens`; any other kind is refused.
- A link's token or a code is saved before its e-mail is sent: if sending fails, the address waits out
  its interval.
- A host that stops should let `Background`'s work end first, or an e-mail it answered for is lost.
- No user agent or address is kept on a session.
- Templates use `{{ .ConfirmationURL }}`, `.Token`, `.TokenHash`, `.Email`, `.SiteURL`, `.RedirectTo` and
  `.LifetimeMinutes` (in a code's e-mail `.Token` is the code, and the link's three are empty;
  `.LifetimeMinutes` is how long the code or the link is good for by the settings, in whole minutes,
  rounded down);
  any other template action is an error when the template is made (`EmailTemplate::new`), not a sent
  e-mail. The host gives a template's text, not a URL.

## Working on it

The toolchain is pinned (`rust-toolchain.toml`) and the lockfile committed. `cargo xtask doctor` checks
the tools below are installed and the git hooks too (`prek install`: fmt and lint on commit, the
message a conventional commit, test and deny on push). A change passes all of these:

```sh
cargo fmt --all --check
cargo lint                  # clippy, all targets and features, warnings denied
cargo test --all-features
cargo deny check            # advisories, licences, sources (deny.toml); `cargo install cargo-deny`
cargo cov                   # the tests under cargo-llvm-cov, failing under 85 % of lines
```

`unsafe` is forbidden, and `unwrap`, `expect` and `panic!` are denied outside tests (the crate's lints,
`Cargo.toml` and `clippy.toml`).

The API's tests (`tests/`) run against a real PostgreSQL: they make a database of their own on the server
`AUTH_TEST_DATABASE_URL` names, as a superuser, make the `auth` schema in it and drop it at the next run.
Without the variable they pass without running, and the coverage is far under its floor:

```sh
export AUTH_TEST_DATABASE_URL="postgresql://postgres:$POSTGRES_PASSWORD@127.0.0.1:5432/postgres"
```
