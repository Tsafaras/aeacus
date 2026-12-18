//! A sign-in server as a library: users who sign up by e-mail or are made by an admin, who sign in by
//! e-mail (a code typed into the app, a link opened and its code traded for a session with PKCE, or
//! both), sessions renewed with rotating refresh tokens, ES256 access tokens whose claims a hook of the
//! host application completes.
//! Its tables are in PostgreSQL's `auth` schema, or in a SQLite file, named `auth_`.
//!
//! Three parts. The core ([`core`]) is [`AuthService`] and everything every way to sign in shares,
//! framework-free, given everything outside it as a trait: the store ([`store`]), and the clock, the
//! signing keys, the claims hook and the background ([`core::ports`]). Sign-in methods ([`methods`]) are
//! units a host builds, each with its store trait, its settings, its e-mail and its routes, and names
//! to the service; the core makes every session ([`core::service::Core::sign_in`]). Optional features
//! add what a server is made of: `postgres` (the store, the schema it works on, the hook as a function),
//! `sqlite` (the store on a file, with no server),
//! `smtp` (the mailer), `logout` (telling a back end over HTTPS that a session ended) and `axum` (the
//! HTTP API as a `Router`, and a session kept in cookies: [`cookies`]); `tokio` adds the glue for a host on tokio (`runtime`), and `testing` the
//! suite every store must pass ([`store::testing`]) and a session in one call for a host's tests
//! (`testing::sign_in`).
//!
//! Tokens, codes, links and keys are [`Secret`]s: they have no `Display`, and their `Debug` says
//! nothing, so they reach no log line or span.

// The reference is built from the doc comments (`cargo doc`): a public item without one is refused.
#![deny(missing_docs)]
// A link between items that leads nowhere fails `cargo doc`, and so `cargo xtask docs`.
#![deny(rustdoc::broken_intra_doc_links)]

#[cfg(any(feature = "oidc", feature = "clients", feature = "logout"))]
mod calls;
#[cfg(feature = "axum")]
pub mod cookies;
pub mod core;
#[cfg(feature = "axum")]
pub mod http;
#[cfg(feature = "logout")]
pub mod logout;
pub mod methods;
#[cfg(feature = "tokio")]
pub mod runtime;
#[cfg(feature = "smtp")]
pub mod smtp;
// The calls out of the process are tested by the spans they make.
#[cfg(all(
    test,
    any(feature = "smtp", feature = "oidc", feature = "clients", feature = "logout")
))]
#[path = "tests/spans.rs"]
mod spans;
pub mod store;
#[cfg(feature = "testing")]
pub mod testing;

pub use crate::core::config::AuthConfig;
pub use crate::core::error::AuthError;
pub use crate::core::keys::JwkKeys;
pub use crate::core::secret::Secret;
pub use crate::core::service::AuthService;
#[cfg(feature = "clients")]
pub use crate::methods::clients::{ClientSettings, Clients};
pub use crate::methods::email_code::{EmailCode, EmailCodeSettings};
pub use crate::methods::magic_link::{MagicLink, MagicLinkSettings};
#[cfg(feature = "oidc")]
pub use crate::methods::oidc::{Oidc, OidcSettings, Provider};
#[cfg(feature = "passkeys")]
pub use crate::methods::passkeys::{PasskeySettings, Passkeys};
#[cfg(feature = "totp")]
pub use crate::methods::totp::{Totp, TotpKeys, TotpSettings};
pub use crate::methods::{Proof, SecondStep, SignInMethod};
