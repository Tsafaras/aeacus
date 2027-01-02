//! A sign-in library for Rust servers: strong ways to sign in, sessions and an HTTP API, on the host's own
//! database. The [book](https://tsafaras.github.io/aeacus/) is the specification of what it does;
//! [Getting started](https://tsafaras.github.io/aeacus/getting-started.html) has a whole server.
//!
//! - [`core`]: [`AuthService`], and what every way to sign in shares. It depends on no framework, and is
//!   given everything outside it as a trait ([`core::ports`]).
//! - [`methods`]: the ways to sign in, each a unit with its settings, its routes and its store trait.
//! - [`store`]: what a database must do, and the two there are, behind the `postgres` and `sqlite` features.
//! - [`http`]: the API as an axum `Router`; [`cookies`]: a session kept in the browser's cookies. Both are
//!   behind `axum`.
//!
//! Each other feature adds one piece: `totp`, `passkeys`, `oidc`, `clients`, `smtp`, `logout`, `tokio` and,
//! for tests alone, `testing`.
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
pub mod settings;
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

pub use crate::core::config::{AuthConfig, SignUp};
pub use crate::core::emails::Emails;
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
pub use crate::settings::Settings;
