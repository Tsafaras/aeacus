//! A sign-in server as a library: logins made by an admin, who sign in by e-mail (a code typed into
//! the app, or a link opened and its code traded for a session with PKCE), sessions renewed with
//! rotating refresh tokens, ES256 access tokens whose claims a hook of the host application completes.
//! Its tables are in the `auth` schema.
//!
//! Three parts. The core ([`core`]) is [`AuthService`] and everything every way to sign in shares,
//! framework-free, given everything outside it as a trait: the store ([`store`]), and the mailer, the
//! clock, the signing keys and the claims hook ([`core::ports`]). Sign-in methods ([`methods`]) are
//! modules behind one interface ([`methods::SignInMethod`]), each with a store trait for what only it
//! keeps. Optional features add what a server is made of: `postgres` (the store, the schema it works
//! on, the hook as a function), `smtp` (the mailer) and `axum` (the HTTP API as a `Router`). E-mail
//! templates ([`core::template`]) are the core's, for any mailer to render.
//!
//! Tokens, codes, links and keys are [`Secret`]s: they have no `Display`, and their `Debug` says
//! nothing, so they reach no log line or span.

pub mod core;
#[cfg(feature = "axum")]
pub mod http;
pub mod methods;
#[cfg(feature = "smtp")]
pub mod smtp;
pub mod store;

pub use crate::core::config::{AuthConfig, EmailSignIn};
pub use crate::core::error::AuthError;
pub use crate::core::keys::JwkKeys;
pub use crate::core::secret::Secret;
pub use crate::core::service::AuthService;
