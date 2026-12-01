//! A sign-in server as a library: logins made by an admin, who sign in by e-mail (a code typed into
//! the app, or a link opened and its code traded for a session with PKCE), sessions renewed with
//! rotating refresh tokens, ES256 access tokens whose claims a hook of the host application completes.
//! Its tables are in the `auth` schema.
//!
//! The core is [`AuthService`], framework-free, given everything outside it as a trait
//! ([`ports`]): the store, the mailer, the clock, the signing keys, the claims hook. Sign-in
//! methods are modules behind one interface ([`methods::SignInMethod`]). Optional features add
//! what a server is made of: `postgres` (the store, the schema it works on, the hook as a function),
//! `smtp` (the mailer) and `axum` (the HTTP API as a `Router`). E-mail templates ([`template`]) are
//! the core's, for any mailer to render.
//!
//! Tokens, codes, links and keys are [`Secret`]s: they have no `Display`, and their `Debug` says
//! nothing, so they reach no log line or span.

pub mod audit;
pub mod config;
pub mod error;
pub mod expiry;
#[cfg(feature = "axum")]
pub mod http;
pub mod keys;
pub mod methods;
pub mod model;
pub mod ports;
#[cfg(feature = "postgres")]
pub mod postgres;
pub mod rate;
pub mod redirect;
pub mod secret;
pub mod service;
#[cfg(feature = "smtp")]
pub mod smtp;
pub mod template;

pub use config::{AuthConfig, EmailSignIn};
pub use error::AuthError;
pub use keys::JwkKeys;
pub use secret::Secret;
pub use service::AuthService;
