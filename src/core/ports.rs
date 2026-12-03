//! Everything outside the service but the store ([`crate::store`]), each behind a trait: how e-mail
//! leaves, what time it is, who signs tokens, and who may add to a token's claims.

use std::pin::Pin;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::core::error::AuthError;
use crate::core::model::Json;
use crate::core::secret::Secret;

pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

/// The system's clock, to the microsecond: what PostgreSQL keeps, so a time answered is the time stored.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        let now = Utc::now();
        DateTime::from_timestamp_micros(now.timestamp_micros()).unwrap_or(now)
    }
}

/// Work that goes on after the request that asked for it was answered.
pub type Work = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Where such work runs: the host's runtime, since the library starts no task of its own.
pub trait Background: Send + Sync {
    /// Takes the work, to run it to its end; never waits for it.
    fn run(&self, work: Work);
}

/// A token whose signature held.
#[derive(Debug, Clone)]
pub struct VerifiedToken {
    pub claims: Json,
    /// Signed with the shared secret (HS256), which only an admin key is.
    pub symmetric: bool,
}

/// The signing keys: access tokens are signed asymmetrically, and the public halves published.
pub trait Keys: Send + Sync {
    fn sign(&self, claims: &Json) -> Result<Secret<String>, AuthError>;
    /// Checks a token's signature only (not its `exp`). The error says what was wrong, in words that hold
    /// nothing of the token.
    fn verify(&self, token: &Secret<String>) -> Result<VerifiedToken, String>;
    /// The JWKS document.
    fn jwks(&self) -> serde_json::Value;
}

/// What the claims hook is told (a custom access token hook).
#[derive(Debug, Clone)]
pub struct HookInput {
    pub user_id: Uuid,
    pub claims: Json,
    pub authentication_method: String,
    /// The role the session's client named, if it named one: the hook's to accept, with the account it
    /// stands for, or to refuse.
    pub account_role: Option<String>,
    pub at: DateTime<Utc>,
}

/// The host application's say over a token's claims, each time one is issued.
#[async_trait]
pub trait ClaimsHook: Send + Sync {
    /// The claims to sign, or a refusal, which is passed on to the client.
    async fn customize(&self, input: HookInput) -> Result<Json, AuthError>;
}

/// No hook: the claims as they are.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoHook;

#[async_trait]
impl ClaimsHook for NoHook {
    async fn customize(&self, input: HookInput) -> Result<Json, AuthError> {
        Ok(input.claims)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmailKind {
    /// A link that signs in.
    MagicLink,
    /// A link that confirms the address, and signs in.
    Confirmation,
    /// A code to type, and no link.
    Code,
}

/// An e-mail to sign in with: a link, or a code to type. Its link, code and hash are secrets. An
/// e-mail with a code has no link and no hash: both are empty.
#[derive(Debug, Clone)]
pub struct SignInEmail {
    pub kind: EmailKind,
    pub to: String,
    pub link: Secret<String>,
    pub otp: Secret<String>,
    pub token_hash: Secret<String>,
    pub site_url: String,
    pub redirect_to: String,
    /// How long the link or the code is good for.
    pub lifetime: Duration,
}

#[async_trait]
pub trait Mailer: Send + Sync {
    /// Sends it, or says why not (in words that hold nothing of the e-mail).
    async fn send(&self, email: SignInEmail) -> Result<(), String>;
}
