//! Everything outside the service but the store ([`crate::store`]), each behind a trait: how e-mail
//! leaves, what time it is, who signs tokens, who may add to a token's claims, and who is invited.

use std::pin::Pin;

use async_trait::async_trait;
use jiff::Timestamp;
use uuid::Uuid;

use crate::core::error::{AuthError, StoreError};
use crate::core::model::Json;
use crate::core::secret::Secret;

/// What time it is. A test's clock is moved by hand.
pub trait Clock: Send + Sync {
    /// The time now.
    fn now(&self) -> Timestamp;
}

/// The system's clock, to the microsecond: what PostgreSQL keeps, so a time answered is the time stored.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        let now = Timestamp::now();
        Timestamp::from_microsecond(now.as_microsecond()).unwrap_or(now)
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
    /// The token's claims, as its payload had them.
    pub claims: Json,
    /// An admin key: typed as one, and signed by a key of the host's own.
    pub admin: bool,
}

/// The signing keys: access tokens are signed asymmetrically, and the public halves published.
pub trait Keys: Send + Sync {
    /// An access token of these claims, its header typed `at+jwt` (RFC 9068 section 2.1).
    fn sign(&self, claims: &Json) -> Result<Secret<String>, AuthError>;
    /// A logout token of these claims, its header typed `logout+jwt` (OpenID Connect Back-Channel
    /// Logout 1.0 section 2.4: "It is RECOMMENDED that Logout Tokens be explicitly typed"), signed as
    /// an access token is. Its type is what keeps it from being taken for one.
    fn sign_logout(&self, claims: &Json) -> Result<Secret<String>, AuthError>;
    /// Checks a token's signature by the algorithm of the key that made it, and, for an access token,
    /// its `typ`, that `iss` is `issuer` and that `aud` holds `audience` (RFC 9068 section 4); not its
    /// `exp`. An admin key is checked for its `typ`, its signature by a key of the host's, and that
    /// `issuer` is its sole `aud`. The error says what was wrong, in words that hold nothing of the token.
    fn verify(&self, token: &Secret<String>, issuer: &str, audience: &str) -> Result<VerifiedToken, String>;
    /// The JWKS document.
    fn jwks(&self) -> serde_json::Value;
}

/// What the claims hook is told (a custom access token hook).
#[derive(Debug, Clone)]
pub struct HookInput {
    /// The user the token is for.
    pub user_id: Uuid,
    /// The token's claims, the standard ones and the crate's: the hook may add claims and change the
    /// user's own, never `sub`, `iss`, `exp`, `iat`, `jti`, `sid`, `amr` or `auth_time`, nor add `typ`.
    pub claims: Json,
    /// The name of the method that made the session, or `token_refresh` at a renewal.
    pub authentication_method: String,
    /// The role the session's client named, if it named one: the hook's to accept, with the account it
    /// stands for, or to refuse.
    pub account_role: Option<String>,
    /// When the token is issued.
    pub at: Timestamp,
}

/// The host application's say over a token's claims, each time one is issued; and once more before a user
/// who has yet to make its second step is made or confirmed, of the token that step would end in.
#[async_trait]
pub trait ClaimsHook: Send + Sync {
    /// The claims to sign, or a refusal, which is passed on to the client under the hook's own code. With
    /// none, or one of the crate's, it is answered as `hook_refused`, but for `server_error`
    /// ([`AuthError::internal`]), by which a hook says that it failed.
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

/// The host's word on who may sign up, where sign-up is by invitation
/// ([`SignUp::Invitation`](crate::core::config::SignUp::Invitation)). The invitations are the host's: the
/// crate keeps none and sends none.
#[async_trait]
pub trait Invitations: Send + Sync {
    /// Whether this address, in lower case as the crate keeps it, may sign up. Asked each time an e-mail
    /// is asked for it or a provider vouches for it, when it finds no user, or one that signed up and was
    /// never confirmed; of any other user, never. An error is a failure to say and no refusal: it is
    /// logged, and nobody is signed up.
    async fn invited(&self, email: &str) -> Result<bool, StoreError>;
}

/// An e-mail as its method made it: the template rendered. Its body holds a code or a link, so it is
/// a secret.
#[derive(Debug, Clone)]
pub struct Email {
    /// The address it goes to.
    pub to: String,
    /// The subject line.
    pub subject: String,
    /// The HTML body.
    pub html: Secret<String>,
}

/// How e-mail leaves: the host's SMTP server, its provider's API, or a test's outbox.
#[async_trait]
pub trait Mailer: Send + Sync {
    /// Sends it, or says why not (in words that hold nothing of the e-mail).
    async fn send(&self, email: Email) -> Result<(), String>;
}

/// No mail server: each e-mail is dropped, and the log says one was, by its subject alone. For a host
/// whose ways in mail nothing (a provider, passkeys), named as the notice's mailer so that a user whose
/// ways in changed is told in the log at least. Its body is never logged, since a method's holds a
/// code or a link, nor its address, which is a person's: the audit log's entry of the change names the
/// user. Named as a method's mailer, that method's e-mails never arrive, and nothing of them is logged.
#[derive(Debug, Clone, Copy, Default)]
pub struct LogMailer;

#[async_trait]
impl Mailer for LogMailer {
    async fn send(&self, email: Email) -> Result<(), String> {
        tracing::warn!(
            subject = email.subject,
            "an e-mail was not sent: the host named no mail server"
        );
        Ok(())
    }
}

/// Why a logout token was not taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Undelivered {
    /// The receiver refused it: it is not sent again.
    Refused(String),
    /// The receiver could not be reached, or failed: it is sent again later.
    Later(String),
}

/// A back end of the host's that is told when a session ends, in a logout token (OpenID Connect
/// Back-Channel Logout 1.0 section 2.4): one over HTTP (`logout::HttpLogoutReceiver`, with
/// the `logout` feature), or the host's own code, in the same process.
#[async_trait]
pub trait LogoutReceiver: Send + Sync {
    /// What the audit log and the logs call it: its URL, or a word. Never a secret.
    fn name(&self) -> &str;
    /// Takes a logout token: the session it names (`sid`) of the user it names (`sub`) has ended.
    /// Told more than once of one session, it answers the same: the session is ended already.
    async fn ended(&self, logout_token: &Secret<String>) -> Result<(), Undelivered>;
}
