//! Everything outside the service, each behind a trait: where logins and sessions are kept, how
//! e-mail leaves, what time it is, who signs tokens, and who may add to a token's claims.

use std::pin::Pin;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::audit::AuditEntry;
use crate::error::{AuthError, StoreError};
use crate::model::{AmrEntry, Json, User};
use crate::secret::Secret;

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

/// Which of a login's one-time tokens: a sign-in link's, or an address confirmation's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    Recovery,
    Confirmation,
}

/// One try at a login's e-mailed code: the code's stored hash, and how many tries this makes.
#[derive(Debug, Clone)]
pub struct CodeAttempt {
    pub token_hash: Secret<String>,
    pub attempts: u32,
}

/// The PKCE half of a link: the challenge the code will be traded against.
#[derive(Debug, Clone)]
pub struct NewFlow {
    pub id: Uuid,
    pub auth_code: Secret<String>,
    pub code_challenge: Secret<String>,
    /// The name for how the session will have been authenticated: `magiclink`, `email/signup`.
    pub authentication_method: String,
}

#[derive(Debug, Clone)]
pub struct FlowState {
    pub user_id: Option<Uuid>,
    pub code_challenge: Option<Secret<String>>,
    pub authentication_method: String,
    pub auth_code_issued_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// A session to make: its ids are chosen before it is stored, because its token is signed first.
#[derive(Debug, Clone)]
pub struct NewSession {
    pub id: Uuid,
    pub user_id: Uuid,
    pub refresh_token: Secret<String>,
    pub method: String,
    /// The role its client named: kept with the session, and told to the hook at every token of it.
    pub account_role: Option<String>,
}

/// What follows a link's token being used up, in the same transaction.
#[derive(Debug, Clone)]
pub enum AfterLink {
    Session(NewSession),
    /// The auth code of the login's latest flow of this method is issued.
    AuthCode {
        authentication_method: String,
    },
}

#[derive(Debug, Clone)]
pub enum Redeemed {
    Session(Box<User>),
    AuthCode(Secret<String>),
    /// The link was for a code, and no flow is waiting for one: nothing was used up.
    NoFlow,
}

#[derive(Debug, Clone)]
pub struct RefreshTokenOwner {
    pub user: User,
    pub session_id: Option<Uuid>,
    /// The role the session holds.
    pub account_role: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Rotation {
    /// The refresh token to answer with: a new one, or the current one when its parent was sent again.
    Issued(Secret<String>),
    /// Reuse outside the interval: the session's refresh tokens are all revoked.
    AlreadyUsed,
    NotFound,
}

#[derive(Debug, Clone)]
pub struct NewUser {
    pub id: Uuid,
    pub aud: String,
    pub role: String,
    pub email: String,
    pub confirmed: bool,
    pub user_metadata: Json,
    pub app_metadata: Json,
    pub banned_until: Option<DateTime<Utc>>,
}

/// A change to a login. In the metadata, a key with `null` is removed and any other is set.
#[derive(Debug, Clone, Default)]
pub struct UserChange {
    pub user_metadata: Option<Json>,
    pub app_metadata: Option<Json>,
    pub role: Option<String>,
    pub confirm: bool,
    /// `Some(None)` lifts a ban.
    pub banned_until: Option<Option<DateTime<Utc>>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignOutScope {
    Global,
    Local,
    Others,
}

/// What has run out and may be deleted: each a kind of row and the time it ran out before. The times
/// are [`crate::expiry::rules`]'s to work out; a store only compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expired {
    /// Refresh tokens revoked before this time.
    RevokedRefreshTokens { revoked_before: DateTime<Utc> },
    /// Sessions that have no refresh token left.
    SessionsWithoutRefreshToken,
    /// Flows whose link was never opened, made before the one time; and flows whose code was issued
    /// before the other and never traded.
    Flows {
        unopened_before: DateTime<Utc>,
        code_issued_before: DateTime<Utc>,
    },
    /// Links' one-time tokens saved before this time and never used.
    LinkTokens { saved_before: DateTime<Utc> },
    /// Audit entries written before this time.
    AuditEntries { written_before: DateTime<Utc> },
}

/// Where logins, links and sessions are kept. Each method is one atomic step: where single use matters
/// (a link, a code, a refresh token), the store decides it, under its own locks.
#[async_trait]
pub trait Store: Send + Sync {
    async fn user_by_id(&self, id: Uuid) -> Result<Option<User>, StoreError>;
    async fn user_by_email(&self, email: &str, aud: &str) -> Result<Option<User>, StoreError>;
    /// A page of logins, newest first, without their identities.
    async fn list_users(&self, aud: &str, page: u64, per_page: u64) -> Result<Vec<User>, StoreError>;
    /// A login with its e-mail identity, or None when the address is taken.
    async fn create_user(&self, new: NewUser, now: DateTime<Utc>) -> Result<Option<User>, StoreError>;
    async fn update_user(&self, id: Uuid, change: UserChange, now: DateTime<Utc>) -> Result<Option<User>, StoreError>;
    /// Whether there was one to delete.
    async fn delete_user(&self, id: Uuid) -> Result<bool, StoreError>;

    /// Replaces the login's token of this kind, stamps when it was sent, and keeps the flow if any.
    async fn save_link_token(
        &self,
        user: &User,
        kind: LinkKind,
        token_hash: &Secret<String>,
        flow: Option<NewFlow>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;
    async fn user_by_link_token(&self, kind: LinkKind, token_hash: &Secret<String>)
    -> Result<Option<User>, StoreError>;
    /// Counts one try at the login's e-mailed code of this kind, in the same step as it reads the code's
    /// hash, so that tries made at once are each counted: None when no code is waiting.
    async fn code_attempt(
        &self,
        user_id: Uuid,
        kind: LinkKind,
        now: DateTime<Utc>,
    ) -> Result<Option<CodeAttempt>, StoreError>;
    /// Uses the token up, once: None when it is no longer there. `confirm` confirms the address too.
    async fn redeem_link_token(
        &self,
        kind: LinkKind,
        token_hash: &Secret<String>,
        confirm: bool,
        then: AfterLink,
        now: DateTime<Utc>,
    ) -> Result<Option<Redeemed>, StoreError>;

    async fn flow_by_auth_code(&self, auth_code: &Secret<String>) -> Result<Option<FlowState>, StoreError>;
    /// Uses the code up, once, and makes the session: None when the code is no longer there.
    async fn redeem_auth_code(
        &self,
        auth_code: &Secret<String>,
        session: NewSession,
        now: DateTime<Utc>,
    ) -> Result<Option<User>, StoreError>;

    /// How a session was authenticated, newest first: None when there is no such session.
    async fn session_amr(&self, session_id: Uuid) -> Result<Option<Vec<AmrEntry>>, StoreError>;
    async fn refresh_token_owner(&self, token: &Secret<String>) -> Result<Option<RefreshTokenOwner>, StoreError>;
    /// Swaps a refresh token for `replacement`, or detects its reuse (the rules: see the Postgres store).
    /// With the swap, the session takes `account_role` when one is named.
    async fn rotate_refresh_token(
        &self,
        token: &Secret<String>,
        replacement: &Secret<String>,
        account_role: Option<&str>,
        reuse_interval: chrono::Duration,
        now: DateTime<Utc>,
    ) -> Result<Rotation, StoreError>;
    async fn sign_out(&self, user_id: Uuid, session_id: Uuid, scope: SignOutScope) -> Result<(), StoreError>;

    /// Deletes rows that have run out, `limit` at most, in one short step that waits for no row another
    /// request holds: how many it deleted. Fewer than `limit` means none are left for now.
    async fn delete_expired(&self, expired: Expired, limit: u32) -> Result<u64, StoreError>;

    /// Writes an entry of the audit log.
    async fn record_audit(&self, entry: AuditEntry) -> Result<(), StoreError>;
}
