//! Where users, sessions and the audit log are kept: the core's traits. What only one way to sign in
//! keeps is that method's own trait (`methods::*::store`); a backend implements both kinds.
//!
//! Each method of a store is one atomic step: where single use matters (a link, a code, a refresh
//! token), the store decides it, under its own locks.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::model::{AmrEntry, Json, User};
use crate::core::secret::Secret;

#[cfg(feature = "postgres")]
pub mod postgres;

/// The numbered steps that make and change one owner's tables (the core's, or a method's), for one
/// backend: step 1 is the first. A step once released is never changed; a change is a step added.
#[derive(Debug, Clone, Copy)]
pub struct Migrations {
    /// Whose tables they are: `core`, or a method's name.
    pub owner: &'static str,
    pub steps: &'static [&'static str],
}

/// A session to make: its ids are chosen before it is stored, because its token is signed first.
#[derive(Debug, Clone)]
pub struct NewSession {
    pub id: Uuid,
    pub user_id: Uuid,
    /// The hash of its first refresh token: the store never sees the token.
    pub refresh_token_hash: Secret<String>,
    pub method: String,
    /// The role its client named: kept with the session, and told to the hook at every token of it.
    pub account_role: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RefreshTokenOwner {
    pub user: User,
    pub session_id: Uuid,
    /// The role the session holds.
    pub account_role: Option<String>,
}

#[derive(Debug, Clone)]
pub enum Rotation {
    /// The replacement is the session's current token now.
    Issued,
    /// Reuse outside the interval: the session's refresh tokens are all revoked.
    AlreadyUsed,
    NotFound,
}

#[derive(Debug, Clone)]
pub struct NewUser {
    pub id: Uuid,
    pub role: String,
    pub email: String,
    pub confirmed: bool,
    pub user_metadata: Json,
    pub app_metadata: Json,
    pub banned_until: Option<DateTime<Utc>>,
}

/// A change to a user. In the metadata, a key with `null` is removed and any other is set.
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

/// What of the core's has run out and may be deleted: each a kind of row and the time it ran out
/// before. The times are [`crate::core::expiry::rules`]'s to work out; a store only compares. What a
/// method keeps, its own store trait deletes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expired {
    /// Refresh tokens revoked before this time.
    RevokedRefreshTokens { revoked_before: DateTime<Utc> },
    /// Sessions that have no refresh token left.
    SessionsWithoutRefreshToken,
    /// Audit entries written before this time.
    AuditEntries { written_before: DateTime<Utc> },
}

/// The users.
#[async_trait]
pub trait Users: Send + Sync {
    async fn user_by_id(&self, id: Uuid) -> Result<Option<User>, StoreError>;
    async fn user_by_email(&self, email: &str) -> Result<Option<User>, StoreError>;
    /// A page of users, newest first.
    async fn list_users(&self, page: u64, per_page: u64) -> Result<Vec<User>, StoreError>;
    /// The user made, or None when the address is taken.
    async fn create_user(&self, new: NewUser, now: DateTime<Utc>) -> Result<Option<User>, StoreError>;
    async fn update_user(&self, id: Uuid, change: UserChange, now: DateTime<Utc>) -> Result<Option<User>, StoreError>;
    /// Whether there was one to delete.
    async fn delete_user(&self, id: Uuid) -> Result<bool, StoreError>;
    /// Claims the address's interval for an e-mail in one statement: stamps `email_sent_at` with `now`
    /// unless one was sent within `interval`, so of two requests at once one has it. The stamp is kept
    /// only if `allowed` (the hour's allowance) then says so, asked under the row's lock: a request
    /// refused by one limit uses up neither.
    async fn claim_email(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
        interval: chrono::Duration,
        allowed: &(dyn Fn() -> bool + Sync),
    ) -> Result<EmailClaim, StoreError>;
}

/// What became of a claim on an address's e-mail interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailClaim {
    /// The address's interval is this e-mail's.
    Claimed,
    /// An e-mail went to the address within the interval.
    TooSoon,
    /// The hour's allowance is spent; the interval is left as it was.
    OverAllowance,
}

/// Sessions and their refresh tokens. A session is made by the method whose proof it uses up, in the
/// same step: see each method's store.
#[async_trait]
pub trait Sessions: Send + Sync {
    /// How a session was authenticated, newest first: None when there is no such session.
    async fn session_amr(&self, session_id: Uuid) -> Result<Option<Vec<AmrEntry>>, StoreError>;
    /// Whose refresh token this is, found by the token's hash.
    async fn refresh_token_owner(&self, token_hash: &Secret<String>) -> Result<Option<RefreshTokenOwner>, StoreError>;
    /// Swaps a refresh token for `replacement`, or detects its reuse (the rules: see the Postgres store),
    /// each named by its hash. With the swap, the session takes `account_role` when one is named.
    async fn rotate_refresh_token(
        &self,
        token_hash: &Secret<String>,
        replacement_hash: &Secret<String>,
        account_role: Option<&str>,
        reuse_interval: chrono::Duration,
        now: DateTime<Utc>,
    ) -> Result<Rotation, StoreError>;
    async fn sign_out(&self, user_id: Uuid, session_id: Uuid, scope: SignOutScope) -> Result<(), StoreError>;
}

/// The audit log.
#[async_trait]
pub trait AuditLog: Send + Sync {
    /// Writes an entry of the audit log.
    async fn record_audit(&self, entry: AuditEntry) -> Result<(), StoreError>;
}

/// What of the core's has run out.
#[async_trait]
pub trait Expiry: Send + Sync {
    /// Deletes rows that have run out, `limit` at most, in one short step that waits for no row another
    /// request holds: how many it deleted. Fewer than `limit` means none are left for now.
    async fn delete_expired(&self, expired: Expired, limit: u32) -> Result<u64, StoreError>;
}

/// The core's store: all of the above, which is what the service holds.
pub trait Store: Users + Sessions + AuditLog + Expiry {}

impl<T: Users + Sessions + AuditLog + Expiry + ?Sized> Store for T {}
