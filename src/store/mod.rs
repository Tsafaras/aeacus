//! Where logins, sessions and the audit log are kept: the core's traits. What only one way to sign in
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
/// are [`crate::core::expiry::rules`]'s to work out; a store only compares.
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
    /// Links' and codes' one-time tokens saved before this time and never used.
    LinkTokens { saved_before: DateTime<Utc> },
    /// Audit entries written before this time.
    AuditEntries { written_before: DateTime<Utc> },
}

/// The logins.
#[async_trait]
pub trait Logins: Send + Sync {
    async fn user_by_id(&self, id: Uuid) -> Result<Option<User>, StoreError>;
    async fn user_by_email(&self, email: &str, aud: &str) -> Result<Option<User>, StoreError>;
    /// A page of logins, newest first, without their identities.
    async fn list_users(&self, aud: &str, page: u64, per_page: u64) -> Result<Vec<User>, StoreError>;
    /// A login with its e-mail identity, or None when the address is taken.
    async fn create_user(&self, new: NewUser, now: DateTime<Utc>) -> Result<Option<User>, StoreError>;
    async fn update_user(&self, id: Uuid, change: UserChange, now: DateTime<Utc>) -> Result<Option<User>, StoreError>;
    /// Whether there was one to delete.
    async fn delete_user(&self, id: Uuid) -> Result<bool, StoreError>;
}

/// Sessions and their refresh tokens. A session is made by the method whose proof it uses up, in the
/// same step: see each method's store.
#[async_trait]
pub trait Sessions: Send + Sync {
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
}

/// The audit log.
#[async_trait]
pub trait AuditLog: Send + Sync {
    /// Writes an entry of the audit log.
    async fn record_audit(&self, entry: AuditEntry) -> Result<(), StoreError>;
}

/// What has run out. One trait for every kind of row: the one-time tokens of links and codes are kept
/// together, and deleted by one rule.
#[async_trait]
pub trait Expiry: Send + Sync {
    /// Deletes rows that have run out, `limit` at most, in one short step that waits for no row another
    /// request holds: how many it deleted. Fewer than `limit` means none are left for now.
    async fn delete_expired(&self, expired: Expired, limit: u32) -> Result<u64, StoreError>;
}

/// The core's store: all of the above, which is what the service holds.
pub trait Store: Logins + Sessions + AuditLog + Expiry {}

impl<T: Logins + Sessions + AuditLog + Expiry + ?Sized> Store for T {}
