//! What only sign-ins with a provider keep, in a table of their own: each flow, from the request that
//! sends the browser to the provider to the trade of its code for a session, or, for a user signed in
//! linking an account, to the account added. Only hashes of the start, the state, the browser's key and
//! the code are kept; the provider's tokens are never kept. A sign-in's flow and a link's are of two
//! kinds, and each statement reads one kind alone: a code made for one is never taken by the other.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::model::Identity;
use crate::core::secret::Secret;
use crate::store::{Grant, Link, Linked};

/// A flow to keep as the browser is sent to the provider.
#[derive(Debug, Clone)]
pub struct NewFlow {
    /// Its id.
    pub id: Uuid,
    /// The hash of the `state` sent to the provider.
    pub state_hash: Secret<String>,
    /// The hash of the key the browser keeps in its cookie: what ties the answer to the browser.
    pub browser_hash: Secret<String>,
    /// The provider's name.
    pub provider: String,
    /// The app's PKCE challenge (S256), which its code is traded against.
    pub code_challenge: Secret<String>,
    /// Where the browser lands with the code.
    pub redirect_to: String,
    /// Started to prove again a user who is signed in: its code is never a new session's.
    pub again: bool,
}

/// A link's flow to keep as a user signed in starts it: bound to the user and the session, until the
/// browser it is sent with is bound too.
#[derive(Debug, Clone)]
pub struct NewLink {
    /// Its id.
    pub id: Uuid,
    /// The hash of the token the app sends the browser with, to `GET /oidc/{provider}/link`.
    pub start_hash: Secret<String>,
    /// The user who links.
    pub user_id: Uuid,
    /// The session it was started in.
    pub session_id: Uuid,
    /// The provider's name.
    pub provider: String,
    /// The app's PKCE challenge (S256), which its code is traded against.
    pub code_challenge: Secret<String>,
    /// Where the browser lands with the code.
    pub redirect_to: String,
}

/// A flow waiting for its provider's answer.
#[derive(Debug, Clone)]
pub struct Flow {
    /// The provider's name.
    pub provider: String,
    /// The hash of the key the browser keeps in its cookie.
    pub browser_hash: Secret<String>,
    /// Where the browser lands with the code.
    pub redirect_to: String,
    /// When the browser was sent to the provider.
    pub created_at: DateTime<Utc>,
    /// For a link's flow, the user it links to; None for a sign-in's.
    pub link: Option<Uuid>,
    /// Whether it was started to prove a user again ([`NewFlow::again`]).
    pub again: bool,
}

/// The account the provider vouched for, kept with the code until it is traded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    /// The issuer and the provider's `sub` (or GitHub's user id), together.
    pub subject: String,
    /// The address the provider says the account has.
    pub email: Option<String>,
    /// Whether the provider says it verified the address.
    pub email_verified: bool,
    /// When the provider says the user authenticated (the ID token's `auth_time`), for a flow that
    /// proves a user again and was held to it: the time of the step it adds.
    pub authenticated_at: Option<DateTime<Utc>>,
}

/// A flow whose provider answered: its code was issued.
#[derive(Debug, Clone)]
pub struct Answered {
    /// The provider's name.
    pub provider: String,
    /// The app's PKCE challenge, which the code is traded against.
    pub code_challenge: Secret<String>,
    /// When the code was issued.
    pub code_issued_at: DateTime<Utc>,
    /// Whether the code was traded already.
    pub used: bool,
    /// Whether its flow was started to prove a user again ([`NewFlow::again`]).
    pub again: bool,
    /// The account the provider vouched for.
    pub account: Account,
}

/// A link's flow whose provider answered, with the user and the session it is bound to.
#[derive(Debug, Clone)]
pub struct LinkAnswered {
    /// The flow, answered.
    pub answered: Answered,
    /// The user who links.
    pub user_id: Uuid,
    /// The session the link was started in.
    pub session_id: Uuid,
}

/// What sign-ins with a provider keep: their flows. Each backend implements it. A step given an `entry`
/// writes it in the audit log if it is done, and not otherwise.
#[async_trait]
pub trait OidcStore: Send + Sync {
    /// Keeps a flow as its browser is sent to the provider.
    async fn save_flow(&self, new: &NewFlow, now: DateTime<Utc>) -> Result<(), StoreError>;
    /// The flow of a state's hash, while the state is not used: left as it is.
    async fn flow(&self, state_hash: &Secret<String>) -> Result<Option<Flow>, StoreError>;
    /// Uses the state up, once, and keeps with its flow the code's hash and the account the provider vouched
    /// for, in one step: whether the state was still there.
    async fn issue_code(
        &self,
        state_hash: &Secret<String>,
        code_hash: &Secret<String>,
        account: &Account,
        now: DateTime<Utc>,
        entry: AuditEntry,
    ) -> Result<bool, StoreError>;
    /// The sign-in's flow of a code's hash, used or not, until it is deleted: left as it is.
    async fn answered(&self, code_hash: &Secret<String>) -> Result<Option<Answered>, StoreError>;
    /// Uses a sign-in's code up and makes the linking step ([`crate::store::Identities::link_identity`]'s) with
    /// what is granted, in one step, the code remembered with the session it made: None, using nothing
    /// up, when the code is gone or used, or the link found nothing.
    async fn redeem(
        &self,
        code_hash: &Secret<String>,
        link: Link,
        grant: Grant,
        now: DateTime<Utc>,
    ) -> Result<Option<Linked>, StoreError>;
    /// Ends the session a sign-in's code that was traded made, with its refresh tokens: how many (RFC
    /// 6749 section 4.1.2: a code used twice "SHOULD revoke (when possible) all tokens previously issued
    /// based on that authorization code"). The audit log is told in the same step
    /// ([`AuditEntry::session_ended`], [`crate::methods::CODE_REUSED`]).
    async fn end_reused(&self, code_hash: &Secret<String>, now: DateTime<Utc>) -> Result<u64, StoreError>;
    /// Keeps a link's flow as a user signed in starts it.
    async fn save_link(&self, new: &NewLink, now: DateTime<Utc>) -> Result<(), StoreError>;
    /// Uses a link's start up, once, in one statement, if it is for this provider and was made after
    /// `made_after`, and keeps the state's and the browser's key's hashes in its place: the user it is
    /// for, or None.
    async fn start_link(
        &self,
        start_hash: &Secret<String>,
        provider: &str,
        state_hash: &Secret<String>,
        browser_hash: &Secret<String>,
        made_after: DateTime<Utc>,
    ) -> Result<Option<Uuid>, StoreError>;
    /// The link's flow of a code's hash, used or not, until it is deleted: left as it is.
    async fn answered_link(&self, code_hash: &Secret<String>) -> Result<Option<LinkAnswered>, StoreError>;
    /// Uses a link's code up, if it is still unused and the user's and the session's, and adds the
    /// account to the user as a way in, in one step under the user's lock: None, using nothing up, when
    /// the code is gone or used, or the account is a user's already. `entry` is written about the way in
    /// added ([`AuditEntry::about`]).
    async fn add_linked(
        &self,
        code_hash: &Secret<String>,
        user_id: Uuid,
        session_id: Uuid,
        subject: &str,
        now: DateTime<Utc>,
        entry: AuditEntry,
    ) -> Result<Option<Identity>, StoreError>;
    /// Deletes flows never answered, made before `unanswered_before`, and flows whose code was issued
    /// before `issued_before`, `limit` at most, in one short step that waits for no row another request
    /// holds: how many it deleted.
    async fn delete_expired_flows(
        &self,
        unanswered_before: DateTime<Utc>,
        issued_before: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError>;
}

/// This method's part of the suite every store must pass ([`crate::store::testing`]).
#[cfg(feature = "testing")]
#[path = "tests/store.rs"]
pub mod testing;
