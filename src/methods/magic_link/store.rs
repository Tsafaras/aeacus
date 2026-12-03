//! What only links keep, in tables of their own: a user's link token, as its hash, and the PKCE flows a
//! link's code is traded in. A link is either a sign-in's or a confirmation's (`confirmation`); a user
//! has one of each at most.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::store::NewSession;

/// The PKCE half of a link: the challenge the code will be traded against.
#[derive(Debug, Clone)]
pub struct NewFlow {
    pub id: Uuid,
    pub code_challenge: Secret<String>,
}

#[derive(Debug, Clone)]
pub struct FlowState {
    pub user_id: Uuid,
    pub code_challenge: Secret<String>,
    /// When its link was opened: None while it is not.
    pub code_issued_at: Option<DateTime<Utc>>,
}

/// A link's token found: whose it is, and when it was saved.
#[derive(Debug, Clone)]
pub struct LinkToken {
    pub user: User,
    pub saved_at: DateTime<Utc>,
}

/// What follows a link's token being used up, in the same transaction.
#[derive(Debug, Clone)]
pub enum AfterLink {
    Session(NewSession),
    /// The auth code of the link's flow is issued: only its hash is kept.
    AuthCode(Secret<String>),
}

#[derive(Debug, Clone)]
pub enum Redeemed {
    Session(Box<User>),
    AuthCode,
    /// The link was for a code, and no flow is waiting for one: nothing was used up.
    NoFlow,
}

#[async_trait]
pub trait MagicLinkStore: Send + Sync {
    /// Replaces the user's link of this kind with the new token's hash and its flow if any, and stamps
    /// the user's last e-mail.
    async fn save_link_token(
        &self,
        user: &User,
        confirmation: bool,
        token_hash: &Secret<String>,
        flow: Option<NewFlow>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;
    async fn link_token(
        &self,
        confirmation: bool,
        token_hash: &Secret<String>,
    ) -> Result<Option<LinkToken>, StoreError>;
    /// Uses the token up, once, with the user's other link: None when it is no longer there. `confirm`
    /// confirms the address too.
    async fn redeem_link_token(
        &self,
        confirmation: bool,
        token_hash: &Secret<String>,
        confirm: bool,
        then: AfterLink,
        now: DateTime<Utc>,
    ) -> Result<Option<Redeemed>, StoreError>;
    async fn flow_by_auth_code_hash(&self, auth_code_hash: &Secret<String>) -> Result<Option<FlowState>, StoreError>;
    /// Uses the code up, once, and makes the session: None when the code is no longer there.
    async fn redeem_auth_code(
        &self,
        auth_code_hash: &Secret<String>,
        session: NewSession,
        now: DateTime<Utc>,
    ) -> Result<Option<User>, StoreError>;
    /// Deletes link tokens saved before `saved_before`, `limit` at most, in one short step that waits
    /// for no row another request holds: how many it deleted.
    async fn delete_expired_links(&self, saved_before: DateTime<Utc>, limit: u32) -> Result<u64, StoreError>;
    /// The same, for flows whose link was never opened, made before `unopened_before`, and flows whose
    /// code was issued before `code_issued_before` and never traded.
    async fn delete_expired_flows(
        &self,
        unopened_before: DateTime<Utc>,
        code_issued_before: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError>;
}
