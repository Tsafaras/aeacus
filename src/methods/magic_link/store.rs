//! What only links keep: a login's link token, as its one-time token, and the PKCE flows a link's code
//! is traded in.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::methods::LinkKind;
use crate::store::NewSession;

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

/// A link's token is kept where a code is (a login's one-time token of a kind), so a new link replaces
/// a code, and a code a link.
#[async_trait]
pub trait MagicLinkStore: Send + Sync {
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
}
