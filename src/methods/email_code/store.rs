//! What only e-mailed codes keep: a login's code, as its one-time token, and the tries at it.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::methods::LinkKind;
use crate::store::NewSession;

/// One try at a login's e-mailed code: the code's stored hash, and how many tries this makes.
#[derive(Debug, Clone)]
pub struct CodeAttempt {
    pub token_hash: Secret<String>,
    pub attempts: u32,
}

/// A code is kept where a link's token is (a login's one-time token of a kind), so a new code replaces
/// a link, and a link a code.
#[async_trait]
pub trait EmailCodeStore: Send + Sync {
    /// Replaces the login's one-time token of this kind with the code's hash, and stamps when it was sent.
    async fn save_code(
        &self,
        user: &User,
        kind: LinkKind,
        code_hash: &Secret<String>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;
    /// Counts one try at the login's e-mailed code of this kind, in the same step as it reads the code's
    /// hash, so that tries made at once are each counted: None when no code is waiting.
    async fn code_attempt(
        &self,
        user_id: Uuid,
        kind: LinkKind,
        now: DateTime<Utc>,
    ) -> Result<Option<CodeAttempt>, StoreError>;
    /// Uses the code up, once, and makes the session in the same step: None when it is no longer there.
    /// `confirm` confirms the address too.
    async fn redeem_code(
        &self,
        kind: LinkKind,
        code_hash: &Secret<String>,
        confirm: bool,
        session: NewSession,
        now: DateTime<Utc>,
    ) -> Result<Option<User>, StoreError>;
}
