//! What only e-mailed codes keep, in tables of their own: a user's code, as its hash, and the tries at
//! it. A code is either a sign-in's or a confirmation's (`confirmation`); a user has one of each at most.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::methods::NotUsed;
use crate::store::NewSession;

/// One try at a user's e-mailed code: the code's stored hash, how many tries this makes, and when the
/// code was saved.
#[derive(Debug, Clone)]
pub struct CodeAttempt {
    pub code_hash: Secret<String>,
    pub attempts: u32,
    pub saved_at: DateTime<Utc>,
}

#[async_trait]
pub trait EmailCodeStore: Send + Sync {
    /// Replaces the user's code of this kind with the new code's hash, its tries none, and stamps the
    /// user's last e-mail.
    async fn save_code(
        &self,
        user: &User,
        confirmation: bool,
        code_hash: &Secret<String>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;
    /// Counts one try at the user's code of this kind, in the same step as it reads the code's hash, so
    /// that tries made at once are each counted: None when no code is waiting.
    async fn code_attempt(&self, user_id: Uuid, confirmation: bool) -> Result<Option<CodeAttempt>, StoreError>;
    /// Uses the code up, once, with the user's other code, and makes the session in the same step:
    /// `Gone` when it is no longer there; `WayInRemoved`, using nothing up, when the user no longer has
    /// its address as a way in, decided under the user's lock. `confirm` confirms the address too.
    async fn redeem_code(
        &self,
        confirmation: bool,
        code_hash: &Secret<String>,
        confirm: bool,
        session: NewSession,
        now: DateTime<Utc>,
    ) -> Result<Result<User, NotUsed>, StoreError>;
    /// Deletes codes saved before `saved_before`, `limit` at most, in one short step that waits for no
    /// row another request holds: how many it deleted.
    async fn delete_expired_codes(&self, saved_before: DateTime<Utc>, limit: u32) -> Result<u64, StoreError>;
}
