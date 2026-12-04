//! What only e-mailed codes keep, in tables of their own: a user's code, as its hash, and the tries at
//! it. A code is either a sign-in's or a confirmation's (`confirmation`); a user has one of each at most.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::methods::NotUsed;
use crate::store::Grant;

/// One try at a user's e-mailed code: the code's stored hash, how many tries this makes, and when the
/// code was saved; for a code to prove the user again, the user's tries at such codes too.
#[derive(Debug, Clone)]
pub struct CodeAttempt {
    pub code_hash: Secret<String>,
    pub attempts: u32,
    pub saved_at: DateTime<Utc>,
    /// For a code asked for while signed in, the user's tries at those codes, whichever code they were
    /// at, since the last quiet spell, this one counted. None for any other code.
    pub again_attempts: Option<u32>,
}

#[async_trait]
pub trait EmailCodeStore: Send + Sync {
    /// Replaces the user's code of this kind with the new code's hash, its tries none. A code asked for
    /// to prove the user again (`again`) is marked so, and leaves the user's last e-mail as it was;
    /// any other stamps it.
    async fn save_code(
        &self,
        user: &User,
        confirmation: bool,
        code_hash: &Secret<String>,
        again: bool,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;
    /// Counts one try at the user's code of this kind, in the same step as it reads the code's hash, so
    /// that tries made at once are each counted: None when no code is waiting. If the code proves the
    /// user again, the try is counted for the user too, in the same step, from one if none was made
    /// since `quiet_before`.
    async fn code_attempt(
        &self,
        user_id: Uuid,
        confirmation: bool,
        now: DateTime<Utc>,
        quiet_before: DateTime<Utc>,
    ) -> Result<Option<CodeAttempt>, StoreError>;
    /// Uses the code up, once, with the user's other code and its tries at codes that prove it again,
    /// and makes what is granted in the same step:
    /// `Gone` when it is no longer there; `WayInRemoved`, using nothing up, when the user no longer has
    /// its address as a way in, decided under the user's lock. `confirm` confirms the address too.
    async fn redeem_code(
        &self,
        confirmation: bool,
        code_hash: &Secret<String>,
        confirm: bool,
        grant: Grant,
        now: DateTime<Utc>,
    ) -> Result<Result<User, NotUsed>, StoreError>;
    /// Deletes codes saved before `saved_before`, and users' tries last made before `tried_before`,
    /// `limit` at most of each, in short steps that wait for no row another request holds: how many it
    /// deleted.
    async fn delete_expired_codes(
        &self,
        saved_before: DateTime<Utc>,
        tried_before: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError>;
}
