//! What only e-mailed codes keep, in tables of their own: a user's code, as its hash, and the tries at
//! it. A code is either a sign-in's or a confirmation's (`confirmation`); a user has one of each at most,
//! and beside its sign-in code one asked for by a session to prove the user again.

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
    /// The code's hash, as it is kept.
    pub code_hash: Secret<String>,
    /// How many tries at this code this makes.
    pub attempts: u32,
    /// When the code was saved.
    pub saved_at: DateTime<Utc>,
    /// For a code asked for while signed in, the user's tries at those codes, whichever code they were
    /// at, since the last quiet spell, this one counted. None for any other code.
    pub again_attempts: Option<u32>,
}

/// What a try found.
#[derive(Debug, Clone)]
pub enum Tried {
    /// A code, the try counted.
    Code(CodeAttempt),
    /// No code this try may reach, but one to prove the user again, waiting for another session: not
    /// tried, and the try not counted. For the audit log only.
    OtherSession,
    /// No code at all.
    NoCode,
}

/// What e-mailed codes keep: a user's code, and the tries at it. Each backend implements it.
#[async_trait]
pub trait EmailCodeStore: Send + Sync {
    /// Replaces the user's code of this kind with the new code's hash, its tries none. A code asked for
    /// to prove the user again (`again`, the session that asked) is kept beside the user's sign-in
    /// code, bound to that session, and leaves the user's last e-mail as it was; any other replaces only
    /// a code not so asked for, and stamps it.
    async fn save_code(
        &self,
        user: &User,
        confirmation: bool,
        code_hash: &Secret<String>,
        again: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;
    /// Counts one try at the user's code of this kind, in the same step as it reads the code's hash, so
    /// that tries made at once are each counted. The code tried is the one to prove the user again
    /// that `session` asked for, if one waits; else the code not so asked for. If the code proves the
    /// user again, the try is counted for the user too, in the same step, from one if none was made
    /// since `quiet_before`.
    async fn code_attempt(
        &self,
        user_id: Uuid,
        confirmation: bool,
        session: Option<Uuid>,
        now: DateTime<Utc>,
        quiet_before: DateTime<Utc>,
    ) -> Result<Tried, StoreError>;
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

/// This method's part of the suite every store must pass ([`crate::store::testing`]).
#[cfg(feature = "testing")]
#[path = "tests/store.rs"]
pub mod testing;
