//! What only e-mailed codes keep, in tables of their own: a request's code, as its hash, and the tries at
//! it. A code is reached by the request that asked for it and no other, so a user's codes wait side by side
//! until one is used.

use async_trait::async_trait;
use jiff::Timestamp;
use uuid::Uuid;

use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::methods::NotUsed;
use crate::store::Grant;

/// One try at an e-mailed code: whose the code is, its stored hash, how many tries this makes, and when
/// it was saved; for a code to prove the user again, the user's tries at such codes too.
#[derive(Debug, Clone)]
pub struct CodeAttempt {
    /// The user it was e-mailed to.
    pub user_id: Uuid,
    /// The code's hash, as it is kept.
    pub code_hash: Secret<String>,
    /// How many tries at this code this makes.
    pub attempts: u32,
    /// When the code was saved.
    pub saved_at: Timestamp,
    /// For a code asked for while signed in, the user's tries at those codes, whichever code they were
    /// at, since the last quiet spell, this one counted. None for any other code.
    pub again_attempts: Option<u32>,
}

/// What a try found.
#[derive(Debug, Clone)]
pub enum Tried {
    /// The request's code, the try counted.
    Code(CodeAttempt),
    /// A code to prove this user again, asked for by another session: not tried, and the try not counted.
    /// For the audit log only.
    OtherSession(Uuid),
    /// The request has no code.
    NoCode,
}

/// What e-mailed codes keep: the code of each request, and the tries at it. Each backend implements it.
/// A request is named by its hash (`request_hash`).
#[async_trait]
pub trait EmailCodeStore: Send + Sync {
    /// Keeps a code for a request, in place of what the request had, its tries none. Another request's is
    /// left as it is, whoever's. A code asked for to prove the user again (`again`, the session that
    /// asked) is bound to that session, and leaves the user's last e-mail as it was; any other stamps it.
    async fn save_code(
        &self,
        request_hash: &Secret<String>,
        user: &User,
        code_hash: &Secret<String>,
        again: Option<Uuid>,
        now: Timestamp,
    ) -> Result<(), StoreError>;
    /// Counts one try at the request's code, in the same step as it reads the code's hash, so that tries
    /// made at once are each counted. A code to prove the user again is reached only by the `session` that
    /// asked for it, and the try is counted for the user too, in the same step, from one if none was made
    /// since `quiet_before`.
    ///
    /// Every try writes a row and commits it, one at a request with no code as well: a try that wrote
    /// only where a code waits would take longer there, and so tell whether one was e-mailed.
    async fn code_attempt(
        &self,
        request_hash: &Secret<String>,
        session: Option<Uuid>,
        now: Timestamp,
        quiet_before: Timestamp,
    ) -> Result<Tried, StoreError>;
    /// Uses the request's code up, once, with all the user's others and its tries at codes that prove it
    /// again, and makes what is granted in the same step: `Gone` when that code is no longer the request's;
    /// `WayInRemoved`, using nothing up, when the user no longer has its address as a way in, decided under
    /// the user's lock. `confirm` confirms the address too. A grant that signs in ([`Grant::signs_in`]) also
    /// clears the user's `email_sent_at`: the address's interval is over.
    async fn redeem_code(
        &self,
        request_hash: &Secret<String>,
        code_hash: &Secret<String>,
        confirm: bool,
        grant: Grant,
        now: Timestamp,
    ) -> Result<Result<User, NotUsed>, StoreError>;
    /// Deletes codes saved before `saved_before`, and users' tries last made before `tried_before`,
    /// `limit` at most of each, in short steps that wait for no row another request holds: how many it
    /// deleted.
    async fn delete_expired_codes(
        &self,
        saved_before: Timestamp,
        tried_before: Timestamp,
        limit: u32,
    ) -> Result<u64, StoreError>;
}

/// This method's part of the suite every store must pass ([`crate::store::testing`]).
#[cfg(feature = "testing")]
#[path = "tests/store.rs"]
pub mod testing;
