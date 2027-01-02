//! What only the second step by an authenticator app keeps, in tables of its own: a user's secret,
//! encrypted, the id of the key it is encrypted under, the time step of the last code accepted, the
//! tries, and the hashes of its recovery codes.

use async_trait::async_trait;
use jiff::Timestamp;
use uuid::Uuid;

use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::store::Grant;

/// A secret as it is kept: encrypted under the host's key of this id.
#[derive(Debug, Clone)]
pub struct Sealed {
    /// The id of the key it is encrypted under.
    pub key_id: String,
    /// The secret, encrypted.
    pub secret: Vec<u8>,
}

/// One try at a user's second step, counted: what the code is compared against.
#[derive(Debug, Clone)]
pub struct Attempt {
    /// The secret as it is kept: encrypted.
    pub sealed: Vec<u8>,
    /// The id of the key it is encrypted under.
    pub key_id: String,
    /// Whether a code made from the secret was ever typed: until then it is not the user's second step.
    pub confirmed: bool,
    /// The time step of the last code accepted.
    pub last_step: u64,
    /// How many tries this makes since the last quiet spell.
    pub attempts: u32,
    /// Whether the recovery code tried is one of the user's, unused.
    pub recovery: bool,
}

/// What a right try is used up as.
#[derive(Debug, Clone)]
pub enum Code {
    /// A code of this time step: no code of it, or of an earlier one, is accepted after.
    Step(u64),
    /// A recovery code, by its hash.
    Recovery(Secret<String>),
}

/// A right try, to use up.
#[derive(Debug, Clone)]
pub struct Use {
    /// The user whose try it is.
    pub user_id: Uuid,
    /// The secret the code was checked against, as it is kept: the try is good only while it is still
    /// the user's.
    pub sealed: Vec<u8>,
    /// What it is used up as.
    pub code: Code,
    /// The hash of the ticket's token the try came with, used up with it.
    pub ticket_hash: Option<Secret<String>>,
    /// The first code typed of a secret: it turns the second step on.
    pub confirm: Option<Confirm>,
    /// The secret encrypted again under the newest key, kept in place of `sealed` in the same step,
    /// when it is under another.
    pub reseal: Option<Sealed>,
}

/// What turning the second step on keeps, in the step that uses its first code up.
#[derive(Debug, Clone)]
pub struct Confirm {
    /// The recovery codes it comes with, as their hashes.
    pub recovery_codes: Vec<Secret<String>>,
    /// Its entry in the audit log, beside that of what the code is granted.
    pub entry: AuditEntry,
}

/// What the second step keeps: a user's secret, its recovery codes, the tries. Each backend
/// implements it. A step given an `entry` writes it in the audit log if it is done, and not otherwise.
#[async_trait]
pub trait TotpStore: Send + Sync {
    /// Whether the user has a second step: a secret, confirmed.
    async fn is_on(&self, user_id: Uuid) -> Result<bool, StoreError>;
    /// How many recovery codes the user has left when it has a second step; None when it has none.
    async fn recovery_codes_left(&self, user_id: Uuid) -> Result<Option<u32>, StoreError>;
    /// Saves a secret not yet confirmed, in place of one never confirmed: false when the user has one
    /// confirmed, which is kept, or is gone.
    async fn save_secret(&self, user_id: Uuid, sealed: &Sealed, now: Timestamp) -> Result<bool, StoreError>;
    /// Counts one try at the user's second step, in the same step as it reads the secret, so that tries
    /// made at once are each counted, whatever ticket or session they come with (RFC 4226 section 7.3:
    /// "across login sessions"). The count starts over when the last try was at or before `quiet_before`.
    /// None when the user has no secret.
    async fn attempt(
        &self,
        user_id: Uuid,
        recovery_hash: Option<&Secret<String>>,
        now: Timestamp,
        quiet_before: Timestamp,
    ) -> Result<Option<Attempt>, StoreError>;
    /// Uses a right try up, once, with its ticket, and makes what is granted in the same step, under the
    /// user's lock: None when the code's time step is no longer after the last accepted, the recovery
    /// code or the ticket is gone, the secret is no longer the one checked, or nothing could be made.
    async fn redeem(&self, used: Use, grant: Grant, now: Timestamp) -> Result<Option<User>, StoreError>;
    /// Puts these recovery codes, as their hashes, in place of all the user's, in one step under the
    /// user's lock: with `used`, only if that try is used up in the same step; without, only if the
    /// second step is on. False when nothing changed.
    async fn replace_recovery_codes(
        &self,
        user_id: Uuid,
        used: Option<Use>,
        hashes: Vec<Secret<String>>,
        now: Timestamp,
        entry: AuditEntry,
    ) -> Result<bool, StoreError>;
    /// Removes the user's second step, its secret and its recovery codes: with `used`, only if that try
    /// is used up in the same step; without, only if it is on: a secret never confirmed is no second step,
    /// and is left. False when nothing was removed.
    async fn remove(
        &self,
        user_id: Uuid,
        used: Option<Use>,
        now: Timestamp,
        entry: AuditEntry,
    ) -> Result<bool, StoreError>;
    /// Deletes secrets never confirmed made before `made_before`, `limit` at most, in one short step
    /// that waits for no row another request holds: how many it deleted.
    async fn delete_unconfirmed(&self, made_before: Timestamp, limit: u32) -> Result<u64, StoreError>;
    /// How many secrets, confirmed or not, are under each key id. A key is no longer needed once none
    /// is under it.
    async fn count_by_key(&self) -> Result<Vec<(String, u64)>, StoreError>;
}

/// This method's part of the suite every store must pass ([`crate::store::testing`]).
#[cfg(feature = "testing")]
#[path = "tests/store.rs"]
pub mod testing;
