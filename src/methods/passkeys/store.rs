//! What only passkeys keep, in tables of their own: each passkey's credential record, beside the way
//! in it is (an identity of kind `passkeys`, its credential's id), and each ceremony's challenge until
//! its answer.

use async_trait::async_trait;
use jiff::Timestamp;
use uuid::Uuid;

use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::model::{Identity, User};
use crate::store::Grant;

/// A ceremony's challenge, as it was kept.
#[derive(Debug, Clone)]
pub struct Challenge {
    /// Its random bytes.
    pub challenge: Vec<u8>,
    /// When it was made.
    pub created_at: Timestamp,
}

/// What is kept of a passkey to check a sign-in with: a credential record (WebAuthn section 4), but for its
/// id, which is the way in's subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Its public key, a COSE_Key, as the device wrote it.
    pub public_key: Vec<u8>,
    /// The device's signature counter, as its last answer left it (section 6.1.1).
    pub sign_count: u32,
    /// Whether it may be backed up, which never changes (section 6.1.3).
    pub backup_eligible: bool,
    /// Whether it was backed up, by its last answer.
    pub backup_state: bool,
}

/// A passkey with its owner: what a sign-in's answer is checked against.
#[derive(Debug, Clone)]
pub struct Found {
    /// The passkey's owner.
    pub user: User,
    /// Its record.
    pub record: Record,
}

/// A passkey as its user is shown it: its id is its way in's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// The id of its way in.
    pub id: Uuid,
    /// The credential's id, base64url.
    pub credential_id: String,
    /// The name its user gave it.
    pub name: String,
    /// When it was added.
    pub created_at: Timestamp,
}

/// A passkey to add: its credential's id (base64url, the way in's subject), and its record.
#[derive(Debug, Clone)]
pub struct NewPasskey {
    /// The credential's id, base64url.
    pub credential_id: String,
    /// Its record, as registration left it.
    pub record: Record,
    /// The name its user gives it.
    pub name: String,
}

/// What a sign-in uses up: its challenge, and what the answer changes of the passkey's record.
#[derive(Debug, Clone)]
pub struct Use {
    /// The challenge answered.
    pub challenge_id: Uuid,
    /// The passkey's owner.
    pub user_id: Uuid,
    /// The credential's id, base64url.
    pub credential_id: String,
    /// The signature counter, as the answer leaves it.
    pub sign_count: u32,
    /// Whether the passkey is backed up, by the answer.
    pub backup_state: bool,
}

/// What passkeys keep: ceremonies' challenges, and each passkey's record. Each backend implements it. A step
/// given an `entry` writes it in the audit log if it is done, and not otherwise.
#[async_trait]
pub trait PasskeyStore: Send + Sync {
    /// Keeps a ceremony's challenge until it is answered: a user's registration, or a sign-in's (None).
    async fn save_challenge(
        &self,
        id: Uuid,
        user_id: Option<Uuid>,
        challenge: &[u8],
        now: Timestamp,
    ) -> Result<(), StoreError>;
    /// A sign-in's challenge, left as it is: [`PasskeyStore::redeem`] uses it up.
    async fn challenge(&self, id: Uuid) -> Result<Option<Challenge>, StoreError>;
    /// A user's registration challenge, used up as it is read, once.
    async fn take_challenge(&self, id: Uuid, user_id: Uuid) -> Result<Option<Challenge>, StoreError>;
    /// The passkey of a credential's id, with its owner. By the same statements when nobody has it, so that
    /// the time it takes doesn't tell.
    async fn passkey(&self, credential_id: &str) -> Result<Option<Found>, StoreError>;
    /// A user's passkeys, oldest first.
    async fn passkeys(&self, user_id: Uuid) -> Result<Vec<Listed>, StoreError>;
    /// Adds a passkey to a user, the way in and its record in one step under the user's lock: None
    /// when the credential is a user's already, or the user is gone. `entry` is written about the way in
    /// added ([`AuditEntry::about`]).
    async fn add_passkey(
        &self,
        user_id: Uuid,
        new: &NewPasskey,
        now: Timestamp,
        entry: AuditEntry,
    ) -> Result<Option<Identity>, StoreError>;
    /// Names a user's passkey: whether it has one of that id.
    async fn rename_passkey(&self, user_id: Uuid, id: Uuid, name: &str, entry: AuditEntry) -> Result<bool, StoreError>;
    /// Uses the sign-in's challenge up, sets the passkey's counter and whether it is backed up, and makes what is
    /// granted, in one step: None when the challenge is gone, the passkey is gone, or its counter moved past the
    /// answer's meanwhile (a counter that is not zero only goes up: WebAuthn section 6.1.1).
    async fn redeem(&self, used: Use, grant: Grant, now: Timestamp) -> Result<Option<User>, StoreError>;
    /// Deletes challenges made before `made_before`, `limit` at most, in one short step that waits for
    /// no row another request holds: how many it deleted.
    async fn delete_expired_challenges(&self, made_before: Timestamp, limit: u32) -> Result<u64, StoreError>;
}

/// This method's part of the suite every store must pass ([`crate::store::testing`]).
#[cfg(feature = "testing")]
#[path = "tests/store.rs"]
pub mod testing;
