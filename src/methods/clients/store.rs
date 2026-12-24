//! What only clients keep, in tables of their own: each client of a user's, with what it proves itself
//! by, and the assertions of a client's key already used, until they run out.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;
use uuid::Uuid;

use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;

/// What a client proves itself by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// A key of its own: the public half, a JWK (RFC 7517) of an EC P-256 key, for its assertions
    /// (RFC 7523 section 2.2).
    Key(Value),
    /// A token of an issuer the host trusts, about one subject: a CI job's, a workload's (RFC 8693).
    Issued {
        /// The issuer: the token's `iss`.
        issuer: String,
        /// The subject: the token's `sub`.
        subject: String,
    },
}

/// A client of a user's: a row of `clients`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// Its `client_id`.
    pub id: Uuid,
    /// The user it acts for.
    pub user_id: Uuid,
    /// The name its user gave it.
    pub name: String,
    /// The scope its tokens may have: short plain words of the host's.
    pub scope: Vec<String>,
    /// What it proves itself by.
    pub credential: Credential,
    /// When it was added.
    pub created_at: DateTime<Utc>,
    /// When it runs out, if it does.
    pub expires_at: Option<DateTime<Utc>>,
    /// When it was revoked, if it was.
    pub revoked_at: Option<DateTime<Utc>>,
    /// When it last got a token, to the hour: the stamp is moved only once it is an hour old.
    pub used_at: Option<DateTime<Utc>>,
}

impl Client {
    /// Whether it may get a token at `now`: not revoked, not run out.
    pub fn is_good(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|until| now < until)
    }
}

/// A client with its user: what a proof is checked against.
#[derive(Debug, Clone)]
pub struct Found {
    /// The client.
    pub client: Client,
    /// The user it acts for.
    pub user: User,
}

/// A client to add to a user.
#[derive(Debug, Clone)]
pub struct NewClient {
    /// Its `client_id`.
    pub id: Uuid,
    /// The name its user gives it.
    pub name: String,
    /// The scope its tokens may have.
    pub scope: Vec<String>,
    /// What it proves itself by.
    pub credential: Credential,
    /// When it runs out, if it does.
    pub expires_at: Option<DateTime<Utc>>,
}

/// What became of a client to add.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Added {
    /// It was added.
    Client(Client),
    /// The user is gone.
    NoUser,
    /// The user has as many clients not revoked as it may.
    Full,
}

impl Added {
    /// The client, if it was added.
    pub fn client(self) -> Option<Client> {
        match self {
            Self::Client(client) => Some(client),
            Self::NoUser | Self::Full => None,
        }
    }
}

/// An assertion of a client's key, used once: the hash of its `jti`, and its `exp`, until which it is
/// remembered (RFC 7523 section 3, item 7).
#[derive(Debug, Clone)]
pub struct Assertion {
    /// The hash of its `jti`.
    pub jti_hash: Secret<String>,
    /// Its `exp`: it is remembered until then.
    pub expires_at: DateTime<Utc>,
}

/// What clients keep: each client, and the assertions used. Each backend implements it. A step given an
/// `entry` writes it in the audit log if it is done, and not otherwise.
#[async_trait]
pub trait ClientStore: Send + Sync {
    /// Adds a client to a user, in one step: the user is there, and has fewer than `most` clients not
    /// revoked, so that of requests at once none adds one more.
    async fn add_client(
        &self,
        user_id: Uuid,
        new: &NewClient,
        most: u32,
        now: DateTime<Utc>,
        entry: AuditEntry,
    ) -> Result<Added, StoreError>;
    /// A user's clients that are not revoked, oldest first.
    async fn clients(&self, user_id: Uuid) -> Result<Vec<Client>, StoreError>;
    /// A client, revoked, run out or good, with its user.
    async fn client(&self, id: Uuid) -> Result<Option<Found>, StoreError>;
    /// Revokes a user's client: the client, or None when the user has no such client not revoked.
    async fn revoke_client(
        &self,
        user_id: Uuid,
        id: Uuid,
        now: DateTime<Utc>,
        entry: AuditEntry,
    ) -> Result<Option<Client>, StoreError>;
    /// Uses a client for a token, in one step: the client is there, good at `now`, and its user there
    /// and not banned at `now`;
    /// the assertion, if one, was never used before, and is remembered; when the client was last used
    /// is stamped `now` if the stamp is older than `stamp_before`. The user, or None, using nothing up, when
    /// any of these does not hold.
    async fn use_client(
        &self,
        id: Uuid,
        assertion: Option<&Assertion>,
        now: DateTime<Utc>,
        stamp_before: DateTime<Utc>,
        entry: AuditEntry,
    ) -> Result<Option<User>, StoreError>;
    /// Deletes clients revoked, or run out, before `before`, `limit` at most, in one short step that
    /// waits for no row another request holds: how many it deleted.
    async fn delete_expired_clients(&self, before: DateTime<Utc>, limit: u32) -> Result<u64, StoreError>;
    /// Deletes the assertions remembered that ran out before `before`, `limit` at most, the same way.
    async fn delete_expired_assertions(&self, before: DateTime<Utc>, limit: u32) -> Result<u64, StoreError>;
}

/// This method's part of the suite every store must pass ([`crate::store::testing`]).
#[cfg(feature = "testing")]
#[path = "tests/store.rs"]
pub mod testing;
