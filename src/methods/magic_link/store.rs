//! What only links keep, in tables of their own: a user's link tokens, as their hashes, and the PKCE flows a
//! link's code is traded in. A link is either a sign-in's or a confirmation's (`confirmation`). A user's
//! links wait side by side until one is used.

use async_trait::async_trait;
use jiff::Timestamp;
use uuid::Uuid;

use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::methods::NotUsed;
use crate::store::Grant;

/// The PKCE half of a link: the challenge the code will be traded against.
#[derive(Debug, Clone)]
pub struct NewFlow {
    /// Its id.
    pub id: Uuid,
    /// The app's PKCE challenge (S256).
    pub code_challenge: Secret<String>,
}

/// A try at a link's code: whose flow it is, when the code was issued, and what the try found.
#[derive(Debug, Clone)]
pub struct CodeTry {
    /// The user whose flow it is.
    pub user: User,
    /// When its link was opened: None while it is not.
    pub code_issued_at: Option<Timestamp>,
    /// For a link asked for to prove the user again, the session that asked: the only one it is traded with.
    pub asked_by: Option<Uuid>,
    /// What the try found.
    pub outcome: CodeOutcome,
}

/// What a try at a link's code found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeOutcome {
    /// The verifier fits the challenge; the code is not used up yet.
    Verified,
    /// It does not: the code is used up by this try.
    WrongVerifier,
    /// The code was used before (traded, or tried with a wrong verifier): the session it made is ended.
    UsedBefore,
}

/// A link's token found: whose it is, and when it was saved.
#[derive(Debug, Clone)]
pub struct LinkToken {
    /// The user whose link it is.
    pub user: User,
    /// When the token was saved.
    pub saved_at: Timestamp,
}

/// What follows a link's token being used up, in the same transaction.
#[derive(Debug, Clone)]
pub enum AfterLink {
    /// What the core grants: a session, or what stands for one.
    Session(Grant),
    /// The auth code of the link's flow is issued: only its hash is kept. With the entry of the audit log
    /// that says so, written in the same step.
    AuthCode(Secret<String>, AuditEntry),
}

/// What became of a link's token.
#[derive(Debug, Clone)]
pub enum Redeemed {
    /// It was used up, and what the core granted was made for this user.
    Session(Box<User>),
    /// It was used up, and the auth code of its flow issued.
    AuthCode,
    /// The link was for a code, and no flow is waiting for one: nothing was used up.
    NoFlow,
    /// The user no longer has its address as a way in: nothing was used up.
    WayInRemoved,
}

/// What e-mailed links keep: a user's link tokens, and their PKCE flows. Each backend implements it.
#[async_trait]
pub trait MagicLinkStore: Send + Sync {
    /// Keeps a new link, by its token's hash, with its flow if any, and leaves the user's links before it as
    /// they are. It stamps the user's last e-mail, but for a link asked for to prove the user again
    /// (`again`, the session that asked), which is outside the address's interval, and its flow bound to
    /// that session. `entry` is an admin's link's, written in the audit log in the same step; an e-mailed
    /// one's says that it was sent, which is after it.
    // The arguments are what is kept of the link, and its entry.
    #[allow(clippy::too_many_arguments)]
    async fn save_link_token(
        &self,
        user: &User,
        confirmation: bool,
        token_hash: &Secret<String>,
        flow: Option<NewFlow>,
        again: Option<Uuid>,
        now: Timestamp,
        entry: Option<AuditEntry>,
    ) -> Result<(), StoreError>;
    /// The token of this hash and kind, with its user, if it is there.
    async fn link_token(
        &self,
        confirmation: bool,
        token_hash: &Secret<String>,
    ) -> Result<Option<LinkToken>, StoreError>;
    /// Uses the token up, once, with the user's other links: None when it is no longer there. `confirm`
    /// confirms the address too. Nothing is used up if the user no longer has its address as a way in
    /// (`WayInRemoved`), decided under the user's lock. A grant that signs in ([`Grant::signs_in`]) also clears
    /// the user's `email_sent_at`: the address's interval is over.
    async fn redeem_link_token(
        &self,
        confirmation: bool,
        token_hash: &Secret<String>,
        confirm: bool,
        then: AfterLink,
        now: Timestamp,
    ) -> Result<Option<Redeemed>, StoreError>;
    /// A try at a link's code, decided under the flow's lock before anything else: `verifies` says whether
    /// the challenge kept is the verifier's, and a code tried with a wrong one is used up, so a code allows
    /// one guess. A code used before is refused, and the session it made, if any, ended (RFC 6749 section
    /// 4.1.2), which the audit log is told in the same step ([`AuditEntry::session_ended`],
    /// [`crate::methods::CODE_REUSED`]). None when no flow has this code.
    async fn try_auth_code(
        &self,
        auth_code_hash: &Secret<String>,
        verifies: &(dyn Fn(Secret<String>) -> bool + Sync),
        now: Timestamp,
    ) -> Result<Option<CodeTry>, StoreError>;
    /// Uses the code up, once, and makes what is granted (a session, mostly): `Gone` when the code is no longer there or was
    /// used, and then the session it made is ended, as [`MagicLinkStore::try_auth_code`] ends it;
    /// `WayInRemoved`, using nothing up, when the user no longer has its address as a way in, decided under
    /// the user's lock. A grant that signs in clears `email_sent_at`, as a link's does.
    async fn redeem_auth_code(
        &self,
        auth_code_hash: &Secret<String>,
        grant: Grant,
        now: Timestamp,
    ) -> Result<Result<User, NotUsed>, StoreError>;
    /// Deletes link tokens saved before `saved_before`, `limit` at most, in one short step that waits
    /// for no row another request holds: how many it deleted.
    async fn delete_expired_links(&self, saved_before: Timestamp, limit: u32) -> Result<u64, StoreError>;
    /// The same, for flows whose link was never opened, made before `unopened_before`, and flows whose
    /// code was issued before `code_issued_before`, traded or not.
    async fn delete_expired_flows(
        &self,
        unopened_before: Timestamp,
        code_issued_before: Timestamp,
        limit: u32,
    ) -> Result<u64, StoreError>;
}

/// This method's part of the suite every store must pass ([`crate::store::testing`]).
#[cfg(feature = "testing")]
#[path = "tests/store.rs"]
pub mod testing;
