//! Where users, their ways in, sessions and the audit log are kept: the core's traits. What only one way to sign in
//! keeps is that method's own trait (`methods::*::store`); a backend implements both kinds.
//!
//! Each method of a store is one atomic step: where single use matters (a link, a code, a refresh
//! token), the store decides it, under its own locks.

#[cfg(any(feature = "postgres", feature = "sqlite"))]
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use jiff::Timestamp;
use uuid::Uuid;

use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::language::Language;
use crate::core::model::{AmrEntry, Ban, Identity, Json, Ticket, User};
use crate::core::secret::Secret;

#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "sqlite")]
pub mod sqlite;
#[cfg(feature = "testing")]
#[path = "../tests/store.rs"]
pub mod testing;
#[cfg(any(feature = "postgres", feature = "sqlite"))]
mod trace;

/// A failure that is no answer of the database's: it could not be asked (no connection, or none free in
/// time), or the answer could not be read.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
fn unanswered(error: &sqlx::Error) -> StoreError {
    match error {
        sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::Io(_) => {
            StoreError::Unavailable(error.to_string())
        }
        _ => StoreError::Other(error.to_string()),
    }
}

/// The numbered steps that make and change one owner's tables (the core's, or a method's), for one
/// backend: step 1 is the first. A step once released is never changed; a change is a step added.
#[derive(Debug, Clone, Copy)]
pub struct Migrations {
    /// Whose tables they are: `core`, or a method's name.
    pub owner: &'static str,
    /// Each step's SQL, in order.
    pub steps: &'static [&'static str],
}

/// A step a database has yet to take: whose it is, its number, and its SQL.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
type Step = (&'static str, usize, &'static str);

/// The steps that are not recorded, the core's first, each set's in order: what `migrate` applies and
/// `pending` counts. `recorded` is the last step recorded of each owner. Refused, for a database migrated by
/// a newer build, when that is a step this build does not know.
#[cfg(any(feature = "postgres", feature = "sqlite"))]
fn missing(
    core: &Migrations,
    methods: &[Migrations],
    recorded: &HashMap<String, usize>,
) -> Result<Vec<Step>, StoreError> {
    let mut missing = Vec::new();
    for set in std::iter::once(core).chain(methods) {
        let done = recorded.get(set.owner).copied().unwrap_or(0);
        if done > set.steps.len() {
            return Err(StoreError::Other(format!(
                "the database has step {done} of {} recorded, and this build knows {}: it was migrated by a newer \
                 one",
                set.owner,
                set.steps.len()
            )));
        }
        let steps = set.steps.iter().enumerate().skip(done);
        missing.extend(steps.map(|(index, step)| (set.owner, index + 1, *step)));
    }
    Ok(missing)
}

/// A session to make: its ids are chosen before it is stored, because its token is signed first.
#[derive(Debug, Clone)]
pub struct NewSession {
    /// Its id, a token's `sid`.
    pub id: Uuid,
    /// The user it is for.
    pub user_id: Uuid,
    /// The hash of its first refresh token: the store never sees the token.
    pub refresh_token_hash: Secret<String>,
    /// How it was authenticated, newest first: its first step, and before it the second if one was made.
    pub steps: Vec<AmrEntry>,
    /// The role its client named: kept with the session, and told to the hook at every token of it.
    pub account_role: Option<String>,
    /// The most sessions the user may have, this one among them, if the host set a limit
    /// ([`crate::core::config::AuthConfig::max_sessions`]). The sessions past it, those last used
    /// longest ago, are ended in the step that makes this one, under the user's lock, each with an
    /// audit entry (`session_ended`, `too_many_sessions`): only the store knows which they are.
    pub limit: Option<u32>,
    /// Where it is opened from, as far as the host keeps it.
    pub seen: Seen,
    /// The language its request asked for, of those the host has: kept as the user's in the same step, if the
    /// user has none.
    pub language: Option<Language>,
    /// Its entry in the audit log, written in the step that makes it.
    pub entry: AuditEntry,
}

/// What is kept of where a session was last used from, its sign-in or its latest renewal: each only
/// if the host turned it on ([`crate::core::config::AuthConfig::session_device_name`],
/// [`crate::core::config::AuthConfig::session_address`]). Both are what the client says of itself: shown
/// to the user, compared only to tell it of a sign-in from somewhere new
/// ([`crate::core::service::Core::notify_attempt`]), never to decide anything, and deleted with the session.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seen {
    /// What the session is on: a browser and a system ([`crate::core::audit::Device::name`]).
    pub device_name: Option<String>,
    /// The client's address, whole.
    pub address: Option<IpAddr>,
}

/// A ticket to make: what a first step leaves for the second ([`crate::core::model::Ticket`]).
#[derive(Debug, Clone)]
pub struct NewTicket {
    /// The hash of its token: the store never sees the token.
    pub token_hash: Secret<String>,
    /// The user who made the first step.
    pub user_id: Uuid,
    /// The session both steps are added to, when the first was made while signed in.
    pub session_id: Option<Uuid>,
    /// The first step.
    pub step: AmrEntry,
    /// The role the first step's client named.
    pub account_role: Option<String>,
    /// Its entry in the audit log, written in the step that makes it.
    pub entry: AuditEntry,
}

/// What a proof's use makes, in the step that uses it up, with the audit entry that says so. A method's
/// store passes it on as it is given: the core decides which.
#[derive(Debug, Clone)]
pub enum Grant {
    /// A session: the proof was all that was asked.
    Session(NewSession),
    /// No session: the user has a second step to make first.
    Ticket(NewTicket),
    /// Steps added to a session that exists, newest first, each in place of its method's step before.
    /// Nothing is made, and the proof is not used up, if the session is no longer there.
    Steps {
        /// The session's user.
        user_id: Uuid,
        /// The session they are added to.
        session_id: Uuid,
        /// The steps, newest first.
        steps: Vec<AmrEntry>,
        /// Their entry in the audit log, written in the step that adds them.
        entry: AuditEntry,
    },
}

impl Grant {
    /// Whether it signs the user in: a session, or the ticket for one. Not steps added to a session that
    /// exists, nor the ticket for them: a proof made again.
    pub fn signs_in(&self) -> bool {
        match self {
            Self::Session(_) => true,
            Self::Ticket(ticket) => ticket.session_id.is_none(),
            Self::Steps { .. } => false,
        }
    }
    /// The user it is made for.
    pub fn user_id(&self) -> Uuid {
        match self {
            Self::Session(session) => session.user_id,
            Self::Ticket(ticket) => ticket.user_id,
            Self::Steps { user_id, .. } => *user_id,
        }
    }

    /// The session it makes, if it makes one.
    pub fn new_session(&self) -> Option<Uuid> {
        match self {
            Self::Session(session) => Some(session.id),
            _ => None,
        }
    }

    /// Its entry in the audit log, written in the step that makes it.
    pub fn entry(&self) -> &AuditEntry {
        match self {
            Self::Session(session) => &session.entry,
            Self::Ticket(ticket) => &ticket.entry,
            Self::Steps { entry, .. } => entry,
        }
    }
}

/// Whose a refresh token is: its user, and the session it renews.
#[derive(Debug, Clone)]
pub struct RefreshTokenOwner {
    /// The session's user.
    pub user: User,
    /// The session the token renews.
    pub session_id: Uuid,
    /// The role the session holds.
    pub account_role: Option<String>,
}

/// What became of a refresh token traded for its replacement.
#[derive(Debug, Clone)]
pub enum Rotation {
    /// The replacement is the session's current token now.
    Issued,
    /// Reuse: the session is ended, its refresh tokens with it.
    AlreadyUsed,
    /// The session had outlived a limit ([`Outlived::which`] says which): it is ended, as by reuse.
    Ended(&'static str),
    /// No such token: it never was, or was deleted long after its use.
    NotFound,
}

impl Rotation {
    /// What the audit log says of it, made from a renewal's entry and written in the same step: a session
    /// ended is told as the refusal it is. None for a token there is not, which changed nothing.
    pub fn entry(&self, renewed: AuditEntry) -> Option<AuditEntry> {
        let (action, reason) = match self {
            Self::Issued => return Some(renewed),
            Self::AlreadyUsed => ("refresh_token_reuse_detected", "refresh_token_reused"),
            Self::Ended(which) => ("token_refresh_refused", *which),
            Self::NotFound => return None,
        };
        Some(AuditEntry {
            action,
            reason: Some(reason),
            ..renewed
        })
    }
}

/// A session as the store keeps it: a row of `sessions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// Its id.
    pub id: Uuid,
    /// How it was authenticated, newest first.
    pub steps: Vec<AmrEntry>,
    /// When it was made.
    pub created_at: Timestamp,
    /// When it was last renewed, if ever.
    pub refreshed_at: Option<Timestamp>,
    /// Where it was last used from: the renewal's, else the sign-in's.
    pub seen: Seen,
}

/// A session that ended, by whatever step of the store ended it: kept until the host's back ends are
/// told ([`crate::core::logout`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    /// The session that ended.
    pub session_id: Uuid,
    /// Its user.
    pub user_id: Uuid,
    /// How often telling of it was claimed, this time among them.
    pub tries: u32,
}

/// The limits of a session's age, as times: a session made before the one, or last used (renewed, or
/// made if never renewed) before the other, has ended. The times are the core's to work out
/// ([`crate::core::config::AuthConfig::outlived`]); a store only compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outlived {
    /// A session made before this time is too old.
    pub made_before: Timestamp,
    /// A session last used before this time went unused too long.
    pub used_before: Timestamp,
}

impl Outlived {
    /// Which limit a session is past, for the audit log: None while it is good.
    pub fn which(&self, created_at: Timestamp, refreshed_at: Option<Timestamp>) -> Option<&'static str> {
        if created_at < self.made_before {
            Some("session_too_old")
        } else if refreshed_at.unwrap_or(created_at) < self.used_before {
            Some("session_unused")
        } else {
            None
        }
    }
}

/// A user to make: its id is chosen before it is stored.
#[derive(Debug, Clone)]
pub struct NewUser {
    /// Its id.
    pub id: Uuid,
    /// Its address.
    pub email: String,
    /// Whether its address is confirmed from the start.
    pub confirmed: bool,
    /// What the user says of itself.
    pub user_metadata: Json,
    /// What the host and an admin say of it.
    pub app_metadata: Json,
    /// Its ban, if it is made banned.
    pub ban: Ban,
    /// Made by signing up, not by an admin: deleted if never confirmed ([`Expired::UnconfirmedSignUps`]).
    pub signed_up: bool,
}

/// A change to a user. In the metadata, a key with `null` is removed and any other is set.
#[derive(Debug, Clone, Default)]
pub struct UserChange {
    /// Keys of the user's own metadata to set or remove.
    pub user_metadata: Option<Json>,
    /// Keys of the host's metadata to set or remove.
    pub app_metadata: Option<Json>,
    /// Confirms the address, if it is not confirmed yet.
    pub confirm: bool,
    /// The language of the user's e-mails: `Some(None)` forgets it.
    pub language: Option<Option<Language>>,
    /// `Some(Ban::None)` lifts a ban. A ban set ends the user's sessions in the same step.
    pub ban: Option<Ban>,
}

/// Where a page of users starts: after the user made at this time with this id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserAfter {
    /// When that user was made.
    pub created_at: Timestamp,
    /// That user's id, which orders users made at the same time.
    pub id: Uuid,
}

/// Which of a user's sessions a sign-out ends: all, the one named, or all but it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignOutScope {
    /// All of the user's sessions.
    Global,
    /// The session named.
    Local,
    /// All but the session named.
    Others,
}

impl SignOutScope {
    /// What the audit log says of a sign-out that ended this many sessions, written in the same step:
    /// how many, none among them, unless the one was named. None when the one named is not there.
    pub fn entry(self, entry: AuditEntry, ended: u64) -> Option<AuditEntry> {
        match self {
            Self::Local => (ended > 0).then_some(entry),
            Self::Global | Self::Others => Some(entry.with("sessions_ended", ended)),
        }
    }
}

/// What of the core's has run out and may be deleted: each a kind of row and the time it ran out
/// before. The times are [`crate::core::expiry::rules`]'s to work out; a store only compares. What a
/// method keeps, its own store trait deletes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expired {
    /// Refresh tokens revoked before this time.
    RevokedRefreshTokens {
        /// Revoked before this.
        revoked_before: Timestamp,
    },
    /// Sessions that have no refresh token left.
    SessionsWithoutRefreshToken,
    /// Sessions past a limit of their age.
    Sessions(Outlived),
    /// Audit entries written before this time.
    AuditEntries {
        /// Written before this.
        written_before: Timestamp,
    },
    /// Users made by signing up, never confirmed, last e-mailed before this time.
    UnconfirmedSignUps {
        /// Last e-mailed before this.
        emailed_before: Timestamp,
    },
    /// Tickets for a second step made before this time.
    Tickets {
        /// Made before this.
        made_before: Timestamp,
    },
}

/// The users. A step given an `entry` writes it in the audit log if it is done, and not otherwise.
#[async_trait]
pub trait Users: Send + Sync {
    /// The user of this id.
    async fn user_by_id(&self, id: Uuid) -> Result<Option<User>, StoreError>;
    /// The user whose address this is, whether or not the address is still a way in: what a method that
    /// vouches for an address matches by. A method that signs in by the address finds its user by its
    /// identity ([`Identities::user_by_identity`]).
    async fn user_by_email(&self, email: &str) -> Result<Option<User>, StoreError>;
    /// Up to `limit` users whose address holds `email` as written, its `%` and `_` no wildcards (`""`
    /// holds in every address), in one order on every call: newest first, then by id, highest first.
    /// With `after`, those that come after that user in the order. And how many users hold `email`, in
    /// all.
    async fn list_users(
        &self,
        email: &str,
        after: Option<UserAfter>,
        limit: u64,
    ) -> Result<(Vec<User>, u64), StoreError>;
    /// The user made, with its address as its first way in (an identity of kind
    /// [`crate::core::model::EMAIL`]), or None when the address is taken.
    async fn create_user(&self, new: NewUser, now: Timestamp, entry: AuditEntry) -> Result<Option<User>, StoreError>;
    /// Changes the user, in one step under its lock. A change to its own metadata that would leave more
    /// than `most` bytes of it, the whole once merged, as compact JSON, saves no part of itself: of changes
    /// at once, none passes the limit with another. A change to anything else is not held to it, so that a
    /// user past a limit since lowered can still be banned.
    async fn update_user(
        &self,
        id: Uuid,
        change: UserChange,
        most: u32,
        now: Timestamp,
        entry: AuditEntry,
    ) -> Result<Changed, StoreError>;
    /// Whether there was one to delete.
    async fn delete_user(&self, id: Uuid, entry: AuditEntry) -> Result<bool, StoreError>;
    /// Claims the address's interval for an e-mail in one statement: stamps `email_sent_at` with `now`
    /// unless one was sent within `interval`, so of two requests at once one has it. The stamp is kept
    /// only if `allowed` (the hour's allowance) then says so, asked under the row's lock: a request
    /// refused by one limit uses up neither.
    async fn claim_email(
        &self,
        id: Uuid,
        now: Timestamp,
        interval: Duration,
        allowed: &(dyn Fn() -> bool + Sync),
    ) -> Result<EmailClaim, StoreError>;
}

/// What became of a change to a user.
#[derive(Debug, Clone)]
pub enum Changed {
    /// It was made: the user as it is now.
    User(Box<User>),
    /// There is no such user.
    NoUser,
    /// The user's own metadata would be larger than it may be: nothing was changed.
    TooLarge,
}

impl Changed {
    /// The user, if it was changed.
    pub fn user(self) -> Option<User> {
        match self {
            Self::User(user) => Some(*user),
            Self::NoUser | Self::TooLarge => None,
        }
    }
}

/// What became of a claim on an address's e-mail interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailClaim {
    /// The address's interval is this e-mail's.
    Claimed,
    /// An e-mail went to the address within the interval.
    TooSoon,
    /// The hour's allowance is spent; the interval is left as it was.
    OverAllowance,
}

/// Sessions and their refresh tokens. A session is made, or given a step, by the method whose proof it
/// uses up, in the same step ([`Grant`]): see each method's store.
#[async_trait]
pub trait Sessions: Send + Sync {
    /// A session as it is kept, whatever its age: None when there is no such session.
    async fn session(&self, session_id: Uuid) -> Result<Option<Kept>, StoreError>;
    /// A user's sessions as they are kept, whatever their age, the newest made first.
    async fn sessions(&self, user_id: Uuid) -> Result<Vec<Kept>, StoreError>;
    /// The ticket a first step left, found by its token's hash. The second step's store uses it up, in
    /// the step that makes the session.
    async fn ticket(&self, token_hash: &Secret<String>) -> Result<Option<Ticket>, StoreError>;
    /// Whose refresh token this is, found by the token's hash.
    async fn refresh_token_owner(&self, token_hash: &Secret<String>) -> Result<Option<RefreshTokenOwner>, StoreError>;
    /// Swaps a refresh token for `replacement`, or detects its reuse (the rules: see the Postgres store),
    /// each named by its hash. A used token is given a sibling only before `reuse_interval` has passed
    /// since its first use: with none, never. With the swap, the session takes `account_role` when one is named, and
    /// `seen` in place of what was kept of where it was last used from, nothing for nothing. A
    /// session past a limit of its age (`outlived`) is ended in the same step and given no token; reuse
    /// is told first. `entry` is a renewal's: what is written of what was done is [`Rotation::entry`]'s to
    /// say.
    // What the session takes with the swap, and the limits it is held to.
    #[allow(clippy::too_many_arguments)]
    async fn rotate_refresh_token(
        &self,
        token_hash: &Secret<String>,
        replacement_hash: &Secret<String>,
        account_role: Option<&str>,
        seen: &Seen,
        reuse_interval: Duration,
        outlived: Outlived,
        now: Timestamp,
        entry: AuditEntry,
    ) -> Result<Rotation, StoreError>;
    /// Ends sessions of the user, with their refresh tokens: how many. What is written of it, made from
    /// `entry`, is [`SignOutScope::entry`]'s to say.
    async fn sign_out(
        &self,
        user_id: Uuid,
        session_id: Uuid,
        scope: SignOutScope,
        entry: AuditEntry,
    ) -> Result<u64, StoreError>;
    /// Claims sessions that ended, to tell the host's back ends of: `limit` at most, those never
    /// claimed first, and none claimed at or after `claimed_before`. Each is marked claimed at `now`
    /// and the claim counted, in one step, so that of two servers at once one tells of a session.
    /// Every session a step of the store ends is one, however it ended: signed out, reused, past a
    /// limit, given way, or gone with its user.
    async fn claim_ended(
        &self,
        now: Timestamp,
        claimed_before: Timestamp,
        limit: u32,
    ) -> Result<Vec<Ended>, StoreError>;
    /// Forgets sessions that ended: told of, or given up on.
    async fn forget_ended(&self, session_ids: &[Uuid]) -> Result<(), StoreError>;
    /// Users who have a session made at or before `made_by`, `limit` at most, in no order: whose
    /// sessions an admin ending everyone's ends, a user at a time, each under its own lock.
    async fn signed_in_users(&self, made_by: Timestamp, limit: u32) -> Result<Vec<Uuid>, StoreError>;
}

/// What became of a way in asked to be removed.
#[derive(Debug, Clone)]
pub enum Removal {
    /// Removed, from this user.
    Removed(Identity, Box<User>),
    /// The user has no such way in.
    NotFound,
    /// It is the user's last: kept.
    Last,
}

/// A sign-in by a method that vouches for an address, to link: the account at the method, and the
/// address it was matched by, if it was not matched by the account.
#[derive(Debug, Clone)]
pub struct Link {
    /// The method's name.
    pub kind: String,
    /// The account at the method, as the method knows it.
    pub subject: String,
    /// The address, verified by the method, that matched the user.
    pub email: Option<String>,
    /// The user to make first, with `email` as its address, when the core found no user with the
    /// account or the address: the step then makes nothing if the address has a user by now.
    pub sign_up: Option<NewUser>,
}

/// What the linking step did.
#[derive(Debug, Clone)]
pub struct Linked {
    /// The user the account is a way in of now.
    pub user: User,
    /// The account at the method, when it was not a way in of the user's before.
    pub added: Option<Identity>,
    /// The ways in the user had before, when the method's proof confirmed its address.
    pub removed: Vec<Identity>,
    /// How many sessions that ended; None when it did not confirm the address, which ends none.
    pub sessions_ended: Option<u64>,
    /// Whether the step made the user ([`Link::sign_up`]).
    pub signed_up: bool,
}

impl Linked {
    /// What the audit log says of the step, made from the entry of what it granted and written in the
    /// same step, in this order: the user made, what was granted, each way in removed, the one added. A
    /// user just made was given its ways in, which is no change to them.
    pub fn entries(&self, granted: &AuditEntry) -> Vec<AuditEntry> {
        let granted = granted.clone();
        if self.signed_up {
            // With the method and the provider, which is what a sign-in's entry and this one share.
            let mut made = AuditEntry {
                action: "signed_up",
                ..granted.clone()
            };
            made.details.retain(|name, _| name == "method" || name == "provider");
            return vec![made, granted];
        }
        let changed = |action, by: &str, identity: &Identity| {
            let entry = AuditEntry {
                action,
                details: Json::new(),
                ..granted.clone()
            };
            entry.with("by", by).about(identity)
        };
        let removed = self.removed.iter();
        let removed = removed.map(|identity| changed("identity_removed", "address_confirmed", identity));
        let added = self.added.iter();
        let added = added.map(|identity| changed("identity_added", "sign_in", identity));
        let changes: Vec<AuditEntry> = removed.chain(added).collect();
        let granted = match self.sessions_ended {
            Some(ended) => granted.with("sessions_ended", ended),
            None => granted,
        };
        std::iter::once(granted).chain(changes).collect()
    }
}

/// A user's ways in. Each kind is one owner's: [`crate::core::model::EMAIL`] the core's, every other the
/// method of that name's, which adds and finds its own only.
#[async_trait]
pub trait Identities: Send + Sync {
    /// The user that has this way in.
    async fn user_by_identity(&self, kind: &str, subject: &str) -> Result<Option<User>, StoreError>;
    /// A user's ways in, oldest first.
    async fn identities(&self, user_id: Uuid) -> Result<Vec<Identity>, StoreError>;
    /// Adds a way in to a user, under the user's lock: None when it is a user's already, or the user is
    /// gone. `entry` is written about the way in added ([`AuditEntry::about`]).
    async fn add_identity(
        &self,
        user_id: Uuid,
        kind: &str,
        subject: &str,
        now: Timestamp,
        entry: AuditEntry,
    ) -> Result<Option<Identity>, StoreError>;
    /// Removes a way in of a user's, under the user's lock, never its last. `entry` is written about the
    /// way in removed ([`AuditEntry::about`]).
    async fn remove_identity(&self, user_id: Uuid, id: Uuid, entry: AuditEntry) -> Result<Removal, StoreError>;
    /// The linking step of a method that vouches for an address, one atomic step under the user's lock,
    /// decided by what holds under it: the account is the user's way in already, and only the grant is
    /// made; or the user's address is `link.email`, and the account is added, after, if the address was
    /// never confirmed, confirming it and removing every session and every other way in the user had.
    /// With [`Link::sign_up`], the user is made first, in the same step, its address its first way in
    /// and the account its second: of two at once, one makes the user. None, making nothing, when none
    /// of these holds any longer, or the account is another user's. What is written of it is
    /// [`Linked::entries`]'s to say.
    async fn link_identity(&self, link: Link, grant: Grant, now: Timestamp) -> Result<Option<Linked>, StoreError>;
}

/// The audit log.
#[async_trait]
pub trait AuditLog: Send + Sync {
    /// Writes an entry by itself: of a refusal, or of what no step of the store did (an e-mail sent). An
    /// entry of what a step did is that step's to write.
    async fn record_audit(&self, entry: AuditEntry) -> Result<(), StoreError>;
}

/// What of the core's has run out.
#[async_trait]
pub trait Expiry: Send + Sync {
    /// Deletes rows that have run out, `limit` at most, in one short step that waits for no row another
    /// request holds: how many it deleted. Fewer than `limit` means none are left for now.
    async fn delete_expired(&self, expired: Expired, limit: u32) -> Result<u64, StoreError>;
}

/// The core's store: all of the above, which is what the service holds.
pub trait Store: Users + Identities + Sessions + AuditLog + Expiry {}

impl<T: Users + Identities + Sessions + AuditLog + Expiry + ?Sized> Store for T {}
