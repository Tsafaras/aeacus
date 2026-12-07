//! Where users, their ways in, sessions and the audit log are kept: the core's traits. What only one way to sign in
//! keeps is that method's own trait (`methods::*::store`); a backend implements both kinds.
//!
//! Each method of a store is one atomic step: where single use matters (a link, a code, a refresh
//! token), the store decides it, under its own locks.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::core::model::{ADMIN, AmrEntry, Ban, Identity, Json, Ticket, User};
use crate::core::secret::Secret;

#[cfg(feature = "postgres")]
pub mod postgres;
#[cfg(feature = "sqlite")]
pub mod sqlite;
#[cfg(feature = "testing")]
#[path = "../tests/store.rs"]
pub mod testing;

/// The numbered steps that make and change one owner's tables (the core's, or a method's), for one
/// backend: step 1 is the first. A step once released is never changed; a change is a step added.
#[derive(Debug, Clone, Copy)]
pub struct Migrations {
    /// Whose tables they are: `core`, or a method's name.
    pub owner: &'static str,
    /// Each step's SQL, in order.
    pub steps: &'static [&'static str],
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
}

/// What a proof's use makes, in the step that uses it up. A method's store passes it on as it is
/// given: the core decides which.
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
    },
}

impl Grant {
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

/// A session as the store keeps it: a row of `sessions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// Its id.
    pub id: Uuid,
    /// How it was authenticated, newest first.
    pub steps: Vec<AmrEntry>,
    /// When it was made.
    pub created_at: DateTime<Utc>,
    /// When it was last renewed, if ever.
    pub refreshed_at: Option<DateTime<Utc>>,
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
    pub made_before: DateTime<Utc>,
    /// A session last used before this time went unused too long.
    pub used_before: DateTime<Utc>,
}

impl Outlived {
    /// Which limit a session is past, for the audit log: None while it is good.
    pub fn which(&self, created_at: DateTime<Utc>, refreshed_at: Option<DateTime<Utc>>) -> Option<&'static str> {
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
    /// The roles it holds from the start ([`User::roles`]).
    pub roles: Vec<String>,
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
    /// `Some(Ban::None)` lifts a ban. A ban set ends the user's sessions in the same step.
    pub ban: Option<Ban>,
    /// The roles the user holds from now on, in place of those it held.
    pub roles: Option<Vec<String>>,
    /// Asked by a signed-in admin: a change that would leave no admin is not made
    /// ([`Changed::LastAdmin`]).
    pub keep_an_admin: bool,
}

impl UserChange {
    /// Whether `user`, an admin not banned, is still one at `now` once the change is made.
    pub fn leaves_admin(&self, user: &User, now: DateTime<Utc>) -> bool {
        let holds = |roles: &Vec<String>| roles.iter().any(|role| role == ADMIN);
        holds(self.roles.as_ref().unwrap_or(&user.roles)) && !self.ban.unwrap_or(user.ban).is_on(now)
    }
}

/// What became of a change to a user, or of its deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Changed<T> {
    /// It was done.
    Done(T),
    /// There is no such user.
    NotFound,
    /// The user is the last admin not banned, and would be one no longer: nothing was changed.
    LastAdmin,
}

impl<T> Changed<T> {
    /// What was done, if it was.
    pub fn done(self) -> Option<T> {
        match self {
            Self::Done(done) => Some(done),
            _ => None,
        }
    }
}

/// Where a page of users starts: after the user made at this time with this id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserAfter {
    /// When that user was made.
    pub created_at: DateTime<Utc>,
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

/// What of the core's has run out and may be deleted: each a kind of row and the time it ran out
/// before. The times are [`crate::core::expiry::rules`]'s to work out; a store only compares. What a
/// method keeps, its own store trait deletes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expired {
    /// Refresh tokens revoked before this time.
    RevokedRefreshTokens {
        /// Revoked before this.
        revoked_before: DateTime<Utc>,
    },
    /// Sessions that have no refresh token left.
    SessionsWithoutRefreshToken,
    /// Sessions past a limit of their age.
    Sessions(Outlived),
    /// Audit entries written before this time.
    AuditEntries {
        /// Written before this.
        written_before: DateTime<Utc>,
    },
    /// Users made by signing up, never confirmed, last e-mailed before this time.
    UnconfirmedSignUps {
        /// Last e-mailed before this.
        emailed_before: DateTime<Utc>,
    },
    /// Tickets for a second step made before this time.
    Tickets {
        /// Made before this.
        made_before: DateTime<Utc>,
    },
}

/// The users.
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
    async fn create_user(&self, new: NewUser, now: DateTime<Utc>) -> Result<Option<User>, StoreError>;
    /// The user changed, in one step under its lock. With [`UserChange::keep_an_admin`], nothing is
    /// changed when the user is an admin not banned at `now`, the change would make it one no longer
    /// (its role taken, or a ban set), and no other such admin is left: steps that ask so go one at a
    /// time, so of two admins removing each other at once, one is refused.
    async fn update_user(&self, id: Uuid, change: UserChange, now: DateTime<Utc>) -> Result<Changed<User>, StoreError>;
    /// The user deleted, and everything of it. With `keep_an_admin`, not the last admin not banned at
    /// `now`, decided as [`Users::update_user`] decides it.
    async fn delete_user(&self, id: Uuid, keep_an_admin: bool, now: DateTime<Utc>) -> Result<Changed<()>, StoreError>;
    /// Gives the user the role [`crate::core::model::ADMIN`] if no admin not banned at `now` is
    /// there, in one step that waits for those that might remove the last: whether it did. Of two at
    /// once, one makes the first admin.
    async fn make_first_admin(&self, id: Uuid, now: DateTime<Utc>) -> Result<bool, StoreError>;
    /// Claims the address's interval for an e-mail in one statement: stamps `email_sent_at` with `now`
    /// unless one was sent within `interval`, so of two requests at once one has it. The stamp is kept
    /// only if `allowed` (the hour's allowance) then says so, asked under the row's lock: a request
    /// refused by one limit uses up neither.
    async fn claim_email(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
        interval: chrono::Duration,
        allowed: &(dyn Fn() -> bool + Sync),
    ) -> Result<EmailClaim, StoreError>;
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
    /// each named by its hash. With the swap, the session takes `account_role` when one is named. A
    /// session past a limit of its age (`outlived`) is ended in the same step and given no token; reuse
    /// is told first.
    async fn rotate_refresh_token(
        &self,
        token_hash: &Secret<String>,
        replacement_hash: &Secret<String>,
        account_role: Option<&str>,
        reuse_interval: chrono::Duration,
        outlived: Outlived,
        now: DateTime<Utc>,
    ) -> Result<Rotation, StoreError>;
    /// Ends sessions of the user, with their refresh tokens: how many.
    async fn sign_out(&self, user_id: Uuid, session_id: Uuid, scope: SignOutScope) -> Result<u64, StoreError>;
    /// Claims sessions that ended, to tell the host's back ends of: `limit` at most, those never
    /// claimed first, and none claimed at or after `claimed_before`. Each is marked claimed at `now`
    /// and the claim counted, in one step, so that of two servers at once one tells of a session.
    /// Every session a step of the store ends is one, however it ended: signed out, reused, past a
    /// limit, given way, or gone with its user.
    async fn claim_ended(
        &self,
        now: DateTime<Utc>,
        claimed_before: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<Ended>, StoreError>;
    /// Forgets sessions that ended: told of, or given up on.
    async fn forget_ended(&self, session_ids: &[Uuid]) -> Result<(), StoreError>;
    /// Users who have a session made at or before `made_by`, `limit` at most, in no order: whose
    /// sessions an admin ending everyone's ends, a user at a time, each under its own lock.
    async fn signed_in_users(&self, made_by: DateTime<Utc>, limit: u32) -> Result<Vec<Uuid>, StoreError>;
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
    /// `sign_up` is the first admin ([`Users::make_first_admin`]), its roles holding
    /// [`crate::core::model::ADMIN`]: the step makes nothing if an admin not banned at `now` is there
    /// by then, decided as `make_first_admin` decides it.
    pub first_admin: bool,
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
    /// How many sessions that ended.
    pub sessions_ended: u64,
    /// Whether the step made the user ([`Link::sign_up`]).
    pub signed_up: bool,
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
    /// gone.
    async fn add_identity(
        &self,
        user_id: Uuid,
        kind: &str,
        subject: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<Identity>, StoreError>;
    /// Removes a way in of a user's, under the user's lock, never its last.
    async fn remove_identity(&self, user_id: Uuid, id: Uuid) -> Result<Removal, StoreError>;
    /// The linking step of a method that vouches for an address, one atomic step under the user's lock,
    /// decided by what holds under it: the account is the user's way in already, and only the grant is
    /// made; or the user's address is `link.email`, and the account is added, after, if the address was
    /// never confirmed, confirming it and removing every session and every other way in the user had.
    /// With [`Link::sign_up`], the user is made first, in the same step, its address its first way in
    /// and the account its second: of two at once, one makes the user; with [`Link::first_admin`],
    /// only while no admin is there. None, making nothing, when none
    /// of these holds any longer, or the account is another user's.
    async fn link_identity(&self, link: Link, grant: Grant, now: DateTime<Utc>) -> Result<Option<Linked>, StoreError>;
}

/// The audit log.
#[async_trait]
pub trait AuditLog: Send + Sync {
    /// Writes an entry of the audit log.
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
