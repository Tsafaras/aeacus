//! A user and its session, as the store keeps them and as the API shows them.

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::core::language::Language;
use crate::core::secret::Secret;

/// A JSON object: metadata, a token's claims, an audit entry's details.
pub type Json = Map<String, Value>;

/// The bytes of an object as the crate writes it, compact: a database's own text of it has other spaces.
pub(crate) fn json_size(object: &Json) -> usize {
    // An object can always be written: were it not so, it would be refused as too large.
    serde_json::to_vec(object).map_or(usize::MAX, |json| json.len())
}

/// A user: a row of `users`. The API shows all but two of its fields ([`User::to_json`]): when an e-mail
/// was last sent, and whether the user signed up, are the crate's own.
#[derive(Debug, Clone)]
pub struct User {
    /// Its id, a token's `sub`. Never reassigned.
    pub id: Uuid,
    /// Its address, which the e-mail methods sign it in by.
    pub email: String,
    /// When the address was confirmed.
    pub confirmed_at: Option<Timestamp>,
    /// When an e-mail was last sent to the address, by any method.
    pub email_sent_at: Option<Timestamp>,
    /// When a session was last made for it.
    pub last_sign_in_at: Option<Timestamp>,
    /// What the host and an admin say of it. The user can't change it.
    pub app_metadata: Json,
    /// What the user says of itself: its own to change.
    pub user_metadata: Json,
    /// When it was made.
    pub created_at: Timestamp,
    /// When it was last changed.
    pub updated_at: Timestamp,
    /// Its ban, if an admin set one.
    pub ban: Ban,
    /// Made by signing up, not by an admin.
    pub signed_up: bool,
    /// The language of its e-mails: its first sign-in's since it had none, or the one it chose.
    pub language: Option<Language>,
}

/// A user's ban, as an admin set it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Ban {
    /// None, or lifted.
    #[default]
    None,
    /// Until an admin lifts it.
    NoEnd,
    /// Until this time: a timed ban, which bans no one once it has run out.
    Until(Timestamp),
}

impl Ban {
    /// As a store keeps it: `banned`, and `banned_until`, the zero time (the epoch) for no end.
    pub fn kept(self) -> (bool, Timestamp) {
        match self {
            Self::None => (false, Timestamp::UNIX_EPOCH),
            Self::NoEnd => (true, Timestamp::UNIX_EPOCH),
            Self::Until(until) => (true, until),
        }
    }

    /// The ban a store keeps so.
    pub fn of(banned: bool, until: Timestamp) -> Self {
        match (banned, until == Timestamp::UNIX_EPOCH) {
            (false, _) => Self::None,
            (true, true) => Self::NoEnd,
            (true, false) => Self::Until(until),
        }
    }
}

impl User {
    /// What a client is shown of a user, at `now`: whether it is banned, and how many seconds its ban
    /// has left, 0 for one with no end.
    pub fn to_json(&self, now: Timestamp) -> Value {
        let time = |at: Option<Timestamp>| at.map(|at| at.to_string());
        serde_json::json!({
            "id": self.id,
            "email": self.email,
            "confirmed_at": time(self.confirmed_at),
            "user_metadata": self.user_metadata,
            "app_metadata": self.app_metadata,
            "banned": self.is_banned(now),
            "ban_seconds_left": self.ban_seconds_left(now),
            "language": self.language,
            "last_sign_in_at": time(self.last_sign_in_at),
            "created_at": self.created_at.to_string(),
            "updated_at": self.updated_at.to_string(),
        })
    }

    /// Whether its ban is on at `now`.
    pub fn is_banned(&self, now: Timestamp) -> bool {
        match self.ban {
            Ban::None => false,
            Ban::NoEnd => true,
            Ban::Until(until) => now < until,
        }
    }

    /// The seconds a timed ban has left, rounded up so that one still on never reads 0; 0 for any
    /// other.
    pub fn ban_seconds_left(&self, now: Timestamp) -> i64 {
        match self.ban {
            Ban::Until(until) if now < until => {
                let left = until - now;
                left.as_secs() + i64::from(left.subsec_nanos() > 0)
            }
            _ => 0,
        }
    }

    /// Whether its address was confirmed.
    pub fn is_confirmed(&self) -> bool {
        self.confirmed_at.is_some()
    }
}

/// The kind of the way in that is the user's own address, the core's: the e-mail methods sign in by it.
/// Every other kind is the name of the method that owns it.
pub const EMAIL: &str = "email";

/// A way in a user has: a row of `identities`. A method adds and finds its own kind only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Its id.
    pub id: Uuid,
    /// The user whose way in it is.
    pub user_id: Uuid,
    /// [`EMAIL`], or the name of the method that owns it.
    pub kind: String,
    /// What its method knows it by: the address, a credential's id, an account at a provider.
    pub subject: String,
    /// When it was added.
    pub created_at: Timestamp,
}

impl Identity {
    /// What the user and the admin are shown of it, with the provider it is an account at
    /// ([`crate::core::service::Core::provider_of`]).
    pub fn to_json(&self, provider: Option<&str>) -> Value {
        serde_json::json!({
            "id": self.id,
            "kind": self.kind,
            "provider": provider,
            "subject": self.subject,
            "created_at": self.created_at.to_string(),
        })
    }
}

/// A step of a session's authentication, as the store keeps it, each method's newest: a second step,
/// and a proof made again while signed in, add one, with its own time. A token's `amr` lists the steps'
/// `amr` values, oldest first, and its `auth_time` is the newest step's `at`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AmrEntry {
    /// The method's name ([`crate::methods::SignInMethod::name`]).
    pub method: String,
    /// The method's RFC 8176 value ([`crate::methods::SignInMethod::amr`]).
    pub amr: String,
    /// When it was taken, in seconds since the epoch.
    pub at: i64,
    /// Made while signed in, added to a session that existed: the user proving itself again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub again: bool,
    /// What it counts for.
    #[serde(default, skip_serializing_if = "Factor::is_first")]
    pub factor: Factor,
}

/// What a step of a session counts for.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Factor {
    /// A way in, one factor: asked for a second step if the user has one.
    #[default]
    First,
    /// A second step, after a first: never a way in by itself.
    Second,
    /// A way in that is two factors by itself (a passkey that verified its user): no second step is
    /// asked after it.
    Both,
}

impl Factor {
    fn is_first(&self) -> bool {
        *self == Self::First
    }
}

/// What a first step left for the second, as the store keeps it under its token's hash: whose it is,
/// the first step, and what the session will be for. No session: nothing a host could take for one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    /// The user who made the first step.
    pub user_id: Uuid,
    /// The session both steps are added to, when the first was made while signed in: else a session
    /// is made.
    pub session_id: Option<Uuid>,
    /// The first step.
    pub step: AmrEntry,
    /// The role the first step's client named.
    pub account_role: Option<String>,
    /// When the first step was made: a ticket is good for a few minutes from then.
    pub created_at: Timestamp,
}

/// What a proof got its user ([`crate::core::service::Core::sign_in`]).
#[derive(Debug, Clone)]
pub enum SignedIn {
    /// A session: the proof was all that was asked.
    Session(Box<Session>),
    /// A first step by a user with a second: no session yet, but a ticket to trade for it with the
    /// second step, good for that one thing and for a few minutes.
    SecondStep {
        /// The ticket, shown once: the store keeps its hash.
        ticket: Secret<String>,
        /// The seconds the ticket is good for.
        expires_in: u64,
        /// The second step's name.
        method: &'static str,
        /// The user has none yet and must have one: the ticket is good for turning it on.
        enroll: bool,
    },
    /// A proof made while signed in: a step added to the caller's session, whose tokens say so from
    /// the next renewal.
    Step {
        /// When the step was taken, in seconds since the epoch: the session's new `auth_time`.
        auth_time: i64,
    },
}

impl SignedIn {
    /// The same, of the user as the store's step left it.
    pub(crate) fn of(mut self, user: User) -> Self {
        if let Self::Session(session) = &mut self {
            session.user = user;
        }
        self
    }

    /// The JSON a client is answered with: a session, or `{"second_step", "ticket", "expires_in",
    /// "enroll"}`, or `{"auth_time"}`.
    pub fn to_json(&self) -> Value {
        match self {
            Self::Session(session) => session.to_json(),
            Self::SecondStep {
                ticket,
                expires_in,
                method,
                enroll,
            } => serde_json::json!({
                "second_step": method,
                "ticket": ticket.expose(),
                "expires_in": expires_in,
                "enroll": enroll,
            }),
            Self::Step { auth_time } => serde_json::json!({ "auth_time": auth_time }),
        }
    }
}

/// A session as a client receives it. Not `Debug`-printable in full: the tokens are secrets.
#[derive(Debug, Clone)]
pub struct Session {
    /// The access token, a JWT (RFC 9068).
    pub access_token: Secret<String>,
    /// The seconds the access token is good for.
    pub expires_in: i64,
    /// When the access token runs out, in seconds since the epoch.
    pub expires_at: i64,
    /// The token that renews the session, good once: a renewal answers with the next.
    pub refresh_token: Secret<String>,
    /// The session's user.
    pub user: User,
    /// When it was made or renewed: the time its user is shown as of.
    pub at: Timestamp,
    /// Its steps, newest first, for the host: no answer has them but as the token's `amr`.
    pub steps: Vec<AmrEntry>,
}

impl Session {
    /// The JSON a client is answered with. The one place a session's secrets are written out.
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "access_token": self.access_token.expose(),
            "token_type": "bearer",
            "expires_in": self.expires_in,
            "expires_at": self.expires_at,
            "refresh_token": self.refresh_token.expose(),
            "user": self.user.to_json(self.at),
        })
    }
}

#[cfg(test)]
#[path = "tests/model.rs"]
mod tests;
