//! A user and its session, as the store keeps them and as the API shows them.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::core::secret::Secret;

pub type Json = Map<String, Value>;

/// A user: a row of `users`. The API shows all but one of its fields (its `Serialize`); when an e-mail
/// was last sent is the store's.
#[derive(Debug, Clone)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    /// When the address was confirmed.
    pub confirmed_at: Option<DateTime<Utc>>,
    /// When an e-mail was last sent to the address, by any method.
    pub email_sent_at: Option<DateTime<Utc>>,
    pub last_sign_in_at: Option<DateTime<Utc>>,
    pub app_metadata: Json,
    pub user_metadata: Json,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub banned_until: Option<DateTime<Utc>>,
}

impl Serialize for User {
    /// What a client is shown of a user.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let time = |at: &Option<DateTime<Utc>>| at.as_ref().map(format_time);
        serde_json::json!({
            "id": self.id,
            "email": self.email,
            "confirmed_at": time(&self.confirmed_at),
            "user_metadata": self.user_metadata,
            "app_metadata": self.app_metadata,
            "banned_until": time(&self.banned_until),
            "last_sign_in_at": time(&self.last_sign_in_at),
            "created_at": format_time(&self.created_at),
            "updated_at": format_time(&self.updated_at),
        })
        .serialize(serializer)
    }
}

impl User {
    pub fn is_banned(&self, now: DateTime<Utc>) -> bool {
        self.banned_until.is_some_and(|until| now < until)
    }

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
    pub id: Uuid,
    pub user_id: Uuid,
    /// [`EMAIL`], or the name of the method that owns it.
    pub kind: String,
    /// What its method knows it by: the address, a credential's id, an account at a provider.
    pub subject: String,
    pub created_at: DateTime<Utc>,
}

impl Serialize for Identity {
    /// What the user and the admin are shown of it.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serde_json::json!({
            "id": self.id,
            "kind": self.kind,
            "subject": self.subject,
            "created_at": format_time(&self.created_at),
        })
        .serialize(serializer)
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
    pub user_id: Uuid,
    /// The session both steps are added to, when the first was made while signed in: else a session
    /// is made.
    pub session_id: Option<Uuid>,
    /// The first step.
    pub step: AmrEntry,
    /// The role the first step's client named.
    pub account_role: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// What a proof got its user ([`crate::core::service::Core::sign_in`]).
#[derive(Debug, Clone)]
pub enum SignedIn {
    Session(Box<Session>),
    /// A first step by a user with a second: no session yet, but a ticket to trade for it with the
    /// second step, good for that one thing and for a few minutes.
    SecondStep {
        ticket: Secret<String>,
        expires_in: i64,
        /// The second step's name.
        method: &'static str,
        /// The user has none yet and must have one: the ticket is good for turning it on.
        enroll: bool,
    },
    /// A proof made while signed in: a step added to the caller's session, whose tokens say so from
    /// the next renewal.
    Step {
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
    pub access_token: Secret<String>,
    pub expires_in: i64,
    pub expires_at: i64,
    pub refresh_token: Secret<String>,
    pub user: User,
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
            "user": self.user,
        })
    }
}

/// A time in RFC 3339, the fraction without its trailing zeros.
pub fn format_time(at: &DateTime<Utc>) -> String {
    let fraction = format!("{:09}", at.timestamp_subsec_nanos());
    let fraction = fraction.trim_end_matches('0');
    let whole = at.format("%Y-%m-%dT%H:%M:%S");
    if fraction.is_empty() {
        format!("{whole}Z")
    } else {
        format!("{whole}.{fraction}Z")
    }
}

#[cfg(test)]
#[path = "tests/model.rs"]
mod tests;
