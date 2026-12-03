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

/// A step of a session's authentication, as the store keeps it: a second factor adds one, with its own
/// time. A token's `amr` lists the steps' `amr` values, its `auth_time` the newest step's `at`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AmrEntry {
    /// The method's name ([`crate::methods::SignInMethod::name`]).
    pub method: String,
    /// The method's RFC 8176 value ([`crate::methods::SignInMethod::amr`]).
    pub amr: String,
    /// When it was taken, in seconds since the epoch.
    pub at: i64,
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
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn times_are_written_as_go_writes_them() {
        let at = Utc.with_ymd_and_hms(2026, 11, 11, 19, 33, 15).single();
        let Some(at) = at else { return };
        assert_eq!(format_time(&at), "2026-11-11T19:33:15Z");
        let micros = at + chrono::Duration::microseconds(387_620);
        assert_eq!(format_time(&micros), "2026-11-11T19:33:15.38762Z");
    }
}
