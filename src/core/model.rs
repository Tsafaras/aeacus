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
    pub role: String,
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
            "role": self.role,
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

/// One way a session was authenticated, as a token's `amr` lists it and the store keeps it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AmrEntry {
    pub method: String,
    pub timestamp: i64,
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
