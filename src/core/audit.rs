//! The audit log: one entry for each event that matters to security, written through the store.
//! The entries answer two questions: whether someone tried to get in, and why someone who should get
//! in can't.
//!
//! An entry holds its time, its action, the login's id where there is one, a reason where something
//! was refused, and a few plain details (a session's id, the names of the keys changed). It never
//! holds a token, a code, a link or an e-mail's text: a [`crate::Secret`] can't be written into one.
//! It holds an e-mail address only where no login id can say who it was about (an address nobody has
//! a login for), and the client's address only where the host names a header it trusts for it.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde_json::Value;
use uuid::Uuid;

use crate::core::model::Json;

/// Where a request came from: the client's address, if the host trusts a header to say it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Origin {
    pub address: Option<IpAddr>,
}

/// Who an entry is about. The two never go together: an address is kept only for want of an id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Who {
    #[default]
    Unknown,
    Login(Uuid),
    /// An e-mail address that no login has.
    Address(String),
}

/// What a use case learns on its way, for the entry written when it ends.
#[derive(Debug, Default)]
pub struct Trail {
    pub who: Who,
    /// Why it was refused, where the service knows more than the answer's error code says.
    pub reason: Option<&'static str>,
    pub details: Json,
}

impl Trail {
    /// A trail about a login.
    pub fn of(login: Uuid) -> Self {
        Self {
            who: Who::Login(login),
            ..Self::default()
        }
    }

    /// Notes the reason of a refusal, and passes the refusal on.
    pub fn refuse<E>(&mut self, reason: &'static str, error: E) -> E {
        self.reason = Some(reason);
        error
    }

    pub fn with(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.set(name, value);
        self
    }

    pub fn set(&mut self, name: &str, value: impl Into<Value>) {
        self.details.insert(name.to_owned(), value.into());
    }
}

/// An entry as a store keeps it.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub at: DateTime<Utc>,
    pub action: &'static str,
    pub who: Who,
    pub reason: Option<&'static str>,
    pub details: Json,
    pub address: Option<IpAddr>,
}

impl AuditEntry {
    /// The entry's JSON: `action`, then `login_id` or `email`, `reason`, and the details.
    pub fn payload(&self) -> Value {
        let mut payload = self.details.clone();
        payload.insert("action".to_owned(), self.action.into());
        match &self.who {
            Who::Login(id) => payload.insert("login_id".to_owned(), id.to_string().into()),
            Who::Address(email) => payload.insert("email".to_owned(), email.as_str().into()),
            Who::Unknown => None,
        };
        if let Some(reason) = self.reason {
            payload.insert("reason".to_owned(), reason.into());
        }
        Value::Object(payload)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn an_entry_names_a_login_by_its_id_or_by_its_address_never_both() {
        let entry = |who: Who, reason| AuditEntry {
            at: Utc::now(),
            action: "sign_in_refused",
            who,
            reason,
            details: Trail::default().with("method", "email_link").details,
            address: None,
        };
        let id = Uuid::nil();
        assert_eq!(
            entry(Who::Login(id), Some("expired")).payload(),
            json!({"action": "sign_in_refused", "login_id": id.to_string(), "reason": "expired", "method": "email_link"})
        );
        assert_eq!(
            entry(Who::Address("a@b.c".to_owned()), None).payload(),
            json!({"action": "sign_in_refused", "email": "a@b.c", "method": "email_link"})
        );
        assert_eq!(
            entry(Who::Unknown, None).payload(),
            json!({"action": "sign_in_refused", "method": "email_link"})
        );
        let mut trail = Trail::of(id);
        assert_eq!(trail.refuse("banned", 403), 403);
        assert_eq!((trail.who, trail.reason), (Who::Login(id), Some("banned")));
    }
}
