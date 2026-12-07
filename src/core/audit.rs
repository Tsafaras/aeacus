//! The audit log: one entry for each event that matters to security, written through the store.
//! The entries answer two questions: whether someone tried to get in, and why someone who should get
//! in can't.
//!
//! An entry holds its time, its action, the user's id where there is one, a reason where something
//! was refused, and a few plain details (a session's id, the names of the keys changed). It never
//! holds a token, a code, a link or an e-mail's text: a [`crate::Secret`] can't be written into one.
//! It holds an e-mail address only where no user id can say who it was about (an address nobody has
//! a user for), and the client's address only where the host names a header it trusts for it.

use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde_json::Value;
use uuid::Uuid;

use crate::core::model::Json;

/// Where a request came from: the client's address, if the host trusts a header to say it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Origin {
    /// The client's address, where the host named a header it trusts for it.
    pub address: Option<IpAddr>,
}

/// Who an entry is about. The two never go together: an address is kept only for want of an id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Who {
    /// Nobody the service could name.
    #[default]
    Unknown,
    /// A user, by its id.
    User(Uuid),
    /// An e-mail address that no user has.
    Address(String),
}

/// What a use case learns on its way, for the entry written when it ends.
#[derive(Debug, Default)]
pub struct Trail {
    /// Who the entry is about.
    pub who: Who,
    /// Why it was refused, where the service knows more than the answer's error code says.
    pub reason: Option<&'static str>,
    /// The plain details: a session's id, the names of the keys changed. Never a secret.
    pub details: Json,
}

impl Trail {
    /// A trail about a user.
    pub fn of(user: Uuid) -> Self {
        Self {
            who: Who::User(user),
            ..Self::default()
        }
    }

    /// Notes the reason of a refusal, and passes the refusal on.
    pub fn refuse<E>(&mut self, reason: &'static str, error: E) -> E {
        self.reason = Some(reason);
        error
    }

    /// The same trail with a detail added.
    pub fn with(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.set(name, value);
        self
    }

    /// Adds a detail, or replaces the one of that name.
    pub fn set(&mut self, name: &str, value: impl Into<Value>) {
        self.details.insert(name.to_owned(), value.into());
    }
}

/// An entry as a store keeps it.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    /// The entry's time.
    pub at: DateTime<Utc>,
    /// What happened: `signed_in`, `sign_in_requested`, and so on. The book's audit log chapter lists them.
    pub action: &'static str,
    /// Who it is about.
    pub who: Who,
    /// Why it was refused. None where it was done.
    pub reason: Option<&'static str>,
    /// The plain details.
    pub details: Json,
    /// The client's address, where the host trusts a header to say it.
    pub address: Option<IpAddr>,
}

impl AuditEntry {
    /// The entry's JSON: `action`, then `user_id` or `email`, `reason`, and the details.
    pub fn payload(&self) -> Value {
        let mut payload = self.details.clone();
        payload.insert("action".to_owned(), self.action.into());
        match &self.who {
            Who::User(id) => payload.insert("user_id".to_owned(), id.to_string().into()),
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
#[path = "tests/audit.rs"]
mod tests;
