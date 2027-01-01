//! The audit log: one entry for each event that matters to security, written through the store.
//! The entries answer two questions: whether someone tried to get in, and why someone who should get
//! in can't.
//!
//! An entry of something done is written by the store's step that does it, so neither is there without
//! the other. An entry of a refusal, which changed nothing, is written after it.
//!
//! An entry holds its time, its action, the user's id where there is one, a reason where something
//! was refused, and a few plain details (a session's id, the names of the keys changed). It never
//! holds a token, a code, a link or an e-mail's text: a [`crate::Secret`] can't be written into one.
//! It holds an e-mail address only where no user id can say who it was about (an address nobody has
//! a user for), and the client's address only where the host names a header it trusts for it.

use std::net::IpAddr;

use jiff::Timestamp;
use serde_json::Value;
use uuid::Uuid;

use crate::core::language::Language;
use crate::core::model::{Identity, Json, User};

/// Where a request came from: the client's address, if the host trusts a header to say it, and what
/// the client says it is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Origin {
    /// The client's address, where the host named a header it trusts for it.
    pub address: Option<IpAddr>,
    /// What the client says it is, for the name a session is shown by. Never in the audit log.
    pub device: Device,
    /// The language its `Accept-Language` asks for, of those the service has: never the client's own text. Not
    /// in the audit log.
    pub language: Option<Language>,
}

/// A browser and a system a `User-Agent` header names, each one of a few fixed words: nothing of the
/// client's own text is kept, so a name is short and needs no cleaning. The header's grammar is RFC
/// 9110 section 10.1.5; which product stands for which browser is no standard's, only what browsers
/// send (MDN, "Browser detection using the user agent string"). It is what the client says of itself:
/// shown to the user to tell its sessions apart, compared to tell it of a sign-in from a new one, and
/// never part of a decision.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Device {
    /// The browser, if the header names one known.
    pub browser: Option<&'static str>,
    /// The system it runs on, if the header names one known.
    pub system: Option<&'static str>,
}

// The first that is found: a browser built on another names that one too, after or beside its own.
const BROWSERS: [(&str, &str); 8] = [
    ("Edg", "Edge"),
    ("OPR/", "Opera"),
    ("Firefox/", "Firefox"),
    ("FxiOS/", "Firefox"),
    ("Chromium/", "Chromium"),
    ("Chrome/", "Chrome"),
    ("CriOS/", "Chrome"),
    ("Safari/", "Safari"),
];
// Android names Linux too, and an iPhone or iPad says "like Mac OS X".
const SYSTEMS: [(&str, &str); 7] = [
    ("Windows", "Windows"),
    ("Android", "Android"),
    ("iPhone", "iOS"),
    ("iPad", "iPadOS"),
    ("Mac OS X", "macOS"),
    ("CrOS", "ChromeOS"),
    ("Linux", "Linux"),
];

impl Device {
    /// The device a `User-Agent` header's value names. One that names nothing known is no device.
    pub fn of(user_agent: &str) -> Self {
        let named = |known: &[(&str, &'static str)]| {
            let found = known.iter().find(|(token, _)| user_agent.contains(token));
            found.map(|(_, name)| *name)
        };
        Self {
            browser: named(&BROWSERS),
            system: named(&SYSTEMS),
        }
    }

    /// The name a session is shown by: "Firefox on macOS", or the one of the two that is known.
    pub fn name(&self) -> Option<String> {
        match (self.browser, self.system) {
            (Some(browser), Some(system)) => Some(format!("{browser} on {system}")),
            (one, other) => one.or(other).map(str::to_owned),
        }
    }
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

impl Who {
    /// The user found for an address, or the address when none was.
    pub(crate) fn of(found: Option<&User>, email: &str) -> Self {
        found.map_or_else(|| Self::Address(email.to_owned()), |user| Self::User(user.id))
    }
}

/// What a use case learns on its way, for its entry.
#[derive(Debug, Clone, Default)]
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

/// An entry as a store keeps it. A step that changes something is given its own, made by the core
/// ([`crate::core::service::Core::entry`]), and writes it if it is done.
#[derive(Debug, Clone)]
pub struct AuditEntry {
    /// The entry's time.
    pub at: Timestamp,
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
    /// The entry of a session the store ends by itself, `reason` saying why, for the step that ends it.
    pub fn session_ended(user_id: Uuid, session_id: Uuid, reason: &'static str, now: Timestamp) -> Self {
        let trail = Trail::of(user_id).with("session_id", session_id.to_string());
        Self {
            at: now,
            action: "session_ended",
            who: trail.who,
            reason: Some(reason),
            details: trail.details,
            address: None,
        }
    }

    /// The same entry with a detail added, one that only the store's step knows.
    pub fn with(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.details.insert(name.to_owned(), value.into());
        self
    }

    /// The same entry about a way in, which the step that adds or removes it knows.
    pub fn about(self, identity: &Identity) -> Self {
        self.with("kind", identity.kind.as_str())
            .with("identity_id", identity.id.to_string())
    }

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
