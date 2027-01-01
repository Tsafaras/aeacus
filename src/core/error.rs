//! What a caller is refused with: a status, a code and the text of this occurrence, which the HTTP API
//! answers as an RFC 9457 problem.

use std::fmt;

/// A PostgreSQL error as the database gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseError {
    /// The five-character SQLSTATE.
    pub code: String,
    /// The error's text.
    pub message: String,
    /// The `DETAIL` it was raised with.
    pub detail: Option<String>,
    /// The `HINT` it was raised with.
    pub hint: Option<String>,
}

impl DatabaseError {
    /// Whether the error is the caller's to read: one a function of the host application (a trigger's)
    /// raised on purpose. Any other is a server failure with no details: a constraint's own error names
    /// the row it met, a user's id among them.
    pub fn is_public(&self) -> bool {
        // raise_exception (RAISE EXCEPTION's default), and PTxxx (a status chosen by the function).
        self.code == "P0001"
            || (self.code.len() == 5 && self.code.starts_with("PT") && self.code[2..].parse::<u16>().is_ok())
    }
}

/// What a store could not do, or the host could not say of who is invited
/// ([`Invitations`](crate::core::ports::Invitations)).
#[derive(Debug, Clone)]
pub enum StoreError {
    /// The database refused or failed, and said how.
    Database(DatabaseError),
    /// The store can't be asked now, and may be soon: no connection to it, or none free in time, or its
    /// time to write not come. In words.
    Unavailable(String),
    /// Any other failure, in words: a row that could not be read.
    Other(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => write!(f, "database error {}: {}", error.code, error.message),
            Self::Unavailable(text) | Self::Other(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for StoreError {}

/// The code of a claims hook's refusal that has none of its own.
pub(crate) const HOOK_REFUSED: &str = "hook_refused";

/// The codes of a failure, which is nobody's refusal: a claims hook that failed says so by them.
const FAILURES: [&str; 2] = ["server_error", "temporarily_unavailable"];

/// The seconds to wait before a store that could not be asked is asked again: as long as the request that
/// failed had waited for it (`connect`'s `acquire_timeout`). How long it will really be, nobody knows.
const RETRY_AFTER: u64 = 5;

/// The crate's own codes, which a claims hook's refusal can't have: a client tells by the code whether the
/// server refused or the host did, the audit log leaves out a request that was malformed, and a refresh
/// token used again is logged as a theft.
pub(crate) const OWN_CODES: [&str; 44] = [
    "client_not_found",
    "client_revoked",
    "client_token",
    "code_invalid",
    "cross_site_request",
    "email_taken",
    "identity_linked",
    "identity_not_found",
    "identity_taken",
    "insufficient_user_authentication",
    "invalid_client",
    "invalid_grant",
    "invalid_json",
    "invalid_request",
    "invalid_scope",
    "invalid_target",
    "last_identity",
    "link_invalid",
    "link_without_flow",
    "no_user",
    "not_admin",
    "not_public",
    "other_user",
    "passkey_invalid",
    "provider_invalid",
    "provider_not_found",
    "provider_unavailable",
    "refresh_token_invalid",
    "refresh_token_reused",
    "second_step_invalid",
    "second_step_not_found",
    "second_step_on",
    "server_error",
    "session_ended",
    "session_not_found",
    "temporarily_unavailable",
    "token_invalid",
    "token_missing",
    "too_many_clients",
    "too_many_emails",
    "unsupported_grant_type",
    "user_banned",
    "user_metadata_too_large",
    "user_not_found",
];

/// A refusal, or a failure, as the HTTP API answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthError {
    /// The HTTP status.
    pub status: u16,
    /// The `code` a client switches on.
    pub code: Option<&'static str>,
    /// The text of this occurrence, for a person to read. A client never switches on it.
    pub message: String,
    /// The database's own error, when it is the caller's to read.
    pub database: Option<Box<DatabaseError>>,
    /// For a limit reached, or a server that can't answer now: the seconds to wait, which the HTTP API
    /// answers as `Retry-After`.
    pub retry_after: Option<u64>,
}

impl AuthError {
    /// A refusal of this status and code.
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code: Some(code),
            message: message.into(),
            database: None,
            retry_after: None,
        }
    }

    /// A limit reached, and how long until it allows another: RFC 6585 section 4's 429, which "MAY
    /// include a Retry-After header indicating how long to wait before making a new request".
    pub fn too_many_requests(code: &'static str, message: impl Into<String>, retry_after: u64) -> Self {
        Self {
            retry_after: Some(retry_after),
            ..Self::new(429, code, message)
        }
    }

    /// 400: the request can't be acted on.
    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(400, code, message)
    }

    /// 400 `invalid_request`: a field is missing or malformed.
    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(400, "invalid_request", message)
    }

    /// 403: the caller may not do this.
    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(403, code, message)
    }

    /// 404: nothing by that name, or nothing the caller may see.
    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(404, code, message)
    }

    /// 422: the request is well formed and can't be done.
    pub fn unprocessable(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(422, code, message)
    }

    /// 500 `server_error`: a failure of the server's, with no details of it.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, "server_error", message)
    }

    /// 503 `temporarily_unavailable`: the server can't answer now, and may soon. RFC 9110 section 15.6.4:
    /// "currently unable to handle the request due to a temporary overload or scheduled maintenance", which
    /// "MAY send a Retry-After header field". The code is RFC 6749 section 4.1.2.1's, for the same.
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            retry_after: Some(RETRY_AFTER),
            ..Self::new(503, "temporarily_unavailable", message)
        }
    }

    /// Whether the server failed, and refused nothing: what was asked is not answered by it.
    pub(crate) fn is_failure(&self) -> bool {
        self.status >= 500
    }

    /// A claims hook's refusal, as the client and the audit log are told it: `hook_refused` if it has no
    /// code, or one of the crate's own, which is not the hook's to have. A failure's stay ([`FAILURES`]): a
    /// hook says by them that it failed.
    pub(crate) fn refused_by_hook(mut self) -> Self {
        let code = self.code.get_or_insert(HOOK_REFUSED);
        if !FAILURES.contains(code) && OWN_CODES.contains(code) {
            tracing::warn!(
                code = *code,
                "the claims hook refused with a code of the crate's own: answered as {HOOK_REFUSED}"
            );
            *code = HOOK_REFUSED;
        }
        self
    }

    /// A store's failure during `doing` ("Error updating user"): logged here, once, and answered as a
    /// server failure that shows the database's error only when it is public; for a store that can't be
    /// asked now, as one to try again.
    pub fn from_store(error: StoreError, doing: &str) -> Self {
        tracing::error!(error = %error, "{doing}");
        match error {
            StoreError::Unavailable(_) => Self::unavailable(doing),
            StoreError::Database(database) if database.is_public() => Self {
                database: Some(Box::new(database)),
                ..Self::internal(doing)
            },
            StoreError::Database(_) | StoreError::Other(_) => Self::internal(doing),
        }
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.status, self.message)
    }
}

impl std::error::Error for AuthError {}

#[cfg(test)]
#[path = "tests/error.rs"]
mod tests;
