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

/// What a store could not do.
#[derive(Debug, Clone)]
pub enum StoreError {
    /// The database refused or failed, and said how.
    Database(DatabaseError),
    /// Any other failure, in words: a connection lost, a row that could not be read.
    Other(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(error) => write!(f, "database error {}: {}", error.code, error.message),
            Self::Other(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for StoreError {}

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
    /// For a limit reached: the seconds to wait, which the HTTP API answers as `Retry-After`.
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

    /// A store's failure during `doing` ("Error updating user"): logged here, once, and answered as a
    /// server failure that shows the database's error only when it is public.
    pub fn from_store(error: StoreError, doing: &str) -> Self {
        tracing::error!(error = %error, "{doing}");
        let mut failure = Self::internal(doing);
        if let StoreError::Database(database) = error
            && database.is_public()
        {
            failure.database = Some(Box::new(database));
        }
        failure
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
