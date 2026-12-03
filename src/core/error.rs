//! What a caller is refused with: a status, a code and the text of this occurrence, which the HTTP API
//! answers as an RFC 9457 problem.

use std::fmt;

/// A PostgreSQL error as the database gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseError {
    pub code: String,
    pub message: String,
    pub detail: Option<String>,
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
#[derive(Debug, Clone, thiserror::Error)]
pub enum StoreError {
    #[error("database error {}: {}", .0.code, .0.message)]
    Database(DatabaseError),
    #[error("{0}")]
    Other(String),
}

/// A refusal, or a failure, as the HTTP API answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthError {
    pub status: u16,
    /// The `code` a client switches on.
    pub code: Option<&'static str>,
    pub message: String,
    /// The database's own error, when it is the caller's to read.
    pub database: Option<Box<DatabaseError>>,
}

impl AuthError {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code: Some(code),
            message: message.into(),
            database: None,
        }
    }

    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(400, code, message)
    }

    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(400, "invalid_request", message)
    }

    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(403, code, message)
    }

    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(404, code, message)
    }

    pub fn unprocessable(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(422, code, message)
    }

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
mod tests {
    use super::*;

    fn database(code: &str) -> DatabaseError {
        DatabaseError {
            code: code.to_owned(),
            message: "m".to_owned(),
            detail: None,
            hint: None,
        }
    }

    #[test]
    fn only_errors_raised_on_purpose_are_shown() {
        for code in ["P0001", "PT403"] {
            assert!(database(code).is_public(), "{code}");
        }
        // A constraint's error says whose row it met: a foreign key's detail names the user's id.
        for code in [
            "23514", "23503", "23001", "23505", "42P01", "57014", "08006", "PTabc", "PT4031",
        ] {
            assert!(!database(code).is_public(), "{code}");
        }
        let hidden = AuthError::from_store(StoreError::Database(database("23503")), "Error updating user");
        assert_eq!((hidden.status, hidden.database), (500, None));
        let shown = AuthError::from_store(StoreError::Database(database("P0001")), "Error updating user");
        assert_eq!(shown.database, Some(Box::new(database("P0001"))));
    }
}
