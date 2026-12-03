//! What has run out, and when it is deleted. Every rule is here, one function from the settings and
//! the time; [`crate::AuthService::delete_expired`] applies them, and a host calls that on a schedule
//! (the library starts no task of its own).

use chrono::{DateTime, Duration, Utc};

use crate::core::config::AuthConfig;
use crate::store::Expired;

/// How many rows one step deletes: few enough that it is over in milliseconds.
pub const BATCH: u32 = 1000;

/// How many rows a run deleted, by kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Deleted {
    pub refresh_tokens: u64,
    pub sessions: u64,
    pub flows: u64,
    pub link_tokens: u64,
    pub audit_entries: u64,
}

/// The rules, in the order they are applied.
///
/// - **A revoked refresh token** goes `revoked_refresh_token_retention` after it was revoked. Until
///   then, sent again, it is answered as a reuse (and the session's tokens are revoked); after, it is a
///   token nobody knows, which gets no session either. A token that is not revoked is never deleted.
/// - **A session** goes once it has no refresh token left: only a refresh token renews a session, so
///   nothing can renew this one. A session that can still be renewed has its current token, which the
///   rule above keeps, and so stays.
/// - **A flow** (the PKCE half of a link) goes `expired_retention` after it ran out: after its link's
///   lifetime if the link was never opened, after its code's lifetime if the code was never traded.
/// - **A link's or a code's one-time token** goes `expired_retention` after the longer of a link's
///   lifetime and an e-mailed code's. A used one is deleted as it is used.
///
/// - **An audit entry** is never older than `audit_retention`, so it goes before it gets there: at
///   this run if it would pass that age before the next one (`next_run_in` from now). The earliest an
///   entry goes is therefore at the age of `audit_retention` less `next_run_in`.
///
/// What ran out is kept for `expired_retention` so that a client late with it is still told it has
/// expired, not that it never was.
pub fn rules(config: &AuthConfig, now: DateTime<Utc>, next_run_in: Duration) -> [Expired; 5] {
    let kept = config.expired_retention;
    // The invariant: just before any run, no audit entry is older than `audit_retention`. An entry
    // written at or after `now + next_run_in - audit_retention` is at most `audit_retention` old when
    // the next run starts, which deletes it then if it must; any entry written before that would be
    // older than allowed by then, with no run in between to delete it, so it goes now. Deleting those
    // older than `now - audit_retention` instead would leave entries up to `audit_retention +
    // next_run_in` old.
    let next_run = now
        .checked_add_signed(next_run_in.max(Duration::zero()))
        .unwrap_or(DateTime::<Utc>::MAX_UTC);
    let written_before = next_run - config.audit_retention;
    [
        Expired::RevokedRefreshTokens {
            revoked_before: now - config.revoked_refresh_token_retention,
        },
        Expired::SessionsWithoutRefreshToken,
        Expired::Flows {
            unopened_before: now - config.link_lifetime - kept,
            code_issued_before: now - config.code_lifetime - kept,
        },
        Expired::LinkTokens {
            saved_before: now - config.link_lifetime.max(config.email_code_lifetime) - kept,
        },
        Expired::AuditEntries { written_before },
    ]
}
