//! What has run out, and when it is deleted. The core's rules are here, one function from the settings
//! and the time, and each method's are its own; [`crate::AuthService::delete_expired`] applies them
//! all, and a host calls that on a schedule (the library starts no task of its own).

use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};

use crate::core::config::AuthConfig;
use crate::core::error::StoreError;
use crate::store::Expired;

/// The longest an e-mailed code or link is good for, by either method's settings.
const LONGEST_EMAILED_PROOF: Duration = Duration::from_secs(600);

/// How many rows one step deletes: few enough that it is over in milliseconds.
pub const BATCH: u32 = 1000;

/// How many rows a run deleted, by kind: the core's, and each method's that deleted any, by its name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Deleted {
    /// Revoked refresh tokens, past their retention.
    pub refresh_tokens: u64,
    /// Sessions with no refresh token left, or past a limit of their age.
    pub sessions: u64,
    /// Audit entries that would be older than the host keeps them.
    pub audit_entries: u64,
    /// Users made by signing up and never confirmed.
    pub unconfirmed_users: u64,
    /// Tickets for a second step that ran out.
    pub tickets: u64,
    /// Each method's rows, by the method's name.
    pub methods: BTreeMap<&'static str, u64>,
}

/// Runs `step` with [`BATCH`] until a batch deletes fewer: how many it deleted in all. Each batch is
/// its own short step, so none holds a lock for long.
pub async fn in_batches<F, Fut>(mut step: F) -> Result<u64, StoreError>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<u64, StoreError>>,
{
    let mut total = 0;
    loop {
        let batch = step(BATCH).await?;
        total += batch;
        if batch < u64::from(BATCH) {
            return Ok(total);
        }
    }
}

/// The rules, in the order they are applied.
///
/// - **A revoked refresh token** goes `revoked_refresh_token_retention` after it was revoked. Until
///   then, sent again, it is answered as a reuse (and its session is ended); after, it is a
///   token nobody knows, which gets no session either. A token that is not revoked is never deleted.
/// - **A session** goes once it has no refresh token left: only a refresh token renews a session, so
///   nothing can renew this one; and once it is past a limit of its age (`session_lifetime` since it
///   was made, if one is set, `session_inactivity` since it was last renewed), its tokens with it: a renewal would
///   end it anyway, so it does not wait for one.
/// - **What a method keeps** goes by the method's own rules, in its own tables
///   ([`crate::methods::SignInMethod::delete_expired`]), `expired_retention` after it ran out: a
///   link's flow and token, a code. A used token or code is deleted as it is used; a link's code used
///   is kept as long as it would have been good, so that its second use is told apart.
/// - **An audit entry** is never older than `audit_retention`, so it goes before it gets there: at
///   this run if it would pass that age before the next one (`next_run_in` from now). The earliest an
///   entry goes is therefore at the age of `audit_retention` less `next_run_in`.
///
/// - **A user made by signing up and never confirmed** goes `expired_retention` after the last proof
///   e-mailed to it ran out, at most ten minutes after it was sent (the longest either e-mail method
///   allows, OWASP ASVS 5.0 requirement 6.5.5): nothing can confirm it then, and its owner can sign up
///   again. A user an admin made is kept, confirmed or not.
///
/// - **A ticket for a second step** goes as it runs out: its refusal is the same whether it ran out
///   or never was, so there is nothing to keep it for.
///
/// What ran out is kept for `expired_retention` so that a client late with it is still told it has
/// expired, not that it never was.
pub fn rules(config: &AuthConfig, now: DateTime<Utc>, next_run_in: Duration) -> Vec<Expired> {
    // The invariant: just before any run, no audit entry is older than `audit_retention`. An entry
    // written at or after `now + next_run_in - audit_retention` is at most `audit_retention` old when
    // the next run starts, which deletes it then if it must; any entry written before that would be
    // older than allowed by then, with no run in between to delete it, so it goes now. Deleting those
    // older than `now - audit_retention` instead would leave entries up to `audit_retention +
    // next_run_in` old.
    let next_run = TimeDelta::from_std(next_run_in)
        .ok()
        .and_then(|next_run_in| now.checked_add_signed(next_run_in))
        .unwrap_or(DateTime::<Utc>::MAX_UTC);
    let written_before = next_run - config.audit_retention;
    vec![
        Expired::RevokedRefreshTokens {
            revoked_before: now - config.revoked_refresh_token_retention,
        },
        Expired::SessionsWithoutRefreshToken,
        Expired::Sessions(config.outlived(now)),
        Expired::AuditEntries { written_before },
        Expired::UnconfirmedSignUps {
            emailed_before: now - LONGEST_EMAILED_PROOF - config.expired_retention,
        },
        Expired::Tickets {
            made_before: now - config.second_step_lifetime,
        },
    ]
}
