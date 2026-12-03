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
/// - **What a method keeps** goes by the method's rules ([`crate::methods::SignInMethod::expired`]),
///   `expired_retention` after it ran out: a link's flow and token, a code. The one-time tokens of
///   links and codes are kept together, so of the methods' rules for them the one that keeps them
///   longest is applied. A used one is deleted as it is used.
/// - **An audit entry** is never older than `audit_retention`, so it goes before it gets there: at
///   this run if it would pass that age before the next one (`next_run_in` from now). The earliest an
///   entry goes is therefore at the age of `audit_retention` less `next_run_in`.
///
/// What ran out is kept for `expired_retention` so that a client late with it is still told it has
/// expired, not that it never was.
pub fn rules(config: &AuthConfig, methods: &[Expired], now: DateTime<Utc>, next_run_in: Duration) -> Vec<Expired> {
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
    let mut rules = vec![
        Expired::RevokedRefreshTokens {
            revoked_before: now - config.revoked_refresh_token_retention,
        },
        Expired::SessionsWithoutRefreshToken,
    ];
    for rule in methods {
        // Two rules for one kind of row: the earlier times, so that each method's rows are kept as long
        // as it says.
        let same = rules
            .iter_mut()
            .find(|held| std::mem::discriminant(*held) == std::mem::discriminant(rule));
        match (same, rule) {
            (Some(Expired::LinkTokens { saved_before }), Expired::LinkTokens { saved_before: other }) => {
                *saved_before = (*saved_before).min(*other);
            }
            (
                Some(Expired::Flows {
                    unopened_before,
                    code_issued_before,
                }),
                Expired::Flows {
                    unopened_before: unopened,
                    code_issued_before: issued,
                },
            ) => {
                *unopened_before = (*unopened_before).min(*unopened);
                *code_issued_before = (*code_issued_before).min(*issued);
            }
            (Some(_), _) => {}
            (None, rule) => rules.push(*rule),
        }
    }
    rules.push(Expired::AuditEntries { written_before });
    rules
}
