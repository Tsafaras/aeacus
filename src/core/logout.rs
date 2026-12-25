//! Telling the host's back ends that a session ended: OpenID Connect Back-Channel Logout 1.0. An
//! access token is signed and self-contained, so a service that checks tokens alone goes on taking a
//! revoked session's until it runs out (RFC 7009 section 3 leaves the answer to the deployment). Each
//! receiver the host names is sent a logout token for every session that ends, however it ended.
//!
//! The store keeps each session that ended until it is told of ([`crate::store::Ended`]): what is
//! told survives a restart, and a receiver that is away is told later.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::core::audit::{AuditEntry, Who};
use crate::core::error::StoreError;
use crate::core::expiry::BATCH;
use crate::core::ports::{Clock, Keys, LogoutReceiver, Undelivered};
use crate::core::secret::Secret;
use crate::store::{Ended, Store};

/// The member of a logout token's `events` that says what it is (section 2.4).
pub const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// How long a logout token is good for. Section 4: "short expiration times in Logout Tokens,
/// preferably at most two minutes in the future".
const TOKEN_LIFETIME: i64 = 120;

/// How often telling of a session is tried before it is given up, and the least wait between two
/// tries. Section 2.5: a request is sent again only when the failure may pass, and then the OP
/// "SHOULD delay retransmission".
pub const TRIES: u32 = 5;
const WAIT: Duration = Duration::from_secs(60);

/// What tells the receivers: the pieces of the core it needs, its own, so that it runs after an
/// answer.
pub struct Teller {
    pub(crate) store: Arc<dyn Store>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) keys: Arc<dyn Keys>,
    pub(crate) receivers: Vec<Arc<dyn LogoutReceiver>>,
    /// The tokens' `iss`, and their `aud`: the host's application, the one client there is.
    pub(crate) issuer: String,
    pub(crate) client_id: String,
}

impl Teller {
    /// Whether anyone is to be told.
    pub fn has_receivers(&self) -> bool {
        !self.receivers.is_empty()
    }

    /// A logout token for a session that ended: section 2.4's claims, `sub` and `sid` both, no
    /// `nonce` ("PROHIBITED"), and an empty object for the event.
    fn token(&self, ended: &Ended, now: Timestamp) -> Option<Secret<String>> {
        let claims = json!({
            "iss": self.issuer,
            "aud": self.client_id,
            "iat": now.as_second(),
            "exp": now.as_second() + TOKEN_LIFETIME,
            "jti": Uuid::new_v4(),
            "sub": ended.user_id,
            "sid": ended.session_id,
            "events": { EVENT: {} },
        });
        let Value::Object(claims) = claims else { return None };
        self.keys.sign_logout(&claims).ok()
    }

    /// Tells every receiver of the sessions that ended and are not yet told of: how many it is done
    /// with. A session is done with once every receiver took its token or refused it; one a receiver
    /// could not be told of is tried again, a minute later at the soonest, [`TRIES`] times in all, and
    /// then given up, which the audit log says (`logout_not_told`). A receiver told once may be told
    /// again of the same session, when another was away. With no receiver, the sessions are forgotten.
    #[tracing::instrument(skip_all)]
    pub async fn tell(&self) -> Result<u64, StoreError> {
        // The receivers found away in this run: not tried again in it, so one that is down costs one
        // timeout, not one for each session.
        let mut away: HashSet<usize> = HashSet::new();
        let mut done_with = 0;
        loop {
            let now = self.clock.now();
            let batch = self.store.claim_ended(now, now - WAIT, BATCH).await?;
            let mut done = Vec::with_capacity(batch.len());
            for ended in &batch {
                let told = self.tell_of(ended, now, &mut away).await;
                if !told && ended.tries >= TRIES {
                    self.not_told(ended, None, "unreachable").await;
                }
                if told || ended.tries >= TRIES {
                    done.push(ended.session_id);
                }
            }
            self.store.forget_ended(&done).await?;
            done_with += done.len() as u64;
            // What is left of a run that found a receiver away waits for the next.
            if batch.len() < BATCH as usize || !away.is_empty() {
                return Ok(done_with);
            }
        }
    }

    /// Tells each receiver of one session: whether none is left to tell.
    async fn tell_of(&self, ended: &Ended, now: Timestamp, away: &mut HashSet<usize>) -> bool {
        let mut told = true;
        for (place, receiver) in self.receivers.iter().enumerate() {
            if away.contains(&place) {
                told = false;
                continue;
            }
            let Some(token) = self.token(ended, now) else {
                told = false;
                continue;
            };
            match receiver.ended(&token).await {
                Ok(()) => {}
                Err(Undelivered::Refused(why)) => {
                    tracing::warn!(receiver = receiver.name(), why, "a logout token was refused");
                    self.not_told(ended, Some(receiver.name()), "refused").await;
                }
                Err(Undelivered::Later(why)) => {
                    tracing::warn!(receiver = receiver.name(), why, "a logout token could not be sent");
                    away.insert(place);
                    told = false;
                }
            }
        }
        told
    }

    /// The audit entry of a session a receiver was not told of: refused by it, or given up.
    async fn not_told(&self, ended: &Ended, receiver: Option<&str>, reason: &'static str) {
        let mut details = serde_json::Map::new();
        details.insert("session_id".to_owned(), ended.session_id.to_string().into());
        if let Some(receiver) = receiver {
            details.insert("receiver".to_owned(), receiver.into());
        }
        let entry = AuditEntry {
            at: self.clock.now(),
            action: "logout_not_told",
            who: Who::User(ended.user_id),
            reason: Some(reason),
            details,
            address: None,
        };
        if let Err(error) = self.store.record_audit(entry).await {
            tracing::error!(%error, "an audit entry could not be written");
        }
    }
}
