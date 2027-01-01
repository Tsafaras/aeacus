//! What another server answers, a provider or a client's issuer: which answer is taken, how long it is kept,
//! and one fetch of it at a time.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use reqwest::header::{CACHE_CONTROL, HeaderMap};
use reqwest::{RequestBuilder, StatusCode};
use tokio::sync::{Mutex as AsyncMutex, MutexGuard};

/// The least, the most and, without a `max-age`, the time a discovery document or a key set is kept.
const KEPT_LEAST: u64 = 300;
const KEPT_MOST: u64 = 86_400;
const KEPT_DEFAULT: u64 = 3_600;
/// The least time, in seconds, between two fetches of an issuer's keys for a `kid` they lack.
pub(crate) const REFETCH_EVERY: u64 = 60;

/// Why a call or its answer was refused, for the audit log.
pub(crate) type Why = &'static str;

/// The reason, with more of it in the log: never with a token or a secret of the answer's.
pub(crate) fn refused(why: Why, error: impl std::fmt::Display) -> Why {
    tracing::info!(why, %error, "a provider's answer was refused");
    why
}

/// What a request is answered, its body and headers, if its status is 200, which a good answer has (RFC 6749
/// section 5.1, OpenID Connect Discovery 1.0 section 4.2); else why not.
pub(crate) async fn answer(request: RequestBuilder, why: Why) -> Result<(Vec<u8>, HeaderMap), Why> {
    let response = crate::calls::send(request).await.map_err(|error| refused(why, error))?;
    if response.status() != StatusCode::OK {
        return Err(refused(why, response.status()));
    }
    let headers = response.headers().clone();
    let body = crate::calls::body(response)
        .await
        .map_err(|error| refused(why, error))?;
    Ok((body, headers))
}

/// A cache's place for one server: one lock, so that requests at once share one fetch, a failed one
/// too. Else each request waiting on a server that is down would wait out a fetch of its own, one
/// behind another, and anyone could have them queue. What is kept and still fresh serves a request
/// that waited all the same: only its own fetch is not made.
pub(crate) struct Slot<T> {
    kept: AsyncMutex<Option<T>>,
    /// How many fetches failed, and why the last did.
    failed: Mutex<(u64, &'static str)>,
}

impl<T> Default for Slot<T> {
    fn default() -> Self {
        Self {
            kept: AsyncMutex::new(None),
            failed: Mutex::new((0, "")),
        }
    }
}

impl<T> Slot<T> {
    fn failed(&self) -> (u64, &'static str) {
        *self.failed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What is kept, locked, and whether the request may fetch: not one that waited through a fetch
    /// that failed, which is told why that one did.
    pub(crate) async fn lock(&self) -> (MutexGuard<'_, Option<T>>, Result<(), &'static str>) {
        let (before, _) = self.failed();
        let kept = self.kept.lock().await;
        let (after, why) = self.failed();
        (kept, if after == before { Ok(()) } else { Err(why) })
    }

    /// A fetch's outcome, noted if it failed: made with the lock held.
    pub(crate) fn tried<R>(&self, fetched: Result<R, &'static str>) -> Result<R, &'static str> {
        if let Err(why) = fetched {
            let mut failed = self.failed.lock().unwrap_or_else(PoisonError::into_inner);
            *failed = (failed.0 + 1, why);
        }
        fetched
    }
}

/// How long an answer is kept: its `Cache-Control: max-age` (RFC 9111 section 5.2.2.1; section 4.2.1:
/// "If the max-age response directive ... is present, use its value"), held between [`KEPT_LEAST`] and
/// [`KEPT_MOST`]; [`KEPT_DEFAULT`] without one. `no-store` or `no-cache` (sections 5.2.2.5 and 5.2.2.4)
/// keep it the least: a parsed document is no HTTP cache's, and not asking at every request is what
/// keeps the other server from being hammered.
pub(crate) fn kept_for(headers: &HeaderMap) -> Duration {
    let directives = headers
        .get_all(CACHE_CONTROL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|directive| directive.trim().to_ascii_lowercase());
    let mut seconds = KEPT_DEFAULT;
    for directive in directives {
        if directive == "no-store" || directive == "no-cache" {
            return Duration::from_secs(KEPT_LEAST);
        }
        if let Some(age) = directive
            .strip_prefix("max-age=")
            .and_then(|age| age.parse::<i64>().ok())
        {
            seconds = u64::try_from(age).unwrap_or(0);
        }
    }
    Duration::from_secs(seconds.clamp(KEPT_LEAST, KEPT_MOST))
}

#[cfg(test)]
#[path = "tests/fetch.rs"]
mod tests;
