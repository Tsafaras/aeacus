//! What a call to another server shares, a provider's or a client's issuer's: an HTTP client that
//! speaks HTTPS only, follows no redirect (openidconnect's documentation: following one "opens the
//! client up to SSRF") and gives up after a timeout; how long what such a server answers is kept; and
//! which of its keys are of no use.

use std::sync::{Mutex, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Duration;
use reqwest::header::{CACHE_CONTROL, HeaderMap};
use serde_json::Value;
use tokio::sync::{Mutex as AsyncMutex, MutexGuard};

/// The least, the most and, without a `max-age`, the time a discovery document or a key set is kept.
const KEPT_LEAST: i64 = 300;
const KEPT_MOST: i64 = 86_400;
const KEPT_DEFAULT: i64 = 3_600;
/// The least time, in seconds, between two fetches of an issuer's keys for a `kid` they lack.
pub(crate) const REFETCH_EVERY: i64 = 60;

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
            return Duration::seconds(KEPT_LEAST);
        }
        if let Some(age) = directive
            .strip_prefix("max-age=")
            .and_then(|age| age.parse::<i64>().ok())
        {
            seconds = age;
        }
    }
    Duration::seconds(seconds.clamp(KEPT_LEAST, KEPT_MOST))
}

/// Whether a public key, a JWK, is as long as its algorithm has them. One that isn't is left out of its
/// server's keys, as one of an unknown kind is.
pub(crate) fn right_length(jwk: &Value) -> bool {
    let octets = |name: &str| {
        let text = jwk.get(name).and_then(Value::as_str)?;
        URL_SAFE_NO_PAD.decode(text).ok()
    };
    match jwk.get("kty").and_then(Value::as_str) {
        // RFC 7518 sections 3.3 and 3.5: "A key of size 2048 bits or larger MUST be used". The modulus's bits,
        // since some servers put a zero octet before it (section 6.3.1.1).
        Some("RSA") => octets("n").is_some_and(|n| {
            let zeros = n.iter().take_while(|octet| **octet == 0).count();
            let first = n.get(zeros).map_or(8, |octet| octet.leading_zeros() as usize);
            (n.len() - zeros) * 8 >= 2048 + first
        }),
        // Ed25519's are 32 octets (RFC 8032 section 5.1.5), the one kind of RFC 8037's that is taken. Whatever
        // the `crv`: jsonwebtoken goes by the `alg`, cuts a longer key and panics at a shorter one.
        Some("OKP") => octets("x").is_some_and(|x| x.len() == 32),
        _ => true,
    }
}

/// The HTTP client for the servers named `whose` (`providers'`): HTTPS only, no redirect, the timeout,
/// and `roots`, the root certificates (PEM) to trust in place of the system's, if given.
pub(crate) fn client(
    timeout: std::time::Duration,
    roots: Option<&str>,
    whose: &str,
) -> Result<reqwest::Client, String> {
    let builder = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .connect_timeout(timeout);
    let builder = match roots {
        Some(pem) => {
            let roots = reqwest::Certificate::from_pem_bundle(pem.as_bytes())
                .map_err(|_| format!("the {whose} root certificates are not PEM"))?;
            if roots.is_empty() {
                return Err(format!("the {whose} root certificates are none"));
            }
            builder.tls_certs_only(roots)
        }
        None => builder,
    };
    builder
        .build()
        .map_err(|error| format!("the HTTP client for {}: {error}", whose.trim_end_matches('\'')))
}

#[cfg(test)]
#[path = "tests/fetch.rs"]
mod tests;
