//! What a call to another server shares, a provider's or a client's issuer's: an HTTP client that
//! speaks HTTPS only, follows no redirect (openidconnect's documentation: following one "opens the
//! client up to SSRF") and gives up after a timeout; and how long what such a server answers is kept.

use chrono::Duration;
use reqwest::header::{CACHE_CONTROL, HeaderMap};

/// The least, the most and, without a `max-age`, the time a discovery document or a key set is kept.
const KEPT_LEAST: i64 = 300;
const KEPT_MOST: i64 = 86_400;
const KEPT_DEFAULT: i64 = 3_600;
/// The least time, in seconds, between two fetches of an issuer's keys for a `kid` they lack.
pub(crate) const REFETCH_EVERY: i64 = 60;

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
