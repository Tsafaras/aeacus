//! The issuers whose tokens a client may trade (RFC 8693's subject token): each found by its discovery
//! document at the issuer (OpenID Connect Discovery 1.0 section 4), whose `issuer` must be the one asked
//! for (section 4.3), and its keys at the document's `jwks_uri`, both kept in memory as long as their
//! answers say. A token's signature is checked by the key its `kid` names, with that key's algorithm,
//! never the token's to choose (RFC 8725 section 3.1). Only these two URLs are called, over HTTPS.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::calls::client;
use crate::core::model::Json;
use crate::methods::fetch::{REFETCH_EVERY, Slot, kept_for, right_length};

/// Why a token was refused, for the audit log.
pub(super) type Why = &'static str;

fn refused(why: Why, error: impl std::fmt::Display) -> Why {
    tracing::info!(why, %error, "a client's token was refused");
    why
}

/// A key of an issuer's, with the algorithm it signs with.
#[derive(Clone)]
struct Key {
    kid: Option<String>,
    algorithm: Algorithm,
    key: DecodingKey,
}

/// What is kept of an issuer: where its keys are, its keys, until when each is fresh, and when its keys
/// were last fetched again for a `kid` they lacked.
struct Entry {
    jwks_uri: Url,
    document_until: DateTime<Utc>,
    keys: Arc<Vec<Key>>,
    keys_until: DateTime<Utc>,
    refetched_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct Document {
    issuer: String,
    jwks_uri: String,
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<Value>,
}

/// The algorithms an issuer's key may sign with: asymmetric ones (RFC 7518 section 3.1), never `none`
/// nor a MAC, whose key would have to be shared.
const SIGNING: [&str; 9] = [
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA",
];

/// A key of a JWK Set, if it is one to verify signatures with: its `alg`, or, without one, the one its
/// type and curve allow. A key for another use, of another kind or of the wrong length is left out.
fn key_of(value: Value) -> Option<Key> {
    let field = |name: &str| value.get(name).and_then(Value::as_str);
    if field("use").is_some_and(|use_| use_ != "sig") || !right_length(&value) {
        return None;
    }
    let algorithm = match (field("alg"), field("kty"), field("crv")) {
        (Some(alg), _, _) if SIGNING.contains(&alg) => alg.parse().ok()?,
        (Some(_), _, _) => return None,
        (None, Some("RSA"), _) => Algorithm::RS256,
        (None, Some("EC"), Some("P-256")) => Algorithm::ES256,
        (None, Some("EC"), Some("P-384")) => Algorithm::ES384,
        (None, Some("OKP"), Some("Ed25519")) => Algorithm::EdDSA,
        _ => return None,
    };
    let kid = field("kid").map(str::to_owned);
    let jwk: Jwk = serde_json::from_value(value).ok()?;
    let key = DecodingKey::from_jwk(&jwk).ok()?;
    Some(Key { kid, algorithm, key })
}

/// The key a token's `kid` names; without one, the issuer's only key.
fn pick(keys: &[Key], kid: Option<&str>) -> Option<Key> {
    match (kid, keys) {
        (Some(kid), _) => keys.iter().find(|key| key.kid.as_deref() == Some(kid)).cloned(),
        (None, [one]) => Some(one.clone()),
        (None, _) => None,
    }
}

/// The issuers' HTTP client, and what it keeps of each.
pub(super) struct Issuers {
    client: reqwest::Client,
    cache: Mutex<HashMap<String, Arc<Slot<Entry>>>>,
}

impl Issuers {
    pub(super) fn new(timeout: std::time::Duration, roots: Option<&str>) -> Result<Self, String> {
        Ok(Self {
            client: client(timeout, roots, "issuers'")?,
            cache: Mutex::default(),
        })
    }

    /// A GET of one URL, as JSON: its body and headers, or why not.
    async fn get(&self, url: &Url, why: Why) -> Result<(Vec<u8>, HeaderMap), Why> {
        let request = self
            .client
            .get(url.clone())
            .header(ACCEPT, HeaderValue::from_static("application/json"));
        let response = crate::calls::send(request).await.map_err(|error| refused(why, error))?;
        if !response.status().is_success() {
            return Err(refused(why, response.status()));
        }
        let headers = response.headers().clone();
        let body = crate::calls::body(response)
            .await
            .map_err(|error| refused(why, error))?;
        Ok((body, headers))
    }

    /// Where the issuer's keys are, from its discovery document, and until when that is kept.
    async fn document(&self, issuer: &str, now: DateTime<Utc>) -> Result<(Url, DateTime<Utc>), Why> {
        // Discovery section 4: the path appended to the issuer, a terminating "/" removed (section 4.1).
        let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
        let url = Url::parse(&url).map_err(|error| refused("discovery_failed", error))?;
        let (body, headers) = self.get(&url, "discovery_failed").await?;
        let document: Document = serde_json::from_slice(&body).map_err(|error| refused("discovery_failed", error))?;
        if document.issuer != issuer {
            return Err(refused("discovery_failed", "the document names another issuer"));
        }
        let keys = Url::parse(&document.jwks_uri).map_err(|error| refused("discovery_failed", error))?;
        if keys.scheme() != "https" {
            return Err(refused("discovery_failed", "the keys are not at an https:// URL"));
        }
        Ok((keys, now + kept_for(&headers)))
    }

    /// The issuer's keys, and until when they are kept.
    async fn key_set(&self, jwks_uri: &Url, now: DateTime<Utc>) -> Result<(Arc<Vec<Key>>, DateTime<Utc>), Why> {
        let (body, headers) = self.get(jwks_uri, "keys_failed").await?;
        let set: KeySet = serde_json::from_slice(&body).map_err(|error| refused("keys_failed", error))?;
        let keys = set.keys.into_iter().filter_map(key_of).collect();
        Ok((Arc::new(keys), now + kept_for(&headers)))
    }

    /// The cache's place for an issuer: one lock to each, so that requests at once share one fetch.
    fn slot(&self, issuer: &str) -> Arc<Slot<Entry>> {
        let mut slots = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        slots.entry(issuer.to_owned()).or_default().clone()
    }

    /// The issuer's keys: kept while fresh, else fetched. A fetch that fails leaves what was kept as it
    /// was, to be tried again by the next request, and refuses those that waited on it as it was.
    async fn keys(&self, issuer: &str, now: DateTime<Utc>) -> Result<Arc<Vec<Key>>, Why> {
        let slot = self.slot(issuer);
        let (mut kept, may_fetch) = slot.lock().await;
        if let Some(entry) = kept.as_mut().filter(|entry| now < entry.document_until) {
            if now >= entry.keys_until {
                may_fetch?;
                let (keys, until) = slot.tried(self.key_set(&entry.jwks_uri, now).await)?;
                (entry.keys, entry.keys_until) = (keys, until);
            }
            return Ok(entry.keys.clone());
        }
        may_fetch?;
        let (jwks_uri, document_until) = slot.tried(self.document(issuer, now).await)?;
        let (keys, keys_until) = slot.tried(self.key_set(&jwks_uri, now).await)?;
        let refetched_at = kept.as_ref().and_then(|entry| entry.refetched_at);
        *kept = Some(Entry {
            jwks_uri,
            document_until,
            keys: keys.clone(),
            keys_until,
            refetched_at,
        });
        Ok(keys)
    }

    /// The keys fetched again for a token whose `kid` the kept ones lack (a key rotated in), at most
    /// once in [`REFETCH_EVERY`] for each issuer, so that tokens of made-up `kid`s can't have the issuer
    /// asked at every request: None when the last refetch was too recent.
    async fn refetch(&self, issuer: &str, now: DateTime<Utc>) -> Result<Option<Arc<Vec<Key>>>, Why> {
        let slot = self.slot(issuer);
        let (mut kept, may_fetch) = slot.lock().await;
        let Some(entry) = kept.as_mut() else {
            return Ok(None);
        };
        if entry
            .refetched_at
            .is_some_and(|at| now < at + Duration::seconds(REFETCH_EVERY))
        {
            return Ok(None);
        }
        may_fetch?;
        entry.refetched_at = Some(now);
        let (keys, until) = slot.tried(self.key_set(&entry.jwks_uri, now).await)?;
        (entry.keys, entry.keys_until) = (keys.clone(), until);
        Ok(Some(keys))
    }

    /// A token's claims, if it is signed by a key of the issuer's, with that key's algorithm. Its claims
    /// are the caller's to check.
    pub(super) async fn verify(&self, issuer: &str, token: &str, now: DateTime<Utc>) -> Result<Json, Why> {
        let header = jsonwebtoken::decode_header(token).map_err(|error| refused("malformed", error))?;
        let kid = header.kid.as_deref();
        let key = match pick(&self.keys(issuer, now).await?, kid) {
            Some(key) => key,
            None => {
                let again = self.refetch(issuer, now).await?;
                let again = again.and_then(|keys| pick(&keys, kid));
                again.ok_or_else(|| refused("unknown_key", "no key of the issuer's has the token's kid"))?
            }
        };
        if header.alg != key.algorithm {
            return Err(refused("wrong_algorithm", "the token's alg is not its key's"));
        }
        let mut validation = Validation::new(key.algorithm);
        // Every claim is checked by the caller, against the service's clock, which tests move.
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        match jsonwebtoken::decode::<Json>(token, &key.key, &validation) {
            Ok(data) => Ok(data.claims),
            Err(error) if *error.kind() == ErrorKind::InvalidSignature => Err(refused("bad_signature", error)),
            Err(error) => Err(refused("malformed", error)),
        }
    }
}
