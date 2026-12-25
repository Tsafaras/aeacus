//! The issuers of other servers' tokens: the providers a user signs in with, and those whose tokens a client
//! may trade. Each is found by its discovery document at the issuer (OpenID Connect Discovery 1.0 section
//! 4), whose `issuer` must be the one asked for (section 4.3), and its keys at the document's `jwks_uri`,
//! both kept in memory as long as their answers say. A token's signature is checked by the key its `kid`
//! names, with that key's algorithm, never the token's to choose (RFC 8725 section 3.1). Only these two
//! URLs are called, over HTTPS.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, Duration, Utc};
use reqwest::header::{ACCEPT, HeaderMap};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::core::jwt::Token;
use crate::core::model::Json;
use crate::methods::fetch::{REFETCH_EVERY, Slot, Why, answer, kept_for, refused};
use crate::methods::jwk::Key;

/// What is kept of an issuer: what its document says, its keys, until when each is fresh, and when its keys
/// were last fetched again for a `kid` they lacked.
struct Entry<D> {
    document: Arc<D>,
    jwks_uri: String,
    document_until: DateTime<Utc>,
    keys: Arc<Vec<Key>>,
    keys_until: DateTime<Utc>,
    refetched_at: Option<DateTime<Utc>>,
}

#[derive(Deserialize)]
struct Document<D> {
    issuer: String,
    jwks_uri: String,
    #[serde(flatten)]
    more: D,
}

#[derive(Deserialize)]
struct KeySet {
    keys: Vec<Value>,
}

/// The key a token's `kid` names: of keys of two kinds under one name, which RFC 7517 section 4.5 allows, the
/// one its `alg` fits. Without a `kid`, the issuer's only key (OpenID Connect Core section 10.1: with several,
/// "a kid value MUST be provided").
fn pick(keys: &[Key], token: &Token) -> Option<Key> {
    let Some(kid) = token.header.kid.as_deref() else {
        return if let [one] = keys { Some(one.clone()) } else { None };
    };
    let named = || keys.iter().filter(|key| key.kid.as_deref() == Some(kid));
    named().find(|key| token.fits(*key)).or_else(|| named().next()).cloned()
}

/// The issuers, and what is kept of each. `D` is what its owner reads of a discovery document besides: a
/// document without it is refused, and not kept.
pub(crate) struct Issuers<D> {
    client: reqwest::Client,
    cache: Mutex<HashMap<String, Arc<Slot<Entry<D>>>>>,
}

impl<D: DeserializeOwned> Issuers<D> {
    pub(crate) fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            cache: Mutex::default(),
        }
    }

    /// A GET of one URL, as JSON: its body and headers, or why not.
    async fn get(&self, url: &str, why: Why) -> Result<(Vec<u8>, HeaderMap), Why> {
        answer(self.client.get(url).header(ACCEPT, "application/json"), why).await
    }

    /// The issuer's discovery document, and until when it is kept.
    async fn document(&self, issuer: &str, now: DateTime<Utc>) -> Result<(Document<D>, DateTime<Utc>), Why> {
        // Discovery section 4: the path appended to the issuer, a terminating "/" removed (section 4.1).
        let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
        let (body, headers) = self.get(&url, "discovery_failed").await?;
        let document: Document<D> =
            serde_json::from_slice(&body).map_err(|error| refused("discovery_failed", error))?;
        if document.issuer != issuer {
            return Err(refused("discovery_failed", "the document names another issuer"));
        }
        Ok((document, now + kept_for(&headers)))
    }

    /// The issuer's keys, and until when they are kept.
    async fn key_set(&self, jwks_uri: &str, now: DateTime<Utc>) -> Result<(Arc<Vec<Key>>, DateTime<Utc>), Why> {
        let (body, headers) = self.get(jwks_uri, "keys_failed").await?;
        let set: KeySet = serde_json::from_slice(&body).map_err(|error| refused("keys_failed", error))?;
        let keys = set.keys.iter().filter_map(Key::read).collect();
        Ok((Arc::new(keys), now + kept_for(&headers)))
    }

    /// The cache's place for an issuer: one lock to each, so that requests at once share one fetch.
    fn slot(&self, issuer: &str) -> Arc<Slot<Entry<D>>> {
        let mut slots = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        slots.entry(issuer.to_owned()).or_default().clone()
    }

    /// What the issuer's document says, and its keys: kept while fresh, else fetched. A fetch that fails
    /// leaves what was kept as it was, to be tried again by the next request, and refuses those that waited
    /// on it as it was.
    pub(crate) async fn kept(&self, issuer: &str, now: DateTime<Utc>) -> Result<(Arc<D>, Arc<Vec<Key>>), Why> {
        let slot = self.slot(issuer);
        let (mut kept, may_fetch) = slot.lock().await;
        if let Some(entry) = kept.as_mut().filter(|entry| now < entry.document_until) {
            if now >= entry.keys_until {
                may_fetch?;
                let (keys, until) = slot.tried(self.key_set(&entry.jwks_uri, now).await)?;
                (entry.keys, entry.keys_until) = (keys, until);
            }
            return Ok((entry.document.clone(), entry.keys.clone()));
        }
        may_fetch?;
        let (document, document_until) = slot.tried(self.document(issuer, now).await)?;
        let (keys, keys_until) = slot.tried(self.key_set(&document.jwks_uri, now).await)?;
        let refetched_at = kept.as_ref().and_then(|entry| entry.refetched_at);
        let entry = kept.insert(Entry {
            document: Arc::new(document.more),
            jwks_uri: document.jwks_uri,
            document_until,
            keys,
            keys_until,
            refetched_at,
        });
        Ok((entry.document.clone(), entry.keys.clone()))
    }

    /// The keys fetched again for a token whose `kid` the kept ones lack (OpenID Connect Core section
    /// 10.1.1: a key rotated in), at most once in [`REFETCH_EVERY`] for each issuer, so that tokens of
    /// made-up `kid`s can't have the issuer asked at every request: None when the last refetch was too
    /// recent.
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

    /// A token's claims, if it is signed by a key of the issuer's, with that key's algorithm; else why not:
    /// `unknown_key`, or what [`Token::claims`] says. Its claims are the caller's to check.
    pub(crate) async fn verify(&self, issuer: &str, token: &Token<'_>, now: DateTime<Utc>) -> Result<Json, Why> {
        let (_, keys) = self.kept(issuer, now).await?;
        let key = match pick(&keys, token) {
            Some(key) => key,
            None => {
                let again = self.refetch(issuer, now).await?;
                again.and_then(|keys| pick(&keys, token)).ok_or("unknown_key")?
            }
        };
        token.claims(&key)
    }
}
