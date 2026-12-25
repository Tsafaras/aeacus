//! Clients of a user's: scripts, services and CI jobs that call the host's API as the user, within the
//! scope they were given, with no person at an inbox or a device. A client is made by its user, after a
//! fresh proof, or by an admin, and proves itself in one of two ways, each traded at `POST
//! /clients/token` for a short-lived access token, never a session or a refresh token:
//!
//! - **A key of its own** (`client_credentials`, RFC 6749 section 4.4, with RFC 7523's client
//!   authentication as RFC 10070 updates it): the client signs an assertion with its private key, and
//!   the server keeps the public half alone (RFC 9700 section 2.5: "authorization servers do not need to
//!   store sensitive symmetric keys"). An assertion is good once.
//! - **A token of an issuer the host trusts** (RFC 8693's token exchange): a CI job's or a workload's,
//!   signed by its platform (GitLab, GitHub Actions, a Kubernetes cluster), about one subject, its
//!   audience this server. Nothing is kept that could be stolen.
//!
//! What holds:
//! - every refusal of a proof is the same, to the byte, whatever the cause (a client nobody has,
//!   revoked, run out, of a banned or deleted user, a bad signature, a used assertion): `invalid_client`
//!   for a key's assertion (RFC 7523 section 3.2), `invalid_request` for an issuer's token (RFC 8693
//!   section 2.2.2). The audit log says which;
//! - a client nobody has is checked against a key nobody holds, so its assertion is checked as fully;
//! - the token is the user's, signed and completed by the hook as any other, with the client's
//!   `client_id`, `act` and `scope`, and no `sid`, `auth_time`, `amr` or `acr`
//!   ([`Core::sign_in_client`]); the crate's own routes refuse it (`client_token`), so a client never
//!   makes a client, changes a way in or the second step, nor ends a session;
//! - a client revoked stops getting tokens at once, and its tokens stop at once for a host that asks
//!   ([`Clients::authenticate`]); else when they run out.

use std::collections::HashSet;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use super::SignInMethod;
use crate::core::audit::{Origin, Trail, Who};
use crate::core::config::{AuthConfig, seconds, within};
use crate::core::error::{AuthError, StoreError};
use crate::core::expiry::in_batches;
use crate::core::input::text;
use crate::core::model::{Json, User, format_time};
use crate::core::secret::{Secret, sha256_hex};
use crate::core::service::{ClientToken, Core, Delegated};

#[cfg(feature = "axum")]
mod http;
mod issuers;
pub mod store;

use issuers::Issuers;
use store::{Added, Assertion, Client, ClientStore, Credential, Found, NewClient};

/// Its name: in the audit log, `GET /settings` and the notice of a client made or revoked.
pub const NAME: &str = "clients";
/// RFC 6749 section 4.4.2's grant: a client's key.
pub const CLIENT_CREDENTIALS: &str = "client_credentials";
/// RFC 8693 section 2.1's grant: an issuer's token.
pub const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
/// RFC 7523 section 2.2's assertion type.
pub const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// RFC 8693 section 3: the token issued, an access token of this server's.
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
/// The kinds of subject token taken: a JWT (RFC 7519 section 9), or an ID token (RFC 8693 section 3).
const SUBJECT_TOKEN_TYPES: [&str; 2] = [
    "urn:ietf:params:oauth:token-type:jwt",
    "urn:ietf:params:oauth:token-type:id_token",
];
/// RFC 10070 section 4: a client authentication JWT's explicit type.
const ASSERTION_TYP: &str = "client-authentication+jwt";
/// The farthest ahead an assertion's `exp` may be, in seconds: RFC 7523 section 3 item 4 lets the server
/// "reject JWTs with an "exp" claim value that is unreasonably far in the future", and an assertion
/// used is remembered until then.
const LONGEST_ASSERTION: i64 = 3600;
/// How old the stamp of a client's last use is before a use moves it, in seconds.
const STAMP_EVERY: i64 = 3600;
const LONGEST_NAME: usize = 64;
const LONGEST_SUBJECT: usize = 1024;
const LONGEST_JTI: usize = 256;
/// The longest token taken, in bytes: a JWT is a few kilobytes at most.
const LONGEST_TOKEN: usize = 16_384;
/// A public P-256 key whose private key nobody here holds: what an assertion of a client nobody has is
/// checked against, as fully as against a real one, and refused.
const NOBODY_X: &str = "wn5_bfwXgxX8Bt9jLP6MG-YRXgWFHGgpkEWrlaEayPM";
const NOBODY_Y: &str = "j3u3nBiyFfh1n6JFqzS8_Bo7Bi9nXBM6dWf5ANsIX8Q";

/// The scopes a client may be given, and the ways it may prove itself.
///
/// Read from a host's configuration as [`crate::AuthConfig`] is: every field has the default of
/// [`ClientSettings::new`], with no scope.
#[derive(Debug, Clone, Deserialize)]
#[serde(default = "ClientSettings::unnamed", deny_unknown_fields)]
pub struct ClientSettings {
    /// The scopes there are: short plain words of the host's (lower-case letters, digits, `_`, `.`, `:`
    /// and `-`), which its services read in a token's `scope`. A client is given some of them.
    pub scopes: Vec<String>,
    /// Whether a client may prove itself with a key of its own: on.
    pub keys: bool,
    /// The issuers whose tokens a client may trade, each an `https://` issuer identifier with a discovery
    /// document: none. `https://gitlab.com` for GitLab's CI, `https://token.actions.githubusercontent.com`
    /// for GitHub Actions.
    pub issuers: Vec<String>,
    /// The most clients not revoked a user may have: twenty; one at least.
    pub most: u32,
    /// How long a call to an issuer may take: ten seconds; one to sixty.
    #[serde(deserialize_with = "seconds")]
    pub timeout: Duration,
    /// The root certificates (PEM) an issuer's certificate is checked against, in place of the system's:
    /// for an issuer under the host's own authority.
    pub roots: Option<String>,
}

impl ClientSettings {
    fn unnamed() -> Self {
        Self::new(&[])
    }

    /// These scopes, a client's key on, no issuer.
    pub fn new(scopes: &[&str]) -> Self {
        Self {
            scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            keys: true,
            issuers: Vec::new(),
            most: 20,
            timeout: Duration::seconds(10),
            roots: None,
        }
    }

    fn check(&self) -> Result<(), String> {
        if !self.keys && self.issuers.is_empty() {
            return Err("a client proves itself with a key or an issuer's token: allow one".to_owned());
        }
        if self.most == 0 {
            return Err("a user may have one client at least".to_owned());
        }
        within("call to an issuer's timeout", self.timeout, 1, 60)?;
        for (at, scope) in self.scopes.iter().enumerate() {
            if !is_word(scope) {
                return Err(format!(
                    "the scope {scope:?} must be 1 to 64 lower-case letters, digits, _, ., : or -"
                ));
            }
            if self.scopes[..at].contains(scope) {
                return Err(format!("the scope {scope} is named twice"));
            }
        }
        for (at, issuer) in self.issuers.iter().enumerate() {
            let url = Url::parse(issuer).map_err(|_| format!("the issuer {issuer:?} is no URL"))?;
            // An issuer is called for its keys, over HTTPS only.
            if url.scheme() != "https" || url.query().is_some() || url.fragment().is_some() {
                return Err(format!(
                    "the issuer {issuer:?} must be https://, with no query or fragment"
                ));
            }
            if self.issuers[..at].contains(issuer) {
                return Err(format!("the issuer {issuer} is named twice"));
            }
        }
        Ok(())
    }
}

/// A scope's word: RFC 6749 section 3.3's `scope-token`, narrowed to what a host names plainly.
fn is_word(word: &str) -> bool {
    let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | ':' | '-');
    (1..=64).contains(&word.len()) && word.chars().all(plain)
}

/// Clients of users': their store, their settings, and the issuers' keys.
pub struct Clients {
    store: Arc<dyn ClientStore>,
    settings: ClientSettings,
    issuers: Option<Issuers>,
}

/// `POST /clients`, `POST /admin/users/{id}/clients`: a client to make.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct AddRequest {
    /// What its user calls it.
    pub name: Option<String>,
    /// The scope it is given, space-separated: of the settings' scopes.
    pub scope: Option<String>,
    /// Its public key, a JWK of an EC P-256 key; or else `issuer` and `subject`. A secret, should a
    /// private key be sent by mistake: it is refused, and written nowhere.
    pub jwk: Option<Secret<Value>>,
    /// The issuer whose tokens it trades, one of the settings'.
    pub issuer: Option<String>,
    /// The `sub` those tokens have: GitLab's `project_path:group/project:ref_type:branch:ref:main`.
    pub subject: Option<String>,
    /// When it runs out (RFC 3339), if it does.
    pub expires_at: Option<String>,
}

/// A client's token, as the host's own routes take it ([`Clients::authenticate`]).
#[derive(Debug, Clone)]
pub struct AuthenticatedClient {
    /// The user it acts for.
    pub user: User,
    /// The client.
    pub client: Client,
    /// The scope of the token: what the client may do.
    pub scope: Vec<String>,
}

/// The one refusal of a key's assertion, whatever the cause (RFC 7523 section 3.2, RFC 7521 section
/// 4.2.1: `invalid_client`). A 400, not a 401: no `Authorization` header was tried, which a 401 would
/// answer with a challenge (RFC 6749 section 5.2).
fn assertion_refused() -> AuthError {
    AuthError::bad_request("invalid_client", "The client's assertion is not accepted")
}

/// The one refusal of an issuer's token, whatever the cause (RFC 8693 section 2.2.2: `invalid_request`
/// for a subject token "invalid for any reason, or ... unacceptable based on policy").
fn subject_refused() -> AuthError {
    AuthError::bad_request("invalid_request", "The subject token is not accepted")
}

fn store_failed(error: StoreError) -> AuthError {
    AuthError::from_store(error, "Database error with a client")
}

fn no_client() -> AuthError {
    AuthError::not_found("client_not_found", "No such client")
}

/// A token's claims, read before anything is verified: only to find whose key to verify it with.
fn unverified(token: &str) -> Option<Json> {
    let mut parts = token.split('.');
    let (Some(_), Some(payload), Some(_), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

fn claim<'a>(claims: &'a Json, name: &str) -> Option<&'a str> {
    claims.get(name).and_then(Value::as_str)
}

/// A NumericDate claim (RFC 7519 section 2), in whole seconds.
fn time(claims: &Json, name: &str) -> Option<i64> {
    claims.get(name).and_then(Value::as_f64).map(|seconds| seconds as i64)
}

/// The public key a client is made with: an EC P-256 key (ES256, the one algorithm of the crate's), its
/// point on the curve, and nothing private. Kept as its four members alone.
pub fn public_key(jwk: &Value) -> Result<Value, AuthError> {
    let field = |name: &str| jwk.get(name).and_then(Value::as_str);
    if jwk.get("d").is_some() {
        return Err(AuthError::validation(
            "The jwk has a private part (d): a client's private key never leaves it",
        ));
    }
    if field("kty") != Some("EC") || field("crv") != Some("P-256") {
        return Err(AuthError::validation(
            "The jwk must be an EC key on the curve P-256 (ES256)",
        ));
    }
    if field("alg").is_some_and(|alg| alg != "ES256") || field("use").is_some_and(|use_| use_ != "sig") {
        return Err(AuthError::validation("The jwk must be for ES256 signatures"));
    }
    let coordinate = |name: &str| URL_SAFE_NO_PAD.decode(field(name).unwrap_or_default()).ok();
    let point = match (coordinate("x"), coordinate("y")) {
        (Some(x), Some(y)) if x.len() == 32 && y.len() == 32 => [&[4u8][..], &x, &y].concat(),
        _ => {
            return Err(AuthError::validation(
                "The jwk's x and y must be 32 bytes each, base64url",
            ));
        }
    };
    if p256::PublicKey::from_sec1_bytes(&point).is_err() {
        return Err(AuthError::validation("The jwk's x and y are no point of P-256"));
    }
    Ok(json!({"kty": "EC", "crv": "P-256", "x": field("x"), "y": field("y")}))
}

/// What a client and its user are shown of it.
fn shown(client: &Client) -> Value {
    let time = |at: &Option<DateTime<Utc>>| at.as_ref().map(format_time);
    let mut shown = json!({
        "id": client.id,
        "name": client.name,
        "scope": client.scope.join(" "),
        "created_at": format_time(&client.created_at),
        "expires_at": time(&client.expires_at),
        "used_at": time(&client.used_at),
    });
    match &client.credential {
        Credential::Key(jwk) => shown["jwk"] = jwk.clone(),
        Credential::Issued { issuer, subject } => {
            shown["issuer"] = issuer.as_str().into();
            shown["subject"] = subject.as_str().into();
        }
    }
    shown
}

/// A token request: a form (RFC 6749 section 4.4.2, RFC 8693 section 2.1), each parameter once (section
/// 3.2: "MUST NOT be included more than once") but `resource` and `audience`, which RFC 8693 lets repeat.
pub struct Form(Vec<(String, String)>);

impl Form {
    /// Reads a form's body, and refuses one that names a parameter twice.
    pub fn parse(body: &[u8]) -> Result<Self, AuthError> {
        let pairs: Vec<(String, String)> = url::form_urlencoded::parse(body).into_owned().collect();
        // Anyone sends it, and a body has room for some 400,000 names: each is looked up, not held to all before.
        let mut seen = HashSet::new();
        for (name, _) in &pairs {
            let repeats = name != "resource" && name != "audience";
            if repeats && !seen.insert(name) {
                return Err(AuthError::validation(format!("The parameter {name} is sent twice")));
            }
        }
        Ok(Self(pairs))
    }

    /// A parameter's value: one sent empty is not sent (RFC 6749 section 3.1: "treated as if they were
    /// omitted").
    pub fn get(&self, name: &str) -> Option<&str> {
        self.all(name).next()
    }

    fn all(&self, name: &str) -> impl Iterator<Item = &str> {
        let name = name.to_owned();
        self.0
            .iter()
            .filter(move |(named, value)| *named == name && !value.is_empty())
            .map(|(_, value)| value.as_str())
    }
}

/// A scope asked for (RFC 6749 section 3.3): its words, or None when none is asked.
fn asked_scope(scope: Option<&str>) -> Result<Option<Vec<String>>, AuthError> {
    let Some(scope) = scope else { return Ok(None) };
    let words: Vec<String> = scope.split(' ').map(str::to_owned).collect();
    if !words.iter().all(|word| is_word(word)) {
        return Err(AuthError::bad_request(
            "invalid_scope",
            "The scope is not words a scope has",
        ));
    }
    Ok(Some(words))
}

impl Clients {
    /// The method, with its store and its settings, which are refused if they aren't safe.
    pub fn new(store: Arc<dyn ClientStore>, settings: ClientSettings) -> Result<Self, String> {
        settings.check()?;
        let issuers = if settings.issuers.is_empty() {
            None
        } else {
            let timeout = settings
                .timeout
                .to_std()
                .map_err(|_| "the call to an issuer's timeout".to_owned())?;
            Some(Issuers::new(timeout, settings.roots.as_deref())?)
        };
        Ok(Self {
            store,
            settings,
            issuers,
        })
    }

    fn grant_types(&self) -> Vec<&'static str> {
        let keys = self.settings.keys.then_some(CLIENT_CREDENTIALS);
        let issuers = self.issuers.as_ref().map(|_| TOKEN_EXCHANGE);
        keys.into_iter().chain(issuers).collect()
    }

    // --- a token --------------------------------------------------------------------------------------

    /// `POST /clients/token`: a token for a client's proof, its key's assertion or an issuer's token,
    /// with the scope asked for, if it is of the client's. The answer of RFC 6749 section 5.1, and for an
    /// exchange RFC 8693 section 2.2.1's `issued_token_type`.
    #[tracing::instrument(skip_all)]
    pub async fn token(&self, core: &Core, origin: Origin, form: &Form) -> Result<Value, AuthError> {
        match form.get("grant_type") {
            None => Err(AuthError::validation("A grant_type is required")),
            Some(CLIENT_CREDENTIALS) if self.settings.keys => self.by_key(core, origin, form).await,
            Some(TOKEN_EXCHANGE) if self.issuers.is_some() => self.by_token(core, origin, form).await,
            Some(_) => Err(AuthError::bad_request(
                "unsupported_grant_type",
                "The grant_type is not one this server takes",
            )),
        }
    }

    /// A key's assertion (RFC 7523 section 2.2, as RFC 10070 updates it), with the client credentials
    /// grant.
    async fn by_key(&self, core: &Core, origin: Origin, form: &Form) -> Result<Value, AuthError> {
        if form.get("client_assertion_type") != Some(JWT_BEARER) {
            return Err(AuthError::bad_request(
                "invalid_client",
                format!("A client authenticates with client_assertion_type {JWT_BEARER}"),
            ));
        }
        let Some(assertion) = form.get("client_assertion") else {
            return Err(AuthError::bad_request(
                "invalid_client",
                "A client_assertion is required",
            ));
        };
        if assertion.len() > LONGEST_TOKEN {
            return Err(AuthError::bad_request(
                "invalid_client",
                "The client_assertion is too long",
            ));
        }
        let asked = asked_scope(form.get("scope"))?;
        let mut trail = Trail::default().with("grant", CLIENT_CREDENTIALS);
        let checked = self.assertion(core, assertion, form.get("client_id"), &mut trail).await;
        let checked = checked.and_then(|(found, used)| Ok((self.delegated(found, asked)?, used)));
        let (delegated, used) = match checked {
            Ok((delegated, used)) => (Ok(delegated), Some(used)),
            Err(refused) => (Err(refused), None),
        };
        let scope = delegated
            .as_ref()
            .map(|delegated| delegated.scope.clone())
            .unwrap_or_default();
        let store = self.store.clone();
        let redeem = move |entry, now: DateTime<Utc>| async move {
            let Some((id, assertion)) = used else { return Ok(None) };
            let stamp_before = now - Duration::seconds(STAMP_EVERY);
            store.use_client(id, Some(&assertion), now, stamp_before, entry).await
        };
        let issued = core.sign_in_client(origin, self, delegated, assertion_refused(), trail, redeem);
        Ok(answer(issued.await?, &scope, false))
    }

    /// Checks a key's assertion without using it up: whose client it names, its signature by that
    /// client's key (a client nobody has, by a key nobody holds), then its claims (RFC 7523 section 3).
    async fn assertion(
        &self,
        core: &Core,
        token: &str,
        named: Option<&str>,
        trail: &mut Trail,
    ) -> Result<(Found, (Uuid, Assertion)), AuthError> {
        let refused = assertion_refused;
        let claims = unverified(token).ok_or_else(|| trail.refuse("malformed", refused()))?;
        // Section 3 item 2: for client authentication, "the subject MUST be the client_id".
        let id: Uuid = claim(&claims, "sub")
            .and_then(|sub| sub.parse().ok())
            .ok_or_else(|| trail.refuse("no_client", refused()))?;
        trail.set("client_id", id.to_string());
        let found = self.store.client(id).await.map_err(store_failed)?;
        if let Some(found) = &found {
            trail.who = Who::User(found.user.id);
        }
        let key = match found.as_ref().map(|found| &found.client.credential) {
            Some(Credential::Key(jwk)) => jwk.clone(),
            _ => json!({"x": NOBODY_X, "y": NOBODY_Y}),
        };
        let checked = verify_assertion(token, &key);
        let Some(found) = found else {
            return Err(trail.refuse("no_client", refused()));
        };
        if !matches!(found.client.credential, Credential::Key(_)) {
            return Err(trail.refuse("wrong_kind", refused()));
        }
        let claims = checked.map_err(|why| trail.refuse(why, refused()))?;
        let now = core.clock.now().timestamp();
        // Item 1: the client issued it; RFC 7521 section 4.2: a `client_id` sent names the same client.
        // Each is read as `sub` was, a UUID in any case.
        let same = |named: &str| named.parse() == Ok(id);
        if !claim(&claims, "iss").is_some_and(same) || !named.is_none_or(same) {
            return Err(trail.refuse("wrong_issuer", refused()));
        }
        // RFC 10070 section 4 (item 3, B): the issuer identifier "as its sole audience value".
        let sole = match claims.get("aud") {
            Some(Value::String(aud)) => aud == &core.config.issuer,
            Some(Value::Array(all)) => matches!(all.as_slice(), [Value::String(aud)] if aud == &core.config.issuer),
            _ => false,
        };
        if !sole {
            return Err(trail.refuse("wrong_audience", refused()));
        }
        // Item 4: an `exp`, not passed, and not far ahead, for an assertion used is remembered until then.
        let exp = time(&claims, "exp").ok_or_else(|| trail.refuse("no_exp", refused()))?;
        if exp <= now {
            return Err(trail.refuse("expired_assertion", refused()));
        }
        if exp > now + LONGEST_ASSERTION {
            return Err(trail.refuse("assertion_too_long", refused()));
        }
        // Item 5.
        if time(&claims, "nbf").is_some_and(|nbf| nbf > now) {
            return Err(trail.refuse("not_yet", refused()));
        }
        // Item 7: a `jti`, which the store remembers, so the assertion is good once.
        let jti = claim(&claims, "jti").filter(|jti| (1..=LONGEST_JTI).contains(&jti.len()));
        let jti = jti.ok_or_else(|| trail.refuse("no_jti", refused()))?;
        if !found.client.is_good(core.clock.now()) {
            let why = if found.client.revoked_at.is_some() {
                "revoked"
            } else {
                "expired"
            };
            return Err(trail.refuse(why, refused()));
        }
        let expires_at = DateTime::from_timestamp(exp, 0).ok_or_else(|| trail.refuse("no_exp", refused()))?;
        let used = Assertion {
            jti_hash: sha256_hex(&Secret::new(jti.to_owned())),
            expires_at,
        };
        Ok((found, (id, used)))
    }

    /// An issuer's token (RFC 8693 section 2.1), traded for the client of the `client_id` sent.
    async fn by_token(&self, core: &Core, origin: Origin, form: &Form) -> Result<Value, AuthError> {
        let Some(issuers) = &self.issuers else {
            return Err(AuthError::bad_request(
                "unsupported_grant_type",
                "The grant_type is not one this server takes",
            ));
        };
        let Some(token) = form.get("subject_token") else {
            return Err(AuthError::validation("A subject_token is required"));
        };
        if token.len() > LONGEST_TOKEN {
            return Err(AuthError::validation("The subject_token is too long"));
        }
        if !form
            .get("subject_token_type")
            .is_some_and(|kind| SUBJECT_TOKEN_TYPES.contains(&kind))
        {
            return Err(AuthError::validation(format!(
                "The subject_token_type must be {} or {}",
                SUBJECT_TOKEN_TYPES[0], SUBJECT_TOKEN_TYPES[1]
            )));
        }
        if form
            .get("requested_token_type")
            .is_some_and(|kind| kind != ACCESS_TOKEN_TYPE)
        {
            return Err(AuthError::validation(format!(
                "The requested_token_type can only be {ACCESS_TOKEN_TYPE}"
            )));
        }
        if [
            "actor_token",
            "actor_token_type",
            "client_assertion",
            "client_assertion_type",
        ]
        .iter()
        .any(|name| form.get(name).is_some())
        {
            return Err(AuthError::validation(
                "An actor token, or a client's assertion, is not taken with a token exchange",
            ));
        }
        // Section 2.2.2: `invalid_target` for a target the server will not issue a token for. Its one
        // target is the host's services.
        let audience = &core.config.audience;
        if form
            .all("resource")
            .chain(form.all("audience"))
            .any(|target| target != audience)
        {
            return Err(AuthError::bad_request(
                "invalid_target",
                format!("A token is issued for {audience} only"),
            ));
        }
        let Some(id) = form.get("client_id").and_then(|id| id.parse::<Uuid>().ok()) else {
            return Err(AuthError::validation("A client_id, a client's id, is required"));
        };
        let asked = asked_scope(form.get("scope"))?;
        let mut trail = Trail::default()
            .with("grant", TOKEN_EXCHANGE)
            .with("client_id", id.to_string());
        let checked = self.issued(core, issuers, token, id, &mut trail).await;
        let delegated = checked.and_then(|found| self.delegated(found, asked));
        let scope = delegated
            .as_ref()
            .map(|delegated| delegated.scope.clone())
            .unwrap_or_default();
        let store = self.store.clone();
        let redeem = move |entry, now: DateTime<Utc>| async move {
            let stamp_before = now - Duration::seconds(STAMP_EVERY);
            store.use_client(id, None, now, stamp_before, entry).await
        };
        let issued = core.sign_in_client(origin, self, delegated, subject_refused(), trail, redeem);
        Ok(answer(issued.await?, &scope, true))
    }

    /// Checks an issuer's token for a client: the issuer one of the settings', its signature by the
    /// issuer's key, then that its issuer and subject are the client's, its audience this server, and its
    /// time good (RFC 7519 section 4.1). The client is asked of the store whatever the token.
    async fn issued(
        &self,
        core: &Core,
        issuers: &Issuers,
        token: &str,
        id: Uuid,
        trail: &mut Trail,
    ) -> Result<Found, AuthError> {
        let refused = subject_refused;
        let claims = unverified(token).ok_or_else(|| trail.refuse("malformed", refused()))?;
        let issuer = claim(&claims, "iss").filter(|iss| self.settings.issuers.iter().any(|ours| ours == iss));
        // An issuer the host does not trust is refused from the request and the settings alone.
        let issuer = issuer.ok_or_else(|| trail.refuse("unknown_issuer", refused()))?;
        trail.set("issuer", issuer);
        let found = self.store.client(id).await.map_err(store_failed)?;
        if let Some(found) = &found {
            trail.who = Who::User(found.user.id);
        }
        let now = core.clock.now();
        let verified = issuers.verify(issuer, token, now).await;
        let Some(found) = found else {
            return Err(trail.refuse("no_client", refused()));
        };
        let claims = verified.map_err(|why| trail.refuse(why, refused()))?;
        let Credential::Issued { issuer, subject } = &found.client.credential else {
            return Err(trail.refuse("wrong_kind", refused()));
        };
        if claim(&claims, "iss") != Some(issuer.as_str()) {
            return Err(trail.refuse("wrong_issuer", refused()));
        }
        if claim(&claims, "sub") != Some(subject.as_str()) {
            return Err(trail.refuse("wrong_subject", refused()));
        }
        // RFC 7519 section 4.1.3: a principal not named in `aud` "MUST" reject the token. This server is
        // named by its issuer identifier.
        let ours = |aud: &Value| aud.as_str() == Some(core.config.issuer.as_str());
        let named = match claims.get("aud") {
            Some(Value::Array(all)) => all.iter().any(ours),
            Some(aud) => ours(aud),
            None => false,
        };
        if !named {
            return Err(trail.refuse("wrong_audience", refused()));
        }
        let seconds = now.timestamp();
        if !time(&claims, "exp").is_some_and(|exp| seconds < exp) {
            return Err(trail.refuse("expired_token", refused()));
        }
        if time(&claims, "nbf").is_some_and(|nbf| nbf > seconds) {
            return Err(trail.refuse("not_yet", refused()));
        }
        if !found.client.is_good(now) {
            let why = if found.client.revoked_at.is_some() {
                "revoked"
            } else {
                "expired"
            };
            return Err(trail.refuse(why, refused()));
        }
        Ok(found)
    }

    /// What a client that proved itself gets: its scope, or the part of it asked for (RFC 6749 section
    /// 3.3); more is refused, `invalid_scope`.
    fn delegated(&self, found: Found, asked: Option<Vec<String>>) -> Result<Delegated, AuthError> {
        let scope = match asked {
            None => found.client.scope.clone(),
            Some(asked) if asked.iter().all(|word| found.client.scope.contains(word)) => {
                let mut scope = found.client.scope.clone();
                scope.retain(|word| asked.contains(word));
                scope
            }
            Some(_) => {
                return Err(AuthError::bad_request(
                    "invalid_scope",
                    "The scope asked for is more than the client was given",
                ));
            }
        };
        Ok(Delegated {
            user: found.user,
            client_id: found.client.id,
            scope,
        })
    }

    /// A client's token, as the host's own routes take it: checked as the bearer check checks a token
    /// (its signature, type, issuer, audience, an `exp` not passed), a client's, and its client still
    /// good and its user there and not banned. For a revocation that stops a token at once, at the cost
    /// of a store call: a host's service that checks the token alone takes it until it runs out.
    #[tracing::instrument(skip_all)]
    pub async fn authenticate(
        &self,
        core: &Core,
        bearer: Option<&Secret<String>>,
    ) -> Result<AuthenticatedClient, AuthError> {
        let claims = core.client_claims(bearer)?;
        let parsed = |name: &str| claim(&claims, name).and_then(|value| value.parse::<Uuid>().ok());
        let (Some(user_id), Some(client_id)) = (parsed("sub"), parsed("client_id")) else {
            return Err(AuthError::new(
                401,
                "token_invalid",
                "The bearer token is invalid: not a client's",
            ));
        };
        let ended = || AuthError::new(401, "client_revoked", "The token's client is revoked or has run out");
        let found = self.store.client(client_id).await.map_err(store_failed)?;
        let Some(Found { client, user }) = found else {
            return Err(ended());
        };
        let now = core.clock.now();
        if !client.is_good(now) || user.id != user_id {
            return Err(ended());
        }
        if user.is_banned(now) {
            return Err(AuthError::forbidden("user_banned", "The user is banned"));
        }
        let scope = claim(&claims, "scope").unwrap_or_default();
        let scope = scope
            .split(' ')
            .filter(|word| !word.is_empty())
            .map(str::to_owned)
            .collect();
        Ok(AuthenticatedClient { user, client, scope })
    }

    // --- a user's clients -----------------------------------------------------------------------------

    /// The client a request makes, checked: its name, its scope of the settings', its key or its issuer
    /// and subject, and when it runs out.
    fn new_client(&self, request: AddRequest, now: DateTime<Utc>) -> Result<NewClient, AuthError> {
        let name = text(request.name).trim().to_owned();
        if !(1..=LONGEST_NAME).contains(&name.chars().count()) || name.chars().any(char::is_control) {
            return Err(AuthError::validation(
                "A client's name is 1 to 64 characters, none a control character",
            ));
        }
        let mut scope: Vec<String> = Vec::new();
        for word in text(request.scope).split(' ').filter(|word| !word.is_empty()) {
            if !self.settings.scopes.iter().any(|ours| ours == word) {
                return Err(AuthError::validation(format!("{word:?} is no scope of this server's")));
            }
            if !scope.iter().any(|kept| kept == word) {
                scope.push(word.to_owned());
            }
        }
        let credential = match (request.jwk, request.issuer, request.subject) {
            (Some(jwk), None, None) if self.settings.keys => Credential::Key(public_key(jwk.expose())?),
            (None, Some(issuer), Some(subject)) if self.issuers.is_some() => {
                if !self.settings.issuers.contains(&issuer) {
                    return Err(AuthError::validation("The issuer is not one this server trusts"));
                }
                if !(1..=LONGEST_SUBJECT).contains(&subject.len()) || subject.chars().any(char::is_control) {
                    return Err(AuthError::validation(
                        "A subject is 1 to 1024 bytes, none a control character",
                    ));
                }
                Credential::Issued { issuer, subject }
            }
            _ => {
                let ways = match (self.settings.keys, self.issuers.is_some()) {
                    (true, true) => "a jwk, or an issuer and a subject",
                    (true, false) => "a jwk",
                    _ => "an issuer and a subject",
                };
                return Err(AuthError::validation(format!("A client proves itself with {ways}")));
            }
        };
        let expires_at = match request.expires_at.filter(|at| !at.is_empty()) {
            None => None,
            Some(at) => {
                let at = DateTime::parse_from_rfc3339(&at)
                    .map_err(|_| AuthError::validation("expires_at is not an RFC 3339 time"))?;
                let at = at.with_timezone(&Utc);
                if at <= now {
                    return Err(AuthError::validation("expires_at has passed"));
                }
                Some(at)
            }
        };
        Ok(NewClient {
            id: Uuid::new_v4(),
            name,
            scope,
            credential,
            expires_at,
        })
    }

    /// Makes a client for a user, with the audit entry and the notice: `by` the user or an admin.
    async fn make(
        &self,
        core: &Core,
        origin: Origin,
        user: &User,
        by: &'static str,
        request: AddRequest,
        stale: Option<AuthError>,
    ) -> Result<Value, AuthError> {
        let trail = Trail::of(user.id).with("by", by);
        let made = async {
            if let Some(stale) = stale {
                return Err(stale);
            }
            let now = core.clock.now();
            let new = self.new_client(request, now)?;
            let most = self.settings.most;
            let kind = match new.credential {
                Credential::Key(_) => "key",
                Credential::Issued { .. } => "issuer",
            };
            let trail = trail.clone().with("client_id", new.id.to_string()).with("kind", kind);
            let entry = core.entry(origin, "client_added", trail);
            let added = self.store.add_client(user.id, &new, most, now, entry).await;
            match added.map_err(store_failed)? {
                Added::Client(client) => Ok(client),
                Added::NoUser => Err(AuthError::new(401, "user_not_found", "The user no longer exists")),
                Added::Full => Err(AuthError::new(
                    409,
                    "too_many_clients",
                    format!("A user has {most} clients at most: revoke one first"),
                )),
            }
        };
        let made = made.await;
        core.refused(origin, "client_add_refused", trail, &made).await;
        if made.is_ok() {
            core.notify(user, "added", NAME);
        }
        made.map(|client| shown(&client))
    }

    /// Revokes a user's client, with the audit entry and the notice.
    async fn end(&self, core: &Core, origin: Origin, user: &User, by: &'static str, id: &str) -> Result<(), AuthError> {
        let trail = Trail::of(user.id).with("by", by).with("client_id", id);
        let entry = core.entry(origin, "client_revoked", trail.clone());
        let revoked = async {
            let id: Uuid = id.parse().map_err(|_| no_client())?;
            let revoked = self.store.revoke_client(user.id, id, core.clock.now(), entry).await;
            revoked.map_err(store_failed)?.ok_or_else(no_client)
        };
        let revoked = revoked.await.map(|_| ());
        core.refused(origin, "client_revoke_refused", trail, &revoked).await;
        if revoked.is_ok() {
            core.notify(user, "removed", NAME);
        }
        revoked
    }

    /// `POST /clients`: a client for the caller, after a fresh proof ([`Core::require_fresh_proof`]): a
    /// client acts for its user, and is made as a way in is added.
    #[tracing::instrument(skip_all)]
    pub async fn add(
        &self,
        core: &Core,
        origin: Origin,
        request: AddRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<Value, AuthError> {
        let caller = core.authenticate(bearer).await?;
        let stale = core.require_fresh_proof(&caller).err();
        self.make(core, origin, &caller.user, "user", request, stale).await
    }

    /// `GET /clients`: the caller's clients not revoked, oldest first: `{"clients": [...]}`.
    #[tracing::instrument(skip_all)]
    pub async fn list(&self, core: &Core, bearer: Option<&Secret<String>>) -> Result<Value, AuthError> {
        let caller = core.authenticate(bearer).await?;
        self.listed(caller.user.id).await
    }

    async fn listed(&self, user_id: Uuid) -> Result<Value, AuthError> {
        let held = self.store.clients(user_id).await.map_err(store_failed)?;
        Ok(json!({ "clients": held.iter().map(shown).collect::<Vec<_>>() }))
    }

    /// `DELETE /clients/{id}`: one of the caller's clients revoked, at once. No fresh proof: revoking
    /// takes a way to act for the user away, and a client's key that leaked must stop at once.
    #[tracing::instrument(skip_all)]
    pub async fn revoke(
        &self,
        core: &Core,
        origin: Origin,
        id: &str,
        bearer: Option<&Secret<String>>,
    ) -> Result<(), AuthError> {
        let caller = core.authenticate(bearer).await?;
        self.end(core, origin, &caller.user, "user", id).await
    }

    async fn admins_user(&self, core: &Core, id: &str) -> Result<User, AuthError> {
        let missing = || AuthError::not_found("user_not_found", "No such user");
        let id: Uuid = id.parse().map_err(|_| missing())?;
        let found = core.store.user_by_id(id).await;
        found
            .map_err(|error| AuthError::from_store(error, "Database error loading user"))?
            .ok_or_else(missing)
    }

    /// `GET /admin/users/{id}/clients`: a user's clients, as `GET /clients`.
    #[tracing::instrument(skip_all)]
    pub async fn admin_list(&self, core: &Core, user: &str) -> Result<Value, AuthError> {
        let user = self.admins_user(core, user).await?;
        self.listed(user.id).await
    }

    /// `POST /admin/users/{id}/clients`: a client for a user. An admin needs no fresh proof: the admin key
    /// is the proof, and the audit log says who.
    #[tracing::instrument(skip_all)]
    pub async fn admin_add(
        &self,
        core: &Core,
        origin: Origin,
        user: &str,
        request: AddRequest,
    ) -> Result<Value, AuthError> {
        let user = self.admins_user(core, user).await?;
        self.make(core, origin, &user, "admin", request, None).await
    }

    /// `DELETE /admin/users/{id}/clients/{client}`: a user's client revoked.
    #[tracing::instrument(skip_all)]
    pub async fn admin_revoke(&self, core: &Core, origin: Origin, user: &str, id: &str) -> Result<(), AuthError> {
        let user = self.admins_user(core, user).await?;
        self.end(core, origin, &user, "admin", id).await
    }
}

/// An assertion's claims, if it is signed with ES256 by `key` (a JWK's `x` and `y`): the algorithm is
/// the key's (RFC 8725 section 3.1), and its type, if it has one, a client authentication JWT's (RFC
/// 10070 section 4) or a plain JWT's, never another kind's (RFC 8725 section 3.11).
fn verify_assertion(token: &str, key: &Value) -> Result<Json, &'static str> {
    let header = jsonwebtoken::decode_header(token).map_err(|_| "malformed")?;
    if header.alg != Algorithm::ES256 {
        return Err("wrong_algorithm");
    }
    let typ = header.typ.as_deref().map(str::to_ascii_lowercase);
    let typed = |kind: &str| {
        typ.as_deref()
            .is_some_and(|typ| typ == kind || typ == format!("application/{kind}"))
    };
    if typ.is_some() && !typed("jwt") && !typed(ASSERTION_TYP) {
        return Err("wrong_type");
    }
    let field = |name: &str| key.get(name).and_then(Value::as_str).unwrap_or_default();
    let key = DecodingKey::from_ec_components(field("x"), field("y")).map_err(|_| "bad_key")?;
    let mut validation = Validation::new(Algorithm::ES256);
    // Every claim is checked by the caller, against the service's clock, which tests move.
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation.validate_aud = false;
    match jsonwebtoken::decode::<Json>(token, &key, &validation) {
        Ok(data) => Ok(data.claims),
        Err(error) if *error.kind() == ErrorKind::InvalidSignature => Err("bad_signature"),
        Err(_) => Err("malformed"),
    }
}

/// The answer of RFC 6749 section 5.1: the token, its type and life, and its scope; for an exchange,
/// what it is (RFC 8693 section 2.2.1). No refresh token (RFC 6749 section 4.4.3: one "SHOULD NOT be
/// included").
fn answer(token: ClientToken, scope: &[String], exchanged: bool) -> Value {
    let mut answer = json!({
        "access_token": token.access_token.expose(),
        "token_type": "bearer",
        "expires_in": token.expires_in,
    });
    if !scope.is_empty() {
        answer["scope"] = scope.join(" ").into();
    }
    if exchanged {
        answer["issued_token_type"] = ACCESS_TOKEN_TYPE.into();
    }
    answer
}

#[async_trait]
impl SignInMethod for Clients {
    fn name(&self) -> &'static str {
        NAME
    }

    /// Never in a token: a client's token names no authentication of its user (RFC 9068 section 2.2.1),
    /// so it has no `amr`. `swk`, RFC 8176's "proof-of-possession of a software-secured key", is what a
    /// client's key would be, for a host that asks.
    fn amr(&self) -> &'static str {
        "swk"
    }

    /// The grants taken, the scopes there are and the issuers trusted: the same for everyone.
    fn settings(&self, _: &AuthConfig) -> Value {
        json!({
            "grant_types": self.grant_types(),
            "scopes": self.settings.scopes,
            "issuers": self.settings.issuers,
        })
    }

    /// A client revoked or run out goes `kept` after; an assertion as it runs out, after which it is
    /// refused for its `exp` anyway.
    async fn delete_expired(&self, now: DateTime<Utc>, kept: Duration) -> Result<u64, StoreError> {
        let clients = in_batches(|limit| self.store.delete_expired_clients(now - kept, limit)).await?;
        let assertions = in_batches(|limit| self.store.delete_expired_assertions(now, limit)).await?;
        Ok(clients + assertions)
    }

    #[cfg(feature = "axum")]
    fn routes(self: Arc<Self>, core: Arc<Core>) -> Vec<(&'static str, axum::routing::MethodRouter)> {
        http::routes(self, core)
    }
}

#[cfg(test)]
#[path = "../tests/clients.rs"]
mod tests;
