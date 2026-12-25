//! The calls to a provider, by the openidconnect and oauth2 crates over reqwest: HTTPS only, a timeout,
//! no redirect followed (openidconnect's documentation: following one "opens the client up to SSRF"),
//! and each call checked against the one URL it is for: the discovery document's URL, then its
//! `jwks_uri` and its `token_endpoint` (or GitHub's settings). Nothing a provider answers sends a call
//! anywhere else.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use chrono::{DateTime, Duration, Utc};
use oauth2::basic::{BasicClient, BasicTokenType};
use openidconnect::core::{
    CoreAuthDisplay, CoreClaimName, CoreClaimType, CoreClient, CoreClientAuthMethod, CoreGrantType, CoreJsonWebKey,
    CoreJweContentEncryptionAlgorithm, CoreJweKeyManagementAlgorithm, CoreResponseMode, CoreResponseType,
    CoreSubjectIdentifierType, CoreUserInfoClaims,
};
use openidconnect::http::header::{ACCEPT, AUTHORIZATION, USER_AGENT};
use openidconnect::url::Url;
use openidconnect::{
    AdditionalProviderMetadata, AsyncHttpClient, AuthType, AuthUrl, AuthenticationFlow, AuthorizationCode,
    ClaimsVerificationError, ClientId, ClientSecret, CsrfToken, HttpRequest, HttpResponse, IssuerUrl, JsonWebKeySet,
    JwsSigningAlgorithm, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, ProviderMetadata,
    RedirectUrl, Scope, SignatureVerificationError, TokenResponse, TokenUrl, UserInfoError,
};
use serde::{Deserialize, Serialize};

use super::store::Account;
use super::{Protocol, Provider};
use crate::calls::client;
use crate::core::secret::Secret;
use crate::methods::fetch::{REFETCH_EVERY, Slot, kept_for, right_length};

/// The `claims` parameter that asks for `auth_time` in the ID token as an Essential Claim (OpenID
/// Connect Core section 5.5).
const AUTH_TIME_ESSENTIAL: &str = r#"{"id_token":{"auth_time":{"essential":true}}}"#;

/// A call that went wrong, said for the log: never with what the provider answered.
#[derive(Debug)]
pub(super) struct Failed(String);

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Failed {}

/// What of a discovery document is read besides the crate's fields: RFC 9207 section 3's
/// `authorization_response_iss_parameter_supported`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub(super) struct IssParameter {
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

impl AdditionalProviderMetadata for IssParameter {}

pub(super) type Metadata = ProviderMetadata<
    IssParameter,
    CoreAuthDisplay,
    CoreClientAuthMethod,
    CoreClaimName,
    CoreClaimType,
    CoreGrantType,
    CoreJweContentEncryptionAlgorithm,
    CoreJweKeyManagementAlgorithm,
    CoreJsonWebKey,
    CoreResponseMode,
    CoreResponseType,
    CoreSubjectIdentifierType,
>;

/// The HTTP client every provider is called with, and what it keeps of each issuer.
pub(super) struct Http {
    client: reqwest::Client,
    cache: Mutex<HashMap<String, Arc<Slot<Entry>>>>,
}

/// A JWK Set, as openidconnect reads it.
type Keys = JsonWebKeySet<CoreJsonWebKey>;

/// What is kept of an issuer: its discovery document with its keys, until when each is fresh, and when
/// its keys were last fetched again for a `kid` they lacked.
struct Entry {
    metadata: Metadata,
    document_until: DateTime<Utc>,
    keys_until: DateTime<Utc>,
    refetched_at: Option<DateTime<Utc>>,
}

/// The client, allowed one URL.
struct To {
    client: reqwest::Client,
    url: Url,
}

impl<'c> AsyncHttpClient<'c> for To {
    type Error = Failed;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, Failed>> + Send + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let asked = Url::parse(&request.uri().to_string()).map_err(|_| Failed("a call to no URL".to_owned()))?;
            if asked != self.url || asked.scheme() != "https" {
                return Err(Failed(format!("a call to {asked}, which is not {}", self.url)));
            }
            let request = reqwest::Request::try_from(request).map_err(|error| Failed(error.to_string()))?;
            let response = crate::calls::execute(&self.client, request)
                .await
                .map_err(|error| Failed(error.to_string()))?;
            let mut answer = HttpResponse::new(Vec::new());
            *answer.status_mut() = response.status();
            *answer.headers_mut() = response.headers().clone();
            *answer.body_mut() = response
                .bytes()
                .await
                .map_err(|error| Failed(error.to_string()))?
                .to_vec();
            Ok(answer)
        })
    }
}

/// Why a provider's answer is refused, for the audit log.
pub(super) type Why = &'static str;

fn refused(why: Why, error: impl std::fmt::Display) -> Why {
    tracing::info!(why, %error, "a provider's answer was refused");
    why
}

/// RFC 6749 section 7.1: a client "MUST NOT use an access token if it does not understand the token
/// type"; OpenID Connect Core section 3.1.3.3: it "MUST be Bearer", in any case.
fn bearer(kind: &BasicTokenType) -> Result<(), Why> {
    match kind {
        BasicTokenType::Bearer => Ok(()),
        other => Err(refused("token_refused", format!("the token type {}", other.as_ref()))),
    }
}

/// What the provider is sent to start a sign-in: the browser's state, the nonce, and the PKCE
/// challenge of the browser's key (RFC 7636 section 4.2, S256).
pub(super) struct Start<'a> {
    pub state: &'a Secret<String>,
    pub nonce: &'a str,
    pub verifier: &'a Secret<String>,
    pub callback: &'a str,
    pub now: DateTime<Utc>,
    /// For a flow that proves a user again, when it was started: the provider is asked to
    /// authenticate the user, and its answer taken only if it says it did since.
    pub again: Option<DateTime<Utc>>,
}

/// How far behind this server's clock a provider's may be, in seconds, when its `auth_time`, which
/// is in whole seconds, is held to the time a flow was started.
const CLOCKS_APART: i64 = 60;

impl Http {
    pub(super) fn new(timeout: std::time::Duration, roots: Option<&str>) -> Result<Self, String> {
        Ok(Self {
            client: client(timeout, roots, "providers'")?,
            cache: Mutex::default(),
        })
    }

    fn to(&self, url: &Url) -> To {
        To {
            client: self.client.clone(),
            url: url.clone(),
        }
    }

    /// A GET of one URL, as JSON: the answer, or why not.
    async fn get(&self, url: &Url, why: Why) -> Result<HttpResponse, Why> {
        let mut request = HttpRequest::new(Vec::new());
        *request.uri_mut() = url.as_str().parse().map_err(|error| refused(why, error))?;
        let json = "application/json".parse().map_err(|error| refused(why, error))?;
        request.headers_mut().insert(ACCEPT, json);
        let answer = self.to(url).call(request).await.map_err(|error| refused(why, error))?;
        if !answer.status().is_success() {
            return Err(refused(why, answer.status()));
        }
        Ok(answer)
    }

    /// The provider's discovery document, fetched from the issuer (OpenID Connect Discovery 1.0 section
    /// 4), its `issuer` exactly the one asked for (section 4.3), and until when it is kept.
    async fn fetch_document(&self, issuer: &IssuerUrl, now: DateTime<Utc>) -> Result<(Metadata, DateTime<Utc>), Why> {
        // Section 4: the path appended to the issuer, a terminating "/" removed (section 4.1).
        let url = format!(
            "{}/.well-known/openid-configuration",
            issuer.as_str().trim_end_matches('/')
        );
        let url = Url::parse(&url).map_err(|error| refused("discovery_failed", error))?;
        let answer = self.get(&url, "discovery_failed").await?;
        let metadata: Metadata =
            serde_json::from_slice(answer.body()).map_err(|error| refused("discovery_failed", error))?;
        if metadata.issuer() != issuer {
            return Err(refused("discovery_failed", "the document names another issuer"));
        }
        // OpenID Connect Discovery 1.0 section 3: "This URL MUST use the https scheme". The browser is sent
        // there, so it never goes through `To`, which holds our own calls to HTTPS.
        if metadata.authorization_endpoint().url().scheme() != "https" {
            return Err(refused(
                "discovery_failed",
                "the authorization endpoint is not at an https:// URL",
            ));
        }
        // A MAC is taken for no signature, though OpenID Connect Core section 3.1.3.7 (step 8) has one: its key
        // is the client secret, which is shared. Every verifier has its algorithms from here, so none computes one.
        let listed = metadata.id_token_signing_alg_values_supported().iter();
        let signatures = listed.filter(|alg| !alg.uses_shared_secret()).cloned().collect();
        let metadata = metadata.set_id_token_signing_alg_values_supported(signatures);
        Ok((metadata, now + kept_for(answer.headers())))
    }

    /// The keys at the document's own `jwks_uri` but those of the wrong length, and until when they are kept.
    async fn fetch_keys(&self, metadata: &Metadata, now: DateTime<Utc>) -> Result<(Keys, DateTime<Utc>), Why> {
        let answer = self.get(metadata.jwks_uri().url(), "keys_failed").await?;
        let keys: Keys = serde_json::from_slice(answer.body()).map_err(|error| refused("keys_failed", error))?;
        // openidconnect asks no length of an RSA key.
        let fits = |key: &&CoreJsonWebKey| serde_json::to_value(key).is_ok_and(|jwk| right_length(&jwk));
        let keys = Keys::new(keys.keys().iter().filter(fits).cloned().collect());
        Ok((keys, now + kept_for(answer.headers())))
    }

    /// The cache's place for an issuer: one lock to each, so that sign-ins at once share one fetch.
    fn slot(&self, issuer: &str) -> Arc<Slot<Entry>> {
        let mut slots = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        slots.entry(issuer.to_owned()).or_default().clone()
    }

    /// The provider's discovery document with its keys: kept in memory while fresh, else fetched, the
    /// document from the issuer and the keys from its `jwks_uri`. A fetch that fails leaves what was kept
    /// as it was, to be tried again by the next sign-in, and refuses those that waited on it as it was.
    pub(super) async fn discover(&self, issuer: &str, now: DateTime<Utc>) -> Result<Metadata, Why> {
        let issuer_url = IssuerUrl::new(issuer.to_owned()).map_err(|error| refused("discovery_failed", error))?;
        let slot = self.slot(issuer);
        let (mut kept, may_fetch) = slot.lock().await;
        if let Some(entry) = kept.as_mut().filter(|entry| now < entry.document_until) {
            if now >= entry.keys_until {
                may_fetch?;
                let (keys, until) = slot.tried(self.fetch_keys(&entry.metadata, now).await)?;
                entry.metadata = entry.metadata.clone().set_jwks(keys);
                entry.keys_until = until;
            }
            return Ok(entry.metadata.clone());
        }
        may_fetch?;
        let (metadata, document_until) = slot.tried(self.fetch_document(&issuer_url, now).await)?;
        let (keys, keys_until) = slot.tried(self.fetch_keys(&metadata, now).await)?;
        let metadata = metadata.set_jwks(keys);
        let refetched_at = kept.as_ref().and_then(|entry| entry.refetched_at);
        *kept = Some(Entry {
            metadata: metadata.clone(),
            document_until,
            keys_until,
            refetched_at,
        });
        Ok(metadata)
    }

    /// The keys fetched again for an ID token whose `kid` the kept ones lack (OpenID Connect Core section
    /// 10.1.1: a key rotated in), at most once in [`REFETCH_EVERY`] for each issuer, so that tokens of
    /// made-up `kid`s can't have the provider asked at every request: the document with its new keys, or
    /// None when the last refetch was too recent.
    pub(super) async fn refetch_keys(&self, issuer: &str, now: DateTime<Utc>) -> Result<Option<Metadata>, Why> {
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
        let (keys, until) = slot.tried(self.fetch_keys(&entry.metadata, now).await)?;
        entry.metadata = entry.metadata.clone().set_jwks(keys);
        entry.keys_until = until;
        Ok(Some(entry.metadata.clone()))
    }

    /// Where the browser is sent to sign in at the provider.
    pub(super) async fn authorization_url(&self, provider: &Provider, start: Start<'_>) -> Result<Url, Why> {
        let challenge =
            PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(start.verifier.expose().clone()));
        let redirect = RedirectUrl::new(start.callback.to_owned()).map_err(|error| refused("bad_settings", error))?;
        let state = start.state.expose().clone();
        // openidconnect asks for `openid` itself.
        let scopes = provider.scopes.iter().filter(|scope| *scope != "openid");
        let scopes = scopes.map(|scope| Scope::new(scope.clone()));
        match &provider.protocol {
            Protocol::OpenIdConnect { issuer } => {
                let client = CoreClient::from_provider_metadata(
                    self.discover(issuer, start.now).await?,
                    client_id(provider),
                    None,
                )
                .set_redirect_uri(redirect);
                let nonce = start.nonce.to_owned();
                let mut request = client
                    .authorize_url(
                        AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
                        move || CsrfToken::new(state),
                        move || Nonce::new(nonce),
                    )
                    .add_scopes(scopes)
                    .set_pkce_challenge(challenge);
                // A provider taken at the weaker proof is asked for no `auth_time`: it is not checked.
                let held = provider.held_to_auth_time();
                if start.again.is_some() && held {
                    // OpenID Connect Core section 3.1.2.1: past `max_age` "the OP MUST attempt to
                    // actively re-authenticate the End-User"; with it "the ID Token returned MUST
                    // include an auth_time". It is the minute the check below allows, not 0, which
                    // doorkeeper-openid_connect holds to one second and finds run out as the user
                    // comes back. GitLab can ask for ever all the same: `Provider::gitlab`.
                    request = request.set_max_age(std::time::Duration::from_secs(CLOCKS_APART.unsigned_abs()));
                    // Section 5.5.1: `auth_time` asked for as an Essential Claim too, which section 2
                    // makes "REQUIRED" as `max_age` does. Some providers answer only this (Google).
                    request = request.add_extra_param("claims", AUTH_TIME_ESSENTIAL);
                }
                if start.again.is_some() {
                    for (name, value) in &provider.again_parameters {
                        request = request.add_extra_param(name, value);
                    }
                } else {
                    for (name, value) in &provider.sign_in_parameters {
                        request = request.add_extra_param(name, value);
                    }
                }
                let (url, _, _) = request.url();
                Ok(url)
            }
            Protocol::GitHub { authorization, .. } => {
                let auth = AuthUrl::new(authorization.clone()).map_err(|error| refused("bad_settings", error))?;
                let client = BasicClient::new(client_id(provider))
                    .set_auth_uri(auth)
                    .set_redirect_uri(redirect);
                let mut request = client
                    .authorize_url(move || CsrfToken::new(state))
                    .add_scopes(scopes)
                    .set_pkce_challenge(challenge);
                if start.again.is_some() {
                    // No ID token will say when the user authenticated. What the provider has to make
                    // the user pick the account or act, the host named.
                    for (name, value) in &provider.again_parameters {
                        request = request.add_extra_param(name, value);
                    }
                } else {
                    for (name, value) in &provider.sign_in_parameters {
                        request = request.add_extra_param(name, value);
                    }
                }
                let (url, _) = request.url();
                Ok(url)
            }
        }
    }

    /// The account the provider vouches for, from its answer's code: the code traded at its token
    /// endpoint with the browser's PKCE verifier, then, for OpenID Connect, the ID token checked
    /// (Core section 3.1.3.7), or, for GitHub, its API asked. The provider's tokens are thrown away.
    pub(super) async fn account(
        &self,
        provider: &Provider,
        code: String,
        iss: Option<&str>,
        start: Start<'_>,
        now: DateTime<Utc>,
    ) -> Result<Account, Why> {
        let code = AuthorizationCode::new(code);
        let verifier = PkceCodeVerifier::new(start.verifier.expose().clone());
        let nonce = start.nonce;
        let redirect = RedirectUrl::new(start.callback.to_owned()).map_err(|error| refused("bad_settings", error))?;
        match &provider.protocol {
            Protocol::OpenIdConnect { issuer } => {
                let metadata = self.discover(issuer, now).await?;
                // RFC 9207 section 2.4: the `iss` of the answer is the issuer's, compared as strings, and
                // required of a provider whose metadata says it sends one.
                let says_iss = metadata
                    .additional_metadata()
                    .authorization_response_iss_parameter_supported;
                match iss {
                    Some(iss) if iss != metadata.issuer().as_str() => return Err(refused("wrong_issuer", iss)),
                    None if says_iss => return Err(refused("no_issuer", "the answer has no iss")),
                    _ => {}
                }
                // Client authentication: `client_secret_basic`, Discovery's default, unless the provider
                // lists `client_secret_post` without it.
                let methods = metadata.token_endpoint_auth_methods_supported();
                let post = methods.is_some_and(|methods| {
                    !methods.contains(&CoreClientAuthMethod::ClientSecretBasic)
                        && methods.contains(&CoreClientAuthMethod::ClientSecretPost)
                });
                let token_url = metadata
                    .token_endpoint()
                    .map(|url| url.url().clone())
                    .ok_or_else(|| refused("discovery_failed", "no token endpoint"))?;
                let userinfo_url = metadata.userinfo_endpoint().map(|url| url.url().clone());
                let client = CoreClient::from_provider_metadata(metadata, client_id(provider), Some(secret(provider)))
                    .set_redirect_uri(redirect)
                    .set_auth_type(if post {
                        AuthType::RequestBody
                    } else {
                        AuthType::BasicAuth
                    });
                let exchange = client
                    .exchange_code(code)
                    .map_err(|error| refused("bad_settings", error))?;
                let tokens = exchange
                    .set_pkce_verifier(verifier)
                    .request_async(&self.to(&token_url))
                    .await
                    .map_err(|error| refused("token_refused", error))?;
                bearer(tokens.token_type())?;
                let id_token = tokens
                    .id_token()
                    .ok_or_else(|| refused("no_id_token", "the provider answered no ID token"))?;
                // Core section 3.1.3.7: the signature by the provider's published keys, the issuer exactly
                // (step 2), this client in the audience and no audience it does not trust (step 3), `exp`
                // not passed (step 9), and the nonce of this sign-in (step 11).
                let nonce = Nonce::new(nonce.to_owned());
                // Step 13: `max_age` was sent for a flow that proves a user again, so `auth_time` is
                // checked: there (section 2: "REQUIRED" then), and not before the flow was started. A
                // session still open at the provider is no proof made again.
                let since = start.again.filter(|_| provider.held_to_auth_time());
                let fresh = move |at: Option<DateTime<Utc>>| match (since, at) {
                    (None, _) => Ok(()),
                    (Some(since), Some(at)) if at >= since - Duration::seconds(CLOCKS_APART) => Ok(()),
                    (Some(_), Some(_)) => Err("the user authenticated before the flow was started".to_owned()),
                    (Some(_), None) => Err("no auth_time, though max_age was sent".to_owned()),
                };
                let verifier = client
                    .id_token_verifier()
                    .set_time_fn(move || now)
                    .set_auth_time_verifier_fn(fresh);
                let checked = id_token.claims(&verifier, &nonce);
                let checked = match checked {
                    // Section 10.1.1: a `kid` the kept keys lack may be a key rotated in: the keys are
                    // fetched again, at most once in a while, and the token checked once more.
                    Err(ClaimsVerificationError::SignatureVerification(SignatureVerificationError::NoMatchingKey)) => {
                        match self.refetch_keys(issuer, now).await? {
                            Some(metadata) => {
                                let rotated = CoreClient::from_provider_metadata(metadata, client_id(provider), None);
                                let verifier = rotated
                                    .id_token_verifier()
                                    .set_time_fn(move || now)
                                    .set_auth_time_verifier_fn(fresh);
                                id_token.claims(&verifier, &nonce)
                            }
                            None => checked,
                        }
                    }
                    checked => checked,
                };
                let claims = checked.map_err(|error| refused(why(&error), error))?;
                // Kept only where it was checked: the time of the step a proof again adds.
                let authenticated_at = since.and(claims.auth_time());
                let subject = format!("{} {}", claims.issuer().as_str(), claims.subject().as_str());
                let (email, email_verified) = match (claims.email(), claims.email_verified()) {
                    (Some(email), Some(verified)) => (Some(email.as_str().to_owned()), verified),
                    // Core section 5.4: with an access token issued, the `email` scope's claims "are returned
                    // from the UserInfo Endpoint". The address and whether it is verified are taken together,
                    // from one place.
                    _ => match &userinfo_url {
                        Some(url) => {
                            // RFC 6749 appendix A.12: an access token is of %x20-7E. One with another character
                            // is no header's value, and openidconnect panics at it.
                            let access = tokens.access_token().secret();
                            if !access.bytes().all(|byte| matches!(byte, b' '..=b'~')) {
                                let error = "the access token has a character none may have";
                                return Err(refused("userinfo_failed", error));
                            }
                            // Section 5.3.2: its `sub` "MUST be verified to exactly match the sub Claim in the
                            // ID Token", or its values "MUST NOT be used".
                            let asked = client
                                .user_info(tokens.access_token().clone(), Some(claims.subject().clone()))
                                .map_err(|error| refused("bad_settings", error))?;
                            let info: CoreUserInfoClaims = asked
                                .request_async(&self.to(url))
                                .await
                                .map_err(|error| refused(userinfo_why(&error), error))?;
                            let email = info.email().map(|email| email.as_str().to_owned());
                            (email, info.email_verified() == Some(true))
                        }
                        None => (None, false),
                    },
                };
                // The provider's tokens go here, unkept: what they open is not this server's business.
                drop(tokens);
                Ok(Account {
                    subject,
                    email,
                    email_verified,
                    authenticated_at,
                })
            }
            Protocol::GitHub { token, api, .. } => {
                let token_url = TokenUrl::new(token.clone()).map_err(|error| refused("bad_settings", error))?;
                let client = BasicClient::new(client_id(provider))
                    .set_client_secret(secret(provider))
                    .set_token_uri(token_url.clone())
                    .set_redirect_uri(redirect)
                    // GitHub takes the client's credentials in the body.
                    .set_auth_type(AuthType::RequestBody);
                let tokens = client
                    .exchange_code(code)
                    .set_pkce_verifier(verifier)
                    .request_async(&self.to(token_url.url()))
                    .await
                    .map_err(|error| refused("token_refused", error))?;
                bearer(tokens.token_type())?;
                let access = Secret::new(tokens.access_token().secret().clone());
                let user: GitHubUser = self.github(&format!("{api}/user"), &access).await?;
                let emails: Vec<GitHubEmail> = self.github(&format!("{api}/user/emails"), &access).await?;
                // The one address marked primary, and verified only if GitHub says so.
                let primary: Vec<&GitHubEmail> = emails.iter().filter(|email| email.primary).collect();
                let (email, email_verified) = match primary.as_slice() {
                    [one] => (Some(one.email.clone()), one.verified),
                    _ => (None, false),
                };
                Ok(Account {
                    subject: format!("{} {}", github_issuer(provider), user.id),
                    email,
                    email_verified,
                    authenticated_at: None,
                })
            }
        }
    }

    /// A GET of GitHub's REST API with the user's token, as its documentation asks: a `User-Agent`, its
    /// media type and an API version.
    async fn github<T: serde::de::DeserializeOwned>(&self, url: &str, access: &Secret<String>) -> Result<T, Why> {
        let url = Url::parse(url).map_err(|error| refused("bad_settings", error))?;
        let mut request = HttpRequest::new(Vec::new());
        *request.uri_mut() = url.as_str().parse().map_err(|error| refused("bad_settings", error))?;
        let headers = request.headers_mut();
        let bearer = format!("Bearer {}", access.expose());
        for (name, value) in [
            (AUTHORIZATION, bearer.as_str()),
            (ACCEPT, "application/vnd.github+json"),
            (USER_AGENT, "aeacus"),
        ] {
            headers.insert(name, value.parse().map_err(|error| refused("api_failed", error))?);
        }
        headers.insert(
            "x-github-api-version",
            openidconnect::http::HeaderValue::from_static("2022-11-28"),
        );
        let answer = self
            .to(&url)
            .call(request)
            .await
            .map_err(|error| refused("api_failed", error))?;
        if !answer.status().is_success() {
            return Err(refused("api_failed", answer.status()));
        }
        serde_json::from_slice(answer.body()).map_err(|error| refused("api_failed", error))
    }
}

/// The issuer GitHub's accounts are named under: the origin of its authorization endpoint.
pub(super) fn github_issuer(provider: &Provider) -> String {
    match &provider.protocol {
        Protocol::GitHub { authorization, .. } => Url::parse(authorization)
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_default(),
        Protocol::OpenIdConnect { issuer } => issuer.clone(),
    }
}

#[derive(Deserialize)]
struct GitHubUser {
    id: u64,
}

#[derive(Deserialize)]
struct GitHubEmail {
    email: String,
    #[serde(default)]
    primary: bool,
    #[serde(default)]
    verified: bool,
}

fn client_id(provider: &Provider) -> ClientId {
    ClientId::new(provider.client_id.clone())
}

fn secret(provider: &Provider) -> ClientSecret {
    ClientSecret::new(provider.client_secret.expose().clone())
}

/// Why a UserInfo response was refused, for the audit log.
fn userinfo_why<E: std::error::Error>(error: &UserInfoError<E>) -> Why {
    match error {
        UserInfoError::ClaimsVerification(ClaimsVerificationError::InvalidSubject(_)) => "wrong_subject",
        _ => "userinfo_failed",
    }
}

/// Why an ID token was refused, for the audit log.
fn why(error: &ClaimsVerificationError) -> Why {
    match error {
        ClaimsVerificationError::Expired(_) => "expired_token",
        ClaimsVerificationError::InvalidAudience(_) => "wrong_audience",
        ClaimsVerificationError::InvalidAuthTime(_) => "not_authenticated_again",
        ClaimsVerificationError::InvalidIssuer(_) => "wrong_issuer",
        ClaimsVerificationError::InvalidNonce(_) => "wrong_nonce",
        ClaimsVerificationError::SignatureVerification(_) => "bad_signature",
        _ => "invalid_id_token",
    }
}
