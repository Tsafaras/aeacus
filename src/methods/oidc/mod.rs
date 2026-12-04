//! Signing in with an account at a provider: OpenID Connect Core 1.0 (errata set 2) with any provider
//! set up from its discovery document, presets for Google and GitLab, and GitHub by OAuth 2.0 and its
//! API. The authorization code flow with PKCE `S256`, and nothing else (RFC 9700 section 2.1.2: no
//! implicit flow), by the openidconnect and oauth2 crates.
//!
//! Its routes: `GET /oidc/{provider}/authorize` (the browser sent to the provider, with the app's PKCE
//! challenge), `GET /oidc/{provider}/callback` (the provider's answer: the browser lands on the app with a
//! code) and `POST /oidc/session` (the code traded with the app's verifier). The provider vouches for an
//! account and an address; the core's linking rules ([`Core::sign_in_vouched`]) decide whose it is.
//!
//! What holds:
//! - `state` is 256 random bits, good once and for [`OidcSettings::lifetime`], used up by the store in
//!   one statement as the code is issued, and tied to the browser that started: the browser keeps a
//!   random key in an `HttpOnly` cookie, whose hash the flow keeps. The key is the PKCE verifier sent to
//!   the provider (RFC 7636 section 4.1), and the nonce is a hash of it (OpenID Connect Core section
//!   15.5.2), so neither is stored;
//! - an ID token is taken only with a good signature by the provider's published keys, its issuer, this
//!   client as audience, a time not run out and this sign-in's nonce (Core section 3.1.3.7);
//! - the answer is taken only from the provider it was asked of (RFC 9700 section 4.4.2): each provider
//!   has its own redirection URI, the flow names its provider, and the `iss` of the answer (RFC 9207) and
//!   of the ID token are the issuer's;
//! - every refusal of the callback is the same, to the byte, the audit log saying why;
//! - the code is traded once, with the app's verifier, in the step that makes the session; traded again,
//!   the session it made ends (RFC 6749 section 4.1.2);
//! - an ID token without the address has it asked of UserInfo, whose `sub` must be the ID token's
//!   (Core sections 5.4 and 5.3.2).

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

use super::SignInMethod;
use crate::core::audit::{Origin, Trail};
use crate::core::config::{AuthConfig, within};
use crate::core::error::{AuthError, StoreError};
use crate::core::expiry::in_batches;
use crate::core::input::{self, secret_text};
use crate::core::model::SignedIn;
use crate::core::redirect::landing;
use crate::core::secret::{Secret, random_hex, sha256_hex};
use crate::core::service::{Core, Vouched};

mod client;
#[cfg(feature = "axum")]
mod http;
pub mod store;

use client::Http;
use store::{Account, NewFlow, OidcStore};

/// Its name: in a session's steps, the audit log, `GET /settings`, and the kind of its ways in.
pub const NAME: &str = "oidc";
/// The cookie that ties a flow to its browser.
pub const COOKIE: &str = "aeacus_oidc";

/// How a provider is spoken to.
#[derive(Debug, Clone)]
pub enum Protocol {
    /// OpenID Connect, set up from the discovery document at the issuer (Discovery 1.0 section 4).
    OpenIdConnect { issuer: String },
    /// GitHub's OAuth 2.0, which has no ID token: the account is its user's id (`GET /user`), the address
    /// the one its emails API marks primary, verified only if marked so (`GET /user/emails`).
    GitHub {
        /// `https://github.com/login/oauth/authorize`
        authorization: String,
        /// `https://github.com/login/oauth/access_token`
        token: String,
        /// `https://api.github.com`
        api: String,
    },
}

/// A provider, as the host registered this server with it.
#[derive(Debug, Clone)]
pub struct Provider {
    /// Its name in the routes (`/oidc/{name}/...`) and in a token's `amr`: lower-case letters, digits,
    /// `-` and `_`, 32 at most.
    pub name: String,
    pub protocol: Protocol,
    pub client_id: String,
    pub client_secret: Secret<String>,
    /// What is asked of the provider: for OpenID Connect `openid` and `email` at least.
    pub scopes: Vec<String>,
}

impl Provider {
    /// Any OpenID Connect provider: its issuer, and the scopes `openid email`.
    pub fn openid_connect(name: &str, issuer: &str, client_id: &str, client_secret: Secret<String>) -> Self {
        Self {
            name: name.to_owned(),
            protocol: Protocol::OpenIdConnect {
                issuer: issuer.to_owned(),
            },
            client_id: client_id.to_owned(),
            client_secret,
            scopes: vec!["openid".to_owned(), "email".to_owned()],
        }
    }

    /// Google, as OpenID Connect: the issuer `https://accounts.google.com`.
    pub fn google(client_id: &str, client_secret: Secret<String>) -> Self {
        Self::openid_connect("google", "https://accounts.google.com", client_id, client_secret)
    }

    /// GitLab.com, as OpenID Connect: the issuer `https://gitlab.com` (a GitLab of the host's own is
    /// [`Provider::openid_connect`] with its URL).
    pub fn gitlab(client_id: &str, client_secret: Secret<String>) -> Self {
        Self::openid_connect("gitlab", "https://gitlab.com", client_id, client_secret)
    }

    /// GitHub, by OAuth 2.0 and its API, with the scope `user:email`.
    pub fn github(client_id: &str, client_secret: Secret<String>) -> Self {
        Self {
            name: "github".to_owned(),
            protocol: Protocol::GitHub {
                authorization: "https://github.com/login/oauth/authorize".to_owned(),
                token: "https://github.com/login/oauth/access_token".to_owned(),
                api: "https://api.github.com".to_owned(),
            },
            client_id: client_id.to_owned(),
            client_secret,
            scopes: vec!["user:email".to_owned()],
        }
    }

    fn check(&self) -> Result<(), String> {
        let name = &self.name;
        let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_';
        if name.is_empty() || name.len() > 32 || !name.chars().all(plain) {
            return Err(format!(
                "the provider name {name:?} must be 1 to 32 lower-case letters, digits, - or _"
            ));
        }
        if self.client_id.is_empty() || self.client_secret.expose().is_empty() {
            return Err(format!("the provider {name} needs a client id and a client secret"));
        }
        let urls: Vec<&String> = match &self.protocol {
            Protocol::OpenIdConnect { issuer } => {
                if !self.scopes.iter().any(|scope| scope == "openid") {
                    return Err(format!("the provider {name} must ask for the scope openid"));
                }
                vec![issuer]
            }
            Protocol::GitHub {
                authorization,
                token,
                api,
            } => vec![authorization, token, api],
        };
        for url in urls {
            // Calls to a provider are over HTTPS only.
            let parsed = Url::parse(url).map_err(|_| format!("the provider {name}'s URL {url:?} is no URL"))?;
            if parsed.scheme() != "https" || parsed.query().is_some() || parsed.fragment().is_some() {
                return Err(format!(
                    "the provider {name}'s URL {url:?} must be https://, with no query or fragment"
                ));
            }
        }
        Ok(())
    }
}

/// The providers, and how long a sign-in and its code are good for.
#[derive(Debug, Clone)]
pub struct OidcSettings {
    pub providers: Vec<Provider>,
    /// From the browser sent to the provider to its answer: ten minutes; one to thirty.
    pub lifetime: Duration,
    /// From the answer to the code traded: five minutes; thirty seconds to ten minutes (RFC 6749 section
    /// 4.1.2: "A maximum authorization code lifetime of 10 minutes is RECOMMENDED").
    pub code_lifetime: Duration,
    /// How long a call to a provider may take: ten seconds; one to sixty.
    pub timeout: Duration,
    /// The root certificates (PEM) providers' certificates are checked against, in place of the
    /// system's: for a provider of the host's own, under its own authority. None: the system's.
    pub roots: Option<String>,
}

impl OidcSettings {
    pub fn new(providers: Vec<Provider>) -> Self {
        Self {
            providers,
            lifetime: Duration::seconds(600),
            code_lifetime: Duration::seconds(300),
            timeout: Duration::seconds(10),
            roots: None,
        }
    }
}

/// Signing in with a provider: its store, the providers and the client that calls them.
pub struct Oidc {
    store: Arc<dyn OidcStore>,
    settings: OidcSettings,
    http: Http,
}

/// `POST /oidc/session`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SessionRequest {
    /// The code the browser landed with.
    pub code: Option<Secret<String>>,
    pub code_verifier: Option<Secret<String>>,
    /// The role the session is for.
    pub account_role: Option<String>,
}

/// `GET /oidc/{provider}/authorize`'s query.
#[derive(Debug, Default)]
pub struct AuthorizeRequest {
    pub code_challenge: Option<Secret<String>>,
    pub code_challenge_method: Option<String>,
    pub redirect_to: Option<String>,
}

/// `GET /oidc/{provider}/callback`'s query (RFC 6749 sections 4.1.2 and 4.1.2.1, RFC 9207 section 2).
#[derive(Debug, Default)]
pub struct Answer {
    pub code: Option<Secret<String>>,
    pub state: Option<Secret<String>>,
    pub iss: Option<String>,
    pub error: Option<String>,
}

/// Where the browser is sent, and the key it keeps in its cookie.
#[derive(Debug)]
pub struct Started {
    pub location: Secret<String>,
    pub key: Secret<String>,
}

/// Every refusal of a code and its verifier, whatever the cause: RFC 6749 section 5.2's `invalid_grant`.
fn invalid_grant() -> AuthError {
    AuthError::bad_request("invalid_grant", "The code is wrong, used or has run out")
}

/// The nonce of a browser's key: a hash of it (OpenID Connect Core section 15.5.2: "use a cryptographic
/// hash of the value as the nonce parameter"), labelled so that it is not the key's PKCE challenge.
fn nonce_of(key: &Secret<String>) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(format!("nonce:{}", key.expose()).as_bytes()))
}

impl Oidc {
    /// The method, with its store and its settings, which are refused if they aren't safe. Nothing is
    /// called yet: a provider's discovery document is fetched at its first sign-in, and kept.
    pub fn new(store: Arc<dyn OidcStore>, settings: OidcSettings) -> Result<Self, String> {
        within("provider sign-in's lifetime", settings.lifetime, 60, 1800)?;
        within("provider code's lifetime", settings.code_lifetime, 30, 600)?;
        within("timeout of a call to a provider", settings.timeout, 1, 60)?;
        if settings.providers.is_empty() {
            return Err("name at least one provider".to_owned());
        }
        for (index, provider) in settings.providers.iter().enumerate() {
            provider.check()?;
            if settings.providers[..index]
                .iter()
                .any(|other| other.name == provider.name)
            {
                return Err(format!("two providers are named {}", provider.name));
            }
        }
        let timeout = settings.timeout.to_std().map_err(|_| "the timeout".to_owned())?;
        let http = Http::new(timeout, settings.roots.as_deref())?;
        Ok(Self { store, settings, http })
    }

    fn provider(&self, name: &str) -> Result<&Provider, AuthError> {
        let found = self.settings.providers.iter().find(|provider| provider.name == name);
        found.ok_or_else(|| AuthError::not_found("provider_not_found", "No such provider"))
    }

    /// The redirection URI a provider is registered with: one for each, so that an answer is only ever
    /// taken from the provider it was asked of (RFC 9700 section 4.4.2.2).
    pub fn callback_url(config: &AuthConfig, provider: &str) -> String {
        format!("{}/oidc/{provider}/callback", config.issuer)
    }

    /// The path of the cookie: the providers' routes alone. One cookie for every provider, so that a
    /// refusal is the same whichever was named: a browser signs in with one at a time.
    pub fn cookie_path(config: &AuthConfig) -> String {
        let path = Url::parse(&config.issuer).map(|url| url.path().trim_end_matches('/').to_owned());
        format!("{}/oidc", path.unwrap_or_default())
    }

    /// `GET /oidc/{provider}/authorize`: where to send the browser, at the provider, and the key it keeps.
    /// The flow is kept for anyone who asks, about no user; the answer depends on nothing else but the
    /// provider's discovery document.
    #[tracing::instrument(skip_all)]
    pub async fn authorize(
        &self,
        core: &Core,
        provider: &str,
        request: AuthorizeRequest,
        referer: Option<&str>,
    ) -> Result<Started, AuthError> {
        let provider = self.provider(provider)?;
        let challenge = input::pkce(request.code_challenge, request.code_challenge_method)?;
        let page = core.landing_page(request.redirect_to.as_deref(), referer);
        let failed = || AuthError::internal("Error starting a sign-in");
        // RFC 7636 section 4.1: a verifier of unreserved characters, 43 to 128, of high entropy: 256 bits,
        // in hex.
        let key = random_hex::<32>().ok_or_else(failed)?;
        let state = random_hex::<32>().ok_or_else(failed)?;
        let callback = Self::callback_url(&core.config, &provider.name);
        let start = client::Start {
            state: &state,
            nonce: &nonce_of(&key),
            verifier: &key,
            callback: &callback,
            now: core.clock.now(),
        };
        let url = self
            .http
            .authorization_url(provider, start)
            .await
            .map_err(|_| AuthError::new(502, "provider_unavailable", "The provider could not be reached"))?;
        let flow = NewFlow {
            id: Uuid::new_v4(),
            state_hash: sha256_hex(&state),
            browser_hash: sha256_hex(&key),
            provider: provider.name.clone(),
            code_challenge: challenge,
            redirect_to: page,
        };
        let saved = self.store.save_flow(&flow, core.clock.now()).await;
        saved.map_err(|error| AuthError::from_store(error, "Database error starting a sign-in"))?;
        Ok(Started {
            location: Secret::new(url.to_string()),
            key,
        })
    }

    /// `GET /oidc/{provider}/callback`: the provider's answer, with the browser's key. Answers where the
    /// browser lands: the flow's page with a code, or, whatever went wrong, the site with one refusal,
    /// the same to the byte; the audit log says why.
    #[tracing::instrument(skip_all)]
    pub async fn callback(
        &self,
        core: &Core,
        origin: Origin,
        provider: &str,
        answer: Answer,
        key: Option<Secret<String>>,
    ) -> Secret<String> {
        let mut trail = Trail::default().with("provider", provider);
        let issued = self.answered(core, provider, answer, key, &mut trail).await;
        trail.set("method", NAME);
        core.outcome(origin, "provider_answered", "sign_in_refused", trail, &issued)
            .await;
        Secret::new(match issued {
            Ok((page, code)) => landing(&page, &[("code", code.expose())]),
            Err(_) => {
                // RFC 6749 section 4.1.2.1: `error` is one of its values; the crate's own code beside it.
                let said = [
                    ("error", "access_denied"),
                    ("error_code", "provider_invalid"),
                    (
                        "error_description",
                        "The provider's answer is wrong, used or has run out",
                    ),
                ];
                landing(&core.config.site_url, &said)
            }
        })
    }

    /// The answer checked, and the account the provider vouches for kept with a new code as the state is
    /// used up: the page to land on, and the code.
    async fn answered(
        &self,
        core: &Core,
        provider: &str,
        answer: Answer,
        key: Option<Secret<String>>,
        trail: &mut Trail,
    ) -> Result<(String, Secret<String>), AuthError> {
        let refused = || AuthError::new(401, "provider_invalid", "The provider's answer is wrong");
        let provider = self.provider(provider)?;
        let state = secret_text(answer.state);
        if state.expose().is_empty() {
            return Err(trail.refuse("no_state", refused()));
        }
        let state_hash = sha256_hex(&state);
        let found = self.store.flow(&state_hash).await;
        let found = found.map_err(|error| AuthError::from_store(error, "Database error finding the sign-in"))?;
        let Some(flow) = found else {
            return Err(trail.refuse("no_flow", refused()));
        };
        let now = core.clock.now();
        if flow.provider != provider.name {
            // An answer at another provider's redirection URI: a mix-up (RFC 9700 section 4.4).
            return Err(trail.refuse("wrong_provider", refused()));
        }
        if now > flow.created_at + self.settings.lifetime {
            return Err(trail.refuse("expired", refused()));
        }
        let key = key.unwrap_or_else(|| Secret::new(String::new()));
        let same = sha256_hex(&key)
            .expose()
            .as_bytes()
            .ct_eq(flow.browser_hash.expose().as_bytes());
        if key.expose().is_empty() || !bool::from(same) {
            return Err(trail.refuse("other_browser", refused()));
        }
        if answer.error.is_some() {
            // RFC 9207 section 2.4: an error is not taken to come from the provider asked; it is refused
            // as any other answer.
            return Err(trail.refuse("provider_error", refused()));
        }
        let code = secret_text(answer.code);
        if code.expose().is_empty() {
            return Err(trail.refuse("no_code", refused()));
        }
        let callback = Self::callback_url(&core.config, &provider.name);
        let start = client::Start {
            state: &state,
            nonce: &nonce_of(&key),
            verifier: &key,
            callback: &callback,
            now,
        };
        let account = self
            .http
            .account(provider, code.into_inner(), answer.iss.as_deref(), start, now)
            .await
            .map_err(|why| trail.refuse(why, refused()))?;
        // RFC 6749 section 10.10: 256 random bits. Only its hash is kept.
        let code = random_hex::<32>().ok_or_else(|| AuthError::internal("Error generating a code"))?;
        let issued = self
            .store
            .issue_code(&state_hash, &sha256_hex(&code), &account, now)
            .await;
        if !issued.map_err(|error| AuthError::from_store(error, "Database error issuing a code"))? {
            // Another request used the state up between the look and here.
            return Err(trail.refuse("unknown_or_used", refused()));
        }
        tracing::info!(provider = provider.name, "a provider answered");
        Ok((flow.redirect_to, code))
    }

    /// `POST /oidc/session`: a code and the verifier of the app's challenge, for a session; with `bearer`,
    /// the account proves the caller again. Linking is the core's ([`Core::sign_in_vouched_with`]); the
    /// code is used up in its step.
    #[tracing::instrument(skip_all)]
    pub async fn trade(
        &self,
        core: &Core,
        origin: Origin,
        request: SessionRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<SignedIn, AuthError> {
        let mut trail = Trail::default();
        let (code, verifier) = (secret_text(request.code), secret_text(request.code_verifier));
        let code_hash = sha256_hex(&code);
        let (vouched, account_role) = if code.expose().is_empty() || verifier.expose().is_empty() {
            (Err(AuthError::validation("code and code_verifier are required")), None)
        } else {
            match input::role(request.account_role) {
                Ok(role) => (self.check_code(core, &code_hash, &verifier, &mut trail).await, role),
                Err(refused) => (Err(refused), None),
            }
        };
        let store = &self.store;
        let redeem = |link, grant, now| store.redeem(&code_hash, link, grant, now);
        core.sign_in_vouched_with(origin, self, vouched, account_role, bearer, trail, redeem)
            .await
    }

    /// The account of a code whose verifier fits its flow's challenge, while the code is good.
    async fn check_code(
        &self,
        core: &Core,
        code_hash: &Secret<String>,
        verifier: &Secret<String>,
        trail: &mut Trail,
    ) -> Result<Vouched, AuthError> {
        let found = self.store.answered(code_hash).await;
        let found = found.map_err(|error| AuthError::from_store(error, "Database error finding the sign-in"))?;
        let Some(answered) = found else {
            return Err(trail.refuse("no_flow", invalid_grant()));
        };
        trail.set("provider", answered.provider.as_str());
        if answered.used {
            // RFC 6749 section 4.1.2: a code used twice may have been stolen; the session it made ends.
            let ended = self.store.end_reused(code_hash).await;
            let ended = ended.map_err(|error| AuthError::from_store(error, "Database error ending a session"))?;
            trail.set("sessions_ended", ended);
            return Err(trail.refuse("code_reused", invalid_grant()));
        }
        // RFC 7636 section 4.6: BASE64URL-ENCODE(SHA256(ASCII(code_verifier))) == code_challenge.
        let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose().as_bytes()));
        if !bool::from(digest.as_bytes().ct_eq(answered.code_challenge.expose().as_bytes())) {
            return Err(trail.refuse("wrong_verifier", invalid_grant()));
        }
        if core.clock.now() > answered.code_issued_at + self.settings.code_lifetime {
            return Err(trail.refuse("flow_expired", invalid_grant()));
        }
        let Account {
            subject,
            email,
            email_verified,
        } = answered.account;
        Ok(Vouched {
            subject,
            email,
            email_verified,
            amr: Some(format!("{NAME}:{}", answered.provider)),
        })
    }
}

#[async_trait]
impl SignInMethod for Oidc {
    fn name(&self) -> &'static str {
        NAME
    }

    /// No value of the registry (RFC 8176 section 6.1) says "signed in at another provider": a sign-in's
    /// step names its provider instead, `oidc:{provider}` ([`Vouched::amr`]). This is never used alone.
    fn amr(&self) -> &'static str {
        NAME
    }

    /// The providers, and how long a sign-in is good for: the same for everyone.
    fn settings(&self, _: &AuthConfig) -> Value {
        let providers: Vec<&str> = self
            .settings
            .providers
            .iter()
            .map(|provider| provider.name.as_str())
            .collect();
        json!({"providers": providers, "lifetime": self.settings.lifetime.num_seconds()})
    }

    /// A flow goes `kept` after it ran out, answered, traded or not.
    async fn delete_expired(&self, now: DateTime<Utc>, kept: Duration) -> Result<u64, StoreError> {
        let unanswered_before = now - self.settings.lifetime - kept;
        let issued_before = now - self.settings.code_lifetime - kept;
        in_batches(|limit| self.store.delete_expired_flows(unanswered_before, issued_before, limit)).await
    }

    #[cfg(feature = "axum")]
    fn routes(self: Arc<Self>, core: Arc<Core>) -> Vec<(&'static str, axum::routing::MethodRouter)> {
        http::routes(self, core)
    }
}

#[cfg(test)]
#[path = "../tests/oidc.rs"]
mod tests;
