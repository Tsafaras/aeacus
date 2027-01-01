//! Signing in with an account at a provider: OpenID Connect Core 1.0 (errata set 2) with any provider
//! set up from its discovery document, presets for Google and GitLab, and GitHub by OAuth 2.0 and its
//! API. The authorization code flow with PKCE `S256`, and nothing else (RFC 9700 section 2.1.2: no
//! implicit flow).
//!
//! Its routes: `GET /oidc/{provider}/authorize` (the browser sent to the provider, with the app's PKCE
//! challenge), `GET /oidc/{provider}/callback` (the provider's answer: the browser lands on the app with a
//! code) and `POST /oidc/session` (the code traded with the app's verifier). The provider vouches for an
//! account and an address; the core's linking rules ([`Core::sign_in_vouched`]) decide whose it is.
//! A flow started with `intent=again` proves again the user whose token its code is traded with, and
//! no other flow's code does ([`Oidc::start`] states the rule).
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
//!
//! A host that renders its pages on the server has no client to hold a PKCE verifier: with
//! [`Oidc::landing`], `GET /oidc/{provider}/start` makes one and keeps it in a cookie of the browser's,
//! and `GET /oidc/{provider}/landing` trades the code with it and gives what it comes to, a session or a
//! refusal, to the host's [`Landing`]. The host says who is signed in on the browser
//! (`Landing::signed_in`), and a flow started for it (`intent`, kept with the flow) proves that user
//! again, the provider asked to authenticate it afresh, or links an account to it.
//!
//! A user signed in links an account to itself, whatever its address, by three more routes: `POST
//! /oidc/{provider}/link` (with its bearer and a fresh proof: a flow bound to the user and the session,
//! and a start token for the browser), `GET /oidc/{provider}/link?start=` (the browser bound by the
//! cookie, as a sign-in's, and sent to the provider), and `POST /oidc/link` (the code the callback
//! landed with, the app's verifier and the same bearer: the account added, [`Core::add_identity_with`]).
//! A link's flow is of its own kind in the store: its code is never a sign-in's, nor the other way round.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

use super::{CODE_REUSED, SignInMethod};
use crate::core::audit::{Origin, Trail, Who};
use crate::core::config::{AuthConfig, seconds, within};
use crate::core::error::{AuthError, StoreError};
use crate::core::expiry::in_batches;
use crate::core::input::{self, secret_text};
use crate::core::model::{Identity, SignedIn};
use crate::core::redirect::landing;
use crate::core::secret::{Secret, random_hex, sha256_hex};
use crate::core::service::{Authenticated, Core, Vouched};

mod client;
#[cfg(feature = "axum")]
mod http;
pub mod store;

#[cfg(feature = "axum")]
pub use http::Landing;

use client::Http;
use store::{Account, Answered, NewFlow, NewLink, OidcStore};

/// Its name: in a session's steps, the audit log, `GET /settings`, and the kind of its ways in.
pub const NAME: &str = "oidc";
/// The cookie that ties a flow to its browser.
pub const COOKIE: &str = "aeacus_oidc";
/// The cookie that keeps the PKCE verifier of a sign-in the server holds for the browser
/// ([`Oidc::start`]).
pub const VERIFIER_COOKIE: &str = "aeacus_oidc_verifier";

/// How a provider is spoken to.
#[derive(Debug, Clone)]
pub enum Protocol {
    /// OpenID Connect, set up from the discovery document at the issuer (Discovery 1.0 section 4).
    OpenIdConnect {
        /// The issuer's URL, where its discovery document is.
        issuer: String,
    },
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

impl Protocol {
    /// Whether its answer has an ID token, the one thing that says when the user authenticated
    /// (`auth_time`, OpenID Connect Core section 2). Plain OAuth 2.0 has none.
    fn has_id_token(&self) -> bool {
        matches!(self, Self::OpenIdConnect { .. })
    }
}

/// What the crate itself sends a provider's authorization endpoint (RFC 6749 section 4.1.1, RFC 7636
/// section 4.3, OpenID Connect Core section 3.1.2.1): never a host's to send too, since a parameter
/// "MUST NOT be included more than once" (RFC 6749 section 3.1).
const SENT: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "max_age",
    "claims",
];

/// A provider, as the host registered this server with it.
#[derive(Debug, Clone)]
pub struct Provider {
    /// Its name in the routes (`/oidc/{name}/...`) and in a token's `amr`: lower-case letters, digits,
    /// `-` and `_`, 32 at most.
    pub name: String,
    /// What people call it, for the notice of an account added or removed: `Google`. Its name, for one made
    /// with [`Provider::openid_connect`].
    pub title: String,
    /// How it is spoken to.
    pub protocol: Protocol,
    /// The id the provider gave this server.
    pub client_id: String,
    /// The secret the provider gave with it.
    pub client_secret: Secret<String>,
    /// What is asked of the provider: for OpenID Connect `openid` and `email` at least.
    pub scopes: Vec<String>,
    /// Off unless the host turns it on, but for [`Provider::gitlab`], whose `auth_time` cannot be held
    /// to a flow: a flow started to prove a user again ([`AuthorizeRequest::again`], [`Oidc::start`]) is
    /// then taken by the round trip alone. For a provider whose protocol has no ID token, which cannot
    /// say when the user authenticated, such a flow is otherwise refused; for one with an ID token,
    /// held to its `auth_time`, which a provider may not give (Google, unless the app is verified and
    /// asks for it in its settings: [`Provider::google`]).
    ///
    /// **It is a weaker proof than every other.** What it shows is a new round trip through the
    /// provider, by the browser that started it, that came back as an account the signed-in user
    /// already has as a way in: the browser still holds a session at the provider for that account, so
    /// a stolen token or cookie of this server's alone does not pass. It does not show that the user
    /// typed anything, as OWASP ASVS 5.0 requirements 7.5.1 and 7.5.2 ask of a proof made again. Its
    /// step's `amr` is `oidc:{provider}:session`, and its audit entry says `"weak": true`.
    ///
    /// For a provider with an ID token, the flow is then sent no `max_age` and no `claims`, and its
    /// `auth_time` is not looked at: what is not asked for is not checked (OpenID Connect Core section
    /// 3.1.2.1).
    pub weak_proof_again: bool,
    /// What more the provider's authorization endpoint is sent for a flow that proves a user again,
    /// if it has a parameter that makes the user pick the account or act: names and values, as the
    /// provider documents them. None that the crate sends itself.
    pub again_parameters: Vec<(String, String)>,
    /// What more the provider's authorization endpoint is sent for every other flow (a sign-in, a
    /// link): names and values, as the provider documents them. None that the crate sends itself.
    pub sign_in_parameters: Vec<(String, String)>,
}

impl Provider {
    /// Any OpenID Connect provider: its issuer, and the scopes `openid email`.
    pub fn openid_connect(name: &str, issuer: &str, client_id: &str, client_secret: Secret<String>) -> Self {
        Self {
            name: name.to_owned(),
            title: name.to_owned(),
            protocol: Protocol::OpenIdConnect {
                issuer: issuer.to_owned(),
            },
            client_id: client_id.to_owned(),
            client_secret,
            scopes: vec!["openid".to_owned(), "email".to_owned()],
            weak_proof_again: false,
            again_parameters: Vec::new(),
            sign_in_parameters: Vec::new(),
        }
    }

    /// Google, as OpenID Connect: the issuer `https://accounts.google.com`. A sign-in is sent with
    /// `prompt=select_account` (OpenID Connect Core section 3.1.2.1: the provider "SHOULD prompt the
    /// End-User to select a user account"): a browser holds several Google accounts at once, and
    /// without it Google picks the one signed in, with no way to another.
    ///
    /// A flow that proves a user again gets `auth_time` from Google only if the app is published,
    /// verified and has *Session age claims* turned on in the Google Auth Platform's settings; and
    /// Google makes no one sign in again for it, so its `auth_time` is the user's last sign-in to
    /// Google on that browser. A host whose app gives none takes the weaker proof from it, if it
    /// chooses to ([`Provider::weak_proof_again`]). Such a flow asks for the account to be picked too.
    pub fn google(client_id: &str, client_secret: Secret<String>) -> Self {
        let pick = || vec![("prompt".to_owned(), "select_account".to_owned())];
        Self {
            title: "Google".to_owned(),
            sign_in_parameters: pick(),
            again_parameters: pick(),
            ..Self::openid_connect("google", "https://accounts.google.com", client_id, client_secret)
        }
    }

    /// GitLab.com, as OpenID Connect: the issuer `https://gitlab.com`. A GitLab of the host's own is
    /// `Provider { protocol: Protocol::OpenIdConnect { issuer }, ..Provider::gitlab(id, secret) }`, which
    /// keeps what follows.
    ///
    /// **A flow that proves a user again takes the weaker proof** ([`Provider::weak_proof_again`] is
    /// on), sent `prompt=login` and no `max_age`, because GitLab cannot be held to `auth_time`. It gives
    /// the user's `current_sign_in_at` as `auth_time` (`config/initializers/doorkeeper_openid_connect.rb`),
    /// which it records at most once an hour (`User#update_tracked_fields!` under
    /// `Gitlab::ExclusiveLease.throttle`, whose period is an hour: `lib/gitlab/exclusive_lease.rb`).
    /// Past `max_age` (OpenID Connect Core section 3.1.2.1) it signs the user out and shows its sign-in
    /// page; the user comes back with `max_age` still in the address, GitLab finds the same old
    /// `auth_time` and asks again, for ever. `prompt=login` (section 3.1.2.1: the provider "SHOULD
    /// prompt the End-User for reauthentication") is asked once: doorkeeper-openid_connect, which
    /// GitLab uses, takes it out of the address the user comes back to. So GitLab makes the user sign
    /// in again; but its answer does not say so, and whoever holds the browser can take
    /// `prompt=login` out of the address.
    /// What is proved is a new round trip through GitLab, by the same browser, back as the same
    /// account; not that the user typed anything (OWASP ASVS 5.0 requirements 7.5.1 and 7.5.2). Its
    /// step's `amr` is `oidc:gitlab:session`, and its audit entry says `"weak": true`.
    ///
    /// A host that knows its GitLab gives the `auth_time` of each sign-in sets `weak_proof_again` to
    /// `false` on it: the flow is then sent `max_age` and `claims` too and held to `auth_time`, as for
    /// any provider with an ID token (`prompt=login` stays, and asks for nothing more).
    pub fn gitlab(client_id: &str, client_secret: Secret<String>) -> Self {
        Self {
            title: "GitLab".to_owned(),
            weak_proof_again: true,
            again_parameters: vec![("prompt".to_owned(), "login".to_owned())],
            ..Self::openid_connect("gitlab", "https://gitlab.com", client_id, client_secret)
        }
    }

    /// GitHub, by OAuth 2.0 and its API, with the scope `user:email`. A flow that proves a user again,
    /// for a host that takes one from it ([`Provider::weak_proof_again`]), is sent with
    /// `prompt=select_account`, which its documentation says "forces the account picker to appear":
    /// it has no parameter that makes the user authenticate.
    pub fn github(client_id: &str, client_secret: Secret<String>) -> Self {
        Self {
            name: "github".to_owned(),
            title: "GitHub".to_owned(),
            protocol: Protocol::GitHub {
                authorization: "https://github.com/login/oauth/authorize".to_owned(),
                token: "https://github.com/login/oauth/access_token".to_owned(),
                api: "https://api.github.com".to_owned(),
            },
            client_id: client_id.to_owned(),
            client_secret,
            scopes: vec!["user:email".to_owned()],
            weak_proof_again: false,
            again_parameters: vec![("prompt".to_owned(), "select_account".to_owned())],
            sign_in_parameters: Vec::new(),
        }
    }

    /// What its accounts are named under, before the account's own id: the issuer, or for GitHub the origin
    /// of its authorization endpoint.
    pub(super) fn issuer(&self) -> String {
        match &self.protocol {
            Protocol::OpenIdConnect { issuer } => issuer.clone(),
            Protocol::GitHub { authorization, .. } => Url::parse(authorization)
                .map(|url| url.origin().ascii_serialization())
                .unwrap_or_default(),
        }
    }

    /// Whether a flow that proves a user again is held to the ID token's `auth_time`: unless the host
    /// takes the weaker proof from the provider, or it has no ID token.
    pub(super) fn held_to_auth_time(&self) -> bool {
        self.protocol.has_id_token() && !self.weak_proof_again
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
        let more = self.again_parameters.iter().chain(&self.sign_in_parameters);
        if let Some((sent, _)) = more.into_iter().find(|(sent, _)| SENT.contains(&sent.as_str())) {
            return Err(format!(
                "the provider {name}'s parameters have {sent}, which is not the host's to send"
            ));
        }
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
///
/// Read from a host's configuration as [`crate::AuthConfig`] is, all but the providers: each has a
/// client secret, which is no setting, so the host adds them in code and a file that names them is
/// refused. Every other field has the default of [`OidcSettings::new`].
#[derive(Debug, Clone, Deserialize)]
#[serde(default = "OidcSettings::unnamed", deny_unknown_fields)]
pub struct OidcSettings {
    /// The providers a user may sign in with.
    #[serde(skip)]
    pub providers: Vec<Provider>,
    /// From the browser sent to the provider to its answer: ten minutes; one to thirty.
    #[serde(deserialize_with = "seconds")]
    pub lifetime: Duration,
    /// From the answer to the code traded: five minutes; thirty seconds to ten minutes (RFC 6749 section
    /// 4.1.2: "A maximum authorization code lifetime of 10 minutes is RECOMMENDED").
    #[serde(deserialize_with = "seconds")]
    pub code_lifetime: Duration,
    /// How long a call to a provider may take: ten seconds; one to sixty.
    #[serde(deserialize_with = "seconds")]
    pub timeout: Duration,
    /// The root certificates (PEM) providers' certificates are checked against, in place of the
    /// system's: for a provider of the host's own, under its own authority. None: the system's.
    pub roots: Option<String>,
}

impl OidcSettings {
    fn unnamed() -> Self {
        Self::new(Vec::new())
    }

    /// These providers, with the lifetimes and timeout the fields name.
    pub fn new(providers: Vec<Provider>) -> Self {
        Self {
            providers,
            lifetime: Duration::from_secs(600),
            code_lifetime: Duration::from_secs(300),
            timeout: Duration::from_secs(10),
            roots: None,
        }
    }
}

/// Signing in with a provider: its store, the providers and the client that calls them.
pub struct Oidc {
    store: Arc<dyn OidcStore>,
    settings: OidcSettings,
    http: Http,
    /// The host's answer to a browser signed in by `start` and `landing`: with it, those two routes.
    #[cfg(feature = "axum")]
    landing: Option<Arc<dyn Landing>>,
}

/// `POST /oidc/session`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SessionRequest {
    /// The code the browser landed with.
    pub code: Option<Secret<String>>,
    /// The PKCE verifier whose challenge the flow began with (RFC 7636 section 4.5).
    pub code_verifier: Option<Secret<String>>,
    /// The role the session is for.
    pub account_role: Option<String>,
}

/// `POST /oidc/{provider}/link`: the app's PKCE challenge and the page to land on, as a sign-in's.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct LinkRequest {
    /// The app's PKCE challenge.
    pub code_challenge: Option<Secret<String>>,
    /// `S256`, the only one.
    pub code_challenge_method: Option<String>,
    /// Where the browser lands with the code, if it is allowed.
    pub redirect_to: Option<String>,
}

/// `POST /oidc/link`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct LinkCodeRequest {
    /// The code the browser landed with.
    pub code: Option<Secret<String>>,
    /// The PKCE verifier whose challenge the flow began with.
    pub code_verifier: Option<Secret<String>>,
}

/// `GET /oidc/{provider}/authorize`'s query.
#[derive(Debug, Default)]
pub struct AuthorizeRequest {
    /// The app's PKCE challenge.
    pub code_challenge: Option<Secret<String>>,
    /// `S256`, the only one.
    pub code_challenge_method: Option<String>,
    /// Where the browser lands with the code, if it is allowed.
    pub redirect_to: Option<String>,
    /// `intent=again`: the flow is to prove again the user whose token its code is traded with.
    pub again: bool,
}

/// `GET /oidc/{provider}/callback`'s query (RFC 6749 sections 4.1.2 and 4.1.2.1, RFC 9207 section 2).
#[derive(Debug, Default)]
pub struct Answer {
    /// The provider's authorization code.
    pub code: Option<Secret<String>>,
    /// The `state` the provider was sent, given back.
    pub state: Option<Secret<String>>,
    /// The issuer that answered (RFC 9207 section 2).
    pub iss: Option<String>,
    /// The provider's refusal, in place of a code (RFC 6749 section 4.1.2.1).
    pub error: Option<String>,
}

/// Where the browser is sent, and the key it keeps in its cookie.
#[derive(Debug)]
pub struct Started {
    /// The provider's authorization endpoint, with the request's parameters.
    pub location: Secret<String>,
    /// The key the browser keeps in its cookie: the store keeps its hash.
    pub key: Secret<String>,
}

/// Every refusal of a code and its verifier, whatever the cause: RFC 6749 section 5.2's `invalid_grant`.
fn invalid_grant() -> AuthError {
    AuthError::bad_request("invalid_grant", "The code is wrong, used or has run out")
}

/// Where a browser lands, whatever went wrong on its way to the provider or back: the site, with one
/// refusal. RFC 6749 section 4.1.2.1: `error` is one of its values; the crate's own code beside it.
fn refused_landing(core: &Core) -> String {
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

/// The same refusal, as the host's [`Landing`] is given it.
#[cfg(feature = "axum")]
fn provider_refused() -> AuthError {
    let description = "The provider's answer is wrong, used or has run out";
    AuthError::new(401, "provider_invalid", description)
}

/// What the `state` of a flow an app started ends with. The app holds the verifier itself and is told of a
/// refusal on the site; the browser of a host's own pages is answered by its `Landing`. The state says which,
/// since the provider gives back its "exact value" (RFC 6749 sections 4.1.2 and 4.1.2.1), to a browser whose
/// cookies ran out too. The store is not what says it: the answer would tell whether the flow is there.
const BY_APP: &str = ".app";

/// A new flow's `state`: 256 random bits, its "non-guessable value" (RFC 6749 section 10.12), and whether an app
/// started it.
fn new_state(by_app: bool) -> Option<Secret<String>> {
    let state = random_hex::<32>()?;
    Some(match by_app {
        true => Secret::new(format!("{}{BY_APP}", state.expose())),
        false => state,
    })
}

/// The nonce of a browser's key: a hash of it (OpenID Connect Core section 15.5.2: "use a cryptographic
/// hash of the value as the nonce parameter"), labelled so that it is not the key's PKCE challenge.
fn nonce_of(key: &Secret<String>) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(format!("nonce:{}", key.expose()).as_bytes()))
}

/// The PKCE challenge of a verifier, `S256` (RFC 7636 section 4.2): BASE64URL-ENCODE(SHA256(ASCII(code_verifier))).
fn challenge_of(verifier: &Secret<String>) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose().as_bytes()))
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
        let http = Http::new(settings.timeout, settings.roots.as_deref())?;
        Ok(Self {
            store,
            settings,
            http,
            #[cfg(feature = "axum")]
            landing: None,
        })
    }

    /// With the sign-in for a host that renders its pages on the server, which has no client to hold a
    /// PKCE verifier: the routes `GET /oidc/{provider}/start` and `GET /oidc/{provider}/landing`, which
    /// hold it for the browser, and `landing`, the host's answer to what they come to.
    #[cfg(feature = "axum")]
    #[must_use]
    pub fn landing(mut self, landing: Arc<dyn Landing>) -> Self {
        self.landing = Some(landing);
        self
    }

    /// The provider an account is at, by the issuer in its subject, which no space is part of. Of two at one
    /// issuer, whose accounts are the same, the first named.
    fn provider_at(&self, subject: &str) -> Option<&Provider> {
        let (issuer, _) = subject.split_once(' ')?;
        self.settings
            .providers
            .iter()
            .find(|provider| provider.issuer() == issuer)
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
    /// provider's discovery document. With [`AuthorizeRequest::again`] the flow is to prove a user
    /// again, by the rule [`Oidc::start`] has: a route's choice changes nothing of it.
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
        self.begin(core, provider, challenge, page, request.again, true).await
    }

    /// The verifier a browser with no client keeps in its cookie (RFC 7636 section 4.1: 256 random
    /// bits), its challenge, and where its code lands: `GET /oidc/{provider}/landing`, with the page
    /// to go on to (`redirect_to` if it is allowed, else the site) and what else the landing is told,
    /// in its query, which is the browser's to change.
    fn held(
        core: &Core,
        provider: &Provider,
        redirect_to: Option<&str>,
        told: Option<(&str, &str)>,
    ) -> Result<(Secret<String>, Secret<String>, String), AuthError> {
        // Never the page the request came from: that is the host's sign-in page.
        let page = core.landing_page(redirect_to, None);
        let verifier = random_hex::<32>().ok_or_else(|| AuthError::internal("Error starting a sign-in"))?;
        let challenge = challenge_of(&verifier);
        let landing = format!("{}/oidc/{}/landing", core.config.issuer, provider.name);
        let mut landing = Url::parse(&landing).map_err(|_| AuthError::internal("The issuer is not a URL"))?;
        landing.query_pairs_mut().append_pair("redirect_to", &page);
        if let Some((name, value)) = told {
            landing.query_pairs_mut().append_pair(name, value);
        }
        Ok((verifier, Secret::new(challenge), landing.into()))
    }

    /// `GET /oidc/{provider}/start`: [`Oidc::authorize`] for a browser with no client of its own. The
    /// PKCE verifier is made here (RFC 7636 section 4.1: 256 random bits) and answered for the browser's
    /// cookie; only its challenge goes on. The browser lands at `GET /oidc/{provider}/landing`, with the
    /// page asked for (`redirect_to` if it is allowed, else the site: never the page the request came
    /// from, which is the host's sign-in page), where the verifier trades the code ([`Oidc::land`]),
    /// and with the role the session is asked for, if one is named. The answer depends on the
    /// request's shape, the settings and the provider's discovery document alone.
    ///
    /// With `again`, the flow is to prove again the user signed in on the browser, and is kept as
    /// such: its code adds a step to that user's session at the landing and never makes a session.
    /// The provider is asked to authenticate the user (`max_age=60`, OpenID Connect Core section
    /// 3.1.2.1) and its answer taken only with an `auth_time` since the start (section 3.1.3.7, step
    /// 13). A provider with no ID token cannot say when the user authenticated, so a flow to prove a
    /// user again is refused for it, from the settings: a session still open there would pass for a
    /// proof (OWASP ASVS 5.0 requirements 7.5.1 and 7.5.2 ask that the user authenticate again).
    /// Unless the provider is taken at the weaker proof ([`Provider::weak_proof_again`]: the host's
    /// choice, or [`Provider::gitlab`]'s).
    #[tracing::instrument(skip_all)]
    pub async fn start(
        &self,
        core: &Core,
        provider: &str,
        redirect_to: Option<&str>,
        account_role: Option<String>,
        again: bool,
    ) -> Result<(Started, Secret<String>), AuthError> {
        let provider = self.provider(provider)?;
        let account_role = input::role(account_role)?;
        // A role is the client's to name, and the claims hook's to grant.
        let told = account_role.as_deref().map(|role| ("account_role", role));
        let (verifier, challenge, landing) = Self::held(core, provider, redirect_to, told)?;
        let started = self.begin(core, provider, challenge, landing, again, false).await?;
        Ok((started, verifier))
    }

    /// `GET /oidc/{provider}/start?intent=link`: [`Oidc::start_link`] and [`Oidc::open_link`] in one,
    /// for a browser with no client of its own, whose host says who is signed in on it
    /// (`Landing::signed_in`): a link's flow kept for that user and session, after a fresh proof
    /// ([`Core::require_fresh_proof`]), its browser bound and sent to the provider, and the verifier
    /// made here for the browser's cookie. Its code lands at `GET /oidc/{provider}/landing`
    /// ([`Oidc::land_link`]).
    #[tracing::instrument(skip_all)]
    pub async fn start_linking(
        &self,
        core: &Core,
        origin: Origin,
        provider: &str,
        redirect_to: Option<&str>,
        signed_in: Option<&Secret<String>>,
    ) -> Result<(Started, Secret<String>), AuthError> {
        let caller = core.authenticate(signed_in).await?;
        let mut trail = Trail::of(caller.user.id)
            .with("by", "user")
            .with("kind", NAME)
            .with("provider", provider);
        let started = async {
            let found = self.provider(provider)?;
            // The landing is told it lands a link's code: a sign-in's is never found as one.
            let (verifier, challenge, landing) = Self::held(core, found, redirect_to, Some(("intent", "link")))?;
            let start = self.keep_link(core, &caller, found, challenge, landing).await?;
            let started = self.opened(core, provider, Some(start), &mut trail, false).await?;
            Ok((started, verifier))
        }
        .await;
        core.refused(origin, "identity_add_refused", trail, &started).await;
        started
    }

    /// `GET /oidc/{provider}/landing`: the code the callback landed with and the verifier the browser's
    /// cookie kept, for a session of the role named, as [`Oidc::trade`] gives one. Without either, the refusal is a wrong
    /// code's, the same to the byte; the audit log says which.
    ///
    /// `signed_in` is the token of the user signed in on the browser, as the host says
    /// (`Landing::signed_in`). It is looked at only for a flow started to prove a user again
    /// ([`Oidc::start`]), which it must then be good for: the proof is added to its session as a step,
    /// as `POST /oidc/session` adds one for a bearer. Any other flow's code is a new sign-in, whoever
    /// is signed in on the browser.
    // The arguments are the landing's query and cookies.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip_all)]
    pub async fn land(
        &self,
        core: &Core,
        origin: Origin,
        provider: &str,
        code: Option<Secret<String>>,
        verifier: Option<Secret<String>>,
        account_role: Option<String>,
        signed_in: Option<&Secret<String>>,
    ) -> Result<SignedIn, AuthError> {
        let (code, verifier) = (secret_text(code), secret_text(verifier));
        let missing = match (code.expose().is_empty(), verifier.expose().is_empty()) {
            (true, _) => Some("no_code"),
            (_, true) => Some("no_verifier"),
            _ => None,
        };
        if let Some(reason) = missing {
            let mut trail = Trail::default().with("method", NAME).with("provider", provider);
            let refused = Err(trail.refuse(reason, invalid_grant()));
            core.refused(origin, "sign_in_refused", trail, &refused).await;
            return refused;
        }
        let request = SessionRequest {
            code: Some(code),
            code_verifier: Some(verifier),
            account_role,
        };
        self.traded(core, origin, request, signed_in, true).await
    }

    /// `GET /oidc/{provider}/landing?intent=link`: the code of a link started at `start`
    /// ([`Oidc::start_linking`]) and the verifier the browser's cookie kept, for the account added to
    /// the user signed in on the browser, as [`Oidc::finish_link`] adds one. Without either, the
    /// refusal is a wrong code's, the same to the byte.
    #[tracing::instrument(skip_all)]
    pub async fn land_link(
        &self,
        core: &Core,
        origin: Origin,
        code: Option<Secret<String>>,
        verifier: Option<Secret<String>>,
        signed_in: Option<&Secret<String>>,
    ) -> Result<Identity, AuthError> {
        let caller = core.authenticate(signed_in).await?;
        self.add_by_code(core, origin, &caller, secret_text(code), secret_text(verifier))
            .await
    }

    /// A sign-in's flow kept, with the app's challenge and the page its code lands on: where to send the
    /// browser, and its key.
    ///
    /// `again`: the flow is to prove a user again, by the one rule of both routes that start one
    /// ([`Oidc::authorize`], [`Oidc::start`], which states it). `by_app`: an app started it ([`BY_APP`]).
    async fn begin(
        &self,
        core: &Core,
        provider: &Provider,
        challenge: Secret<String>,
        page: String,
        again: bool,
        by_app: bool,
    ) -> Result<Started, AuthError> {
        if again && !provider.protocol.has_id_token() && !provider.weak_proof_again {
            return Err(AuthError::validation(
                "This provider does not say when the user authenticated: it cannot prove a user again",
            ));
        }
        let failed = || AuthError::internal("Error starting a sign-in");
        // RFC 7636 section 4.1: a verifier of unreserved characters, 43 to 128, of high entropy: 256 bits,
        // in hex.
        let key = random_hex::<32>().ok_or_else(failed)?;
        let state = new_state(by_app).ok_or_else(failed)?;
        let callback = Self::callback_url(&core.config, &provider.name);
        let now = core.clock.now();
        let start = client::Start {
            state: &state,
            nonce: &nonce_of(&key),
            verifier: &key,
            callback: &callback,
            now,
            again: again.then_some(now),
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
            again,
        };
        let saved = self.store.save_flow(&flow, now).await;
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
        let landed = self.answer_landing(core, origin, provider, answer, key).await;
        landed.unwrap_or_else(|refused| refused)
    }

    /// [`Oidc::callback`], telling a code issued (`Ok`) from the one refusal (`Err`).
    async fn answer_landing(
        &self,
        core: &Core,
        origin: Origin,
        provider: &str,
        answer: Answer,
        key: Option<Secret<String>>,
    ) -> Result<Secret<String>, Secret<String>> {
        let mut trail = Trail::default().with("method", NAME).with("provider", provider);
        let mut linking = false;
        let issued = self
            .answered(core, origin, provider, answer, key, &mut trail, &mut linking)
            .await;
        // A link's flow is a way in being added, by its user: refused as one.
        let refused = if linking {
            "identity_add_refused"
        } else {
            "sign_in_refused"
        };
        core.refused(origin, refused, trail, &issued).await;
        match issued {
            Ok((page, code)) => Ok(Secret::new(landing(&page, &[("code", code.expose())]))),
            Err(_) => Err(Secret::new(refused_landing(core))),
        }
    }

    /// The answer checked, and the account the provider vouches for kept with a new code as the state is
    /// used up: the page to land on, and the code. `linking` is set for a link's flow.
    // The arguments are the callback's, and what is learned of the flow.
    #[allow(clippy::too_many_arguments)]
    async fn answered(
        &self,
        core: &Core,
        origin: Origin,
        provider: &str,
        answer: Answer,
        key: Option<Secret<String>>,
        trail: &mut Trail,
        linking: &mut bool,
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
        if let Some(user_id) = flow.link {
            *linking = true;
            trail.who = Who::User(user_id);
            trail.set("by", "user");
            trail.set("kind", NAME);
        }
        let now = core.clock.now();
        if flow.provider != provider.name {
            // An answer at another provider's redirection URI: a mix-up (RFC 9700 section 4.4).
            return Err(trail.refuse("wrong_provider", refused()));
        }
        if flow.created_at < now - self.settings.lifetime {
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
            again: flow.again.then_some(flow.created_at),
        };
        let account = self
            .http
            .account(provider, &code, answer.iss.as_deref(), start)
            .await
            .map_err(|why| trail.refuse(why, refused()))?;
        // RFC 6749 section 10.10: 256 random bits. Only its hash is kept.
        let code = random_hex::<32>().ok_or_else(|| AuthError::internal("Error generating a code"))?;
        let entry = core.entry(origin, "provider_answered", trail.clone());
        let issued = self
            .store
            .issue_code(&state_hash, &sha256_hex(&code), &account, now, entry)
            .await;
        if !issued.map_err(|error| AuthError::from_store(error, "Database error issuing a code"))? {
            // Another request used the state up between the look and here.
            return Err(trail.refuse("unknown_or_used", refused()));
        }
        tracing::info!(provider = provider.name, "a provider answered");
        Ok((flow.redirect_to, code))
    }

    /// `POST /oidc/session`: a code and the verifier of the app's challenge, for a session; or, for a
    /// flow started to prove a user again ([`AuthorizeRequest::again`]), with `bearer`, the account
    /// proves the caller again. Linking is the core's ([`Core::sign_in_vouched_with`]); the code is used
    /// up in its step.
    ///
    /// What the code is for is its flow's to say, never the request's. A bearer with the code of a
    /// flow not started for it is refused (`invalid_request`), the code left for a sign-in: the
    /// provider was not asked to authenticate the user, so its answer is no proof made again, and a
    /// session in its place is not what the app asked for.
    #[tracing::instrument(skip_all)]
    pub async fn trade(
        &self,
        core: &Core,
        origin: Origin,
        request: SessionRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<SignedIn, AuthError> {
        self.traded(core, origin, request, bearer, false).await
    }

    /// [`Oidc::trade`], for an app or, `hosted`, for a browser whose code the server lands. The flow
    /// says whether the proof is made again, on both. They differ in one thing: an app sends a bearer
    /// on purpose, so one sent with a sign-in's code is refused; a browser's cookie is there at any
    /// sign-in, so the token it names is not looked at for one.
    async fn traded(
        &self,
        core: &Core,
        origin: Origin,
        request: SessionRequest,
        bearer: Option<&Secret<String>>,
        hosted: bool,
    ) -> Result<SignedIn, AuthError> {
        let mut trail = Trail::default();
        let (code, verifier) = (secret_text(request.code), secret_text(request.code_verifier));
        let code_hash = sha256_hex(&code);
        let mut again = false;
        let (vouched, account_role) = if code.expose().is_empty() || verifier.expose().is_empty() {
            (Err(AuthError::validation("code and code_verifier are required")), None)
        } else {
            match input::role(request.account_role) {
                Ok(role) => {
                    let checked = self.check_code(core, &code_hash, &verifier, &mut trail, &mut again);
                    (checked.await, role)
                }
                Err(refused) => (Err(refused), None),
            }
        };
        let (vouched, bearer) = match (again, bearer) {
            // A flow started to prove a user again never makes a session: with nobody signed in it
            // is refused as a route that needs a bearer refuses, and its code is not used up.
            (true, None) => {
                let missing = || AuthError::new(401, "token_missing", "A bearer token is required");
                (
                    vouched.and_then(|_| Err(trail.refuse("not_signed_in", missing()))),
                    None,
                )
            }
            (false, Some(_)) if hosted => (vouched, None),
            (false, Some(_)) => {
                let sign_in = "The code is a sign-in's: a flow to prove a user again is started with intent=again";
                let refusal = || AuthError::validation(sign_in);
                (
                    vouched.and_then(|_| Err(trail.refuse("not_started_again", refusal()))),
                    bearer,
                )
            }
            _ => (vouched, bearer),
        };
        let store = &self.store;
        let redeem = |link, grant, now| store.redeem(&code_hash, link, grant, now);
        core.sign_in_vouched_with(origin, self, vouched, account_role, bearer, trail, redeem)
            .await
    }

    /// The account of a code whose verifier fits its flow's challenge, while the code is good. `again`
    /// is set for a flow started to prove a user again.
    async fn check_code(
        &self,
        core: &Core,
        code_hash: &Secret<String>,
        verifier: &Secret<String>,
        trail: &mut Trail,
        again: &mut bool,
    ) -> Result<Vouched, AuthError> {
        let found = self.store.answered(code_hash).await;
        let found = found.map_err(|error| AuthError::from_store(error, "Database error finding the sign-in"))?;
        let Some(answered) = found else {
            return Err(trail.refuse("no_flow", invalid_grant()));
        };
        *again = answered.again;
        trail.set("provider", answered.provider.as_str());
        if answered.used {
            // RFC 6749 section 4.1.2: a code used twice may have been stolen; the session it made ends.
            let ended = self.store.end_reused(code_hash, core.clock.now()).await;
            let ended = ended.map_err(|error| AuthError::from_store(error, "Database error ending a session"))?;
            trail.set("sessions_ended", ended);
            return Err(trail.refuse(CODE_REUSED, invalid_grant()));
        }
        self.good_code(core, &answered, verifier, trail)?;
        // A flow to prove a user again whose provider is taken at the weaker proof: no `auth_time` was
        // checked.
        let said_when = |provider: &Provider| provider.name == answered.provider && provider.held_to_auth_time();
        let weak = answered.again && !self.settings.providers.iter().any(said_when);
        let Account {
            subject,
            email,
            email_verified,
            authenticated_at,
        } = answered.account;
        if !weak {
            return Ok(Vouched {
                subject,
                email,
                email_verified,
                amr: Some(format!("{NAME}:{}", answered.provider)),
                authenticated_at,
            });
        }
        // The weaker proof ([`Provider::weak_proof_again`]) is the same account coming back: one the
        // user has as a way in already. Its address is not looked at, so it links nothing. The step
        // and the audit entry say which proof it was.
        trail.set("weak", true);
        Ok(Vouched {
            subject,
            email: None,
            email_verified: false,
            amr: Some(format!("{NAME}:{}:session", answered.provider)),
            authenticated_at: None,
        })
    }

    /// Whether a code not used yet is good: the verifier fits its flow's challenge, and it has not run
    /// out.
    fn good_code(
        &self,
        core: &Core,
        answered: &Answered,
        verifier: &Secret<String>,
        trail: &mut Trail,
    ) -> Result<(), AuthError> {
        // RFC 7636 section 4.6: the verifier's challenge is the one the flow was started with.
        let challenge = challenge_of(verifier);
        if !bool::from(challenge.as_bytes().ct_eq(answered.code_challenge.expose().as_bytes())) {
            return Err(trail.refuse("wrong_verifier", invalid_grant()));
        }
        if answered.code_issued_at < core.clock.now() - self.settings.code_lifetime {
            return Err(trail.refuse("flow_expired", invalid_grant()));
        }
        Ok(())
    }

    /// `POST /oidc/{provider}/link`: a user signed in, who has just proved itself again
    /// ([`Core::require_fresh_proof`]; OWASP ASVS 5.0 requirement 7.5.1), starts linking an account at the
    /// provider to itself. The flow is kept bound to the user and to the caller's session, and answered
    /// is where to send the browser: `GET /oidc/{provider}/link` with a start token, good once and for
    /// [`OidcSettings::lifetime`]. A browser's redirect carries no bearer, so the token is what takes the
    /// flow to the browser, which is bound there by its cookie as a sign-in's is.
    #[tracing::instrument(skip_all)]
    pub async fn start_link(
        &self,
        core: &Core,
        origin: Origin,
        provider: &str,
        request: LinkRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<Value, AuthError> {
        let caller = core.authenticate(bearer).await?;
        let started = self.link_started(core, &caller, provider, request).await;
        let trail = Trail::of(caller.user.id)
            .with("by", "user")
            .with("kind", NAME)
            .with("provider", provider);
        core.refused(origin, "identity_add_refused", trail, &started).await;
        started
    }

    async fn link_started(
        &self,
        core: &Core,
        caller: &Authenticated,
        provider: &str,
        request: LinkRequest,
    ) -> Result<Value, AuthError> {
        let provider = self.provider(provider)?;
        let challenge = input::pkce(request.code_challenge, request.code_challenge_method)?;
        let page = core.landing_page(request.redirect_to.as_deref(), None);
        let start = self.keep_link(core, caller, provider, challenge, page).await?;
        let mut url = Url::parse(&format!("{}/oidc/{}/link", core.config.issuer, provider.name))
            .map_err(|_| AuthError::internal("The issuer is not a URL"))?;
        url.query_pairs_mut().append_pair("start", start.expose());
        Ok(json!({"url": url.as_str(), "expires_in": self.settings.lifetime.as_secs()}))
    }

    /// A link's flow kept for a caller who has just proved itself again, bound to it and to its
    /// session: the start token that takes the flow to a browser.
    async fn keep_link(
        &self,
        core: &Core,
        caller: &Authenticated,
        provider: &Provider,
        challenge: Secret<String>,
        page: String,
    ) -> Result<Secret<String>, AuthError> {
        core.require_fresh_proof(caller)?;
        let start = random_hex::<32>().ok_or_else(|| AuthError::internal("Error starting a link"))?;
        let new = NewLink {
            id: Uuid::new_v4(),
            start_hash: sha256_hex(&start),
            user_id: caller.user.id,
            session_id: caller.session_id,
            provider: provider.name.clone(),
            code_challenge: challenge,
            redirect_to: page,
        };
        let saved = self.store.save_link(&new, core.clock.now()).await;
        saved.map_err(|error| AuthError::from_store(error, "Database error starting a link"))?;
        Ok(start)
    }

    /// `GET /oidc/{provider}/link?start=`: the browser the app sent with a link's start, bound to the
    /// flow by the key it keeps in its cookie, and sent to the provider as a sign-in's is. The start is
    /// used up. Whatever went wrong, the browser lands where the callback's refusal sends it, the same to
    /// the byte; the audit log says why.
    #[tracing::instrument(skip_all)]
    pub async fn open_link(
        &self,
        core: &Core,
        origin: Origin,
        provider: &str,
        start: Option<Secret<String>>,
    ) -> Result<Started, Secret<String>> {
        let mut trail = Trail::default()
            .with("by", "user")
            .with("kind", NAME)
            .with("provider", provider);
        let opened = self.opened(core, provider, start, &mut trail, true).await;
        core.refused(origin, "identity_add_refused", trail, &opened).await;
        opened.map_err(|_| Secret::new(refused_landing(core)))
    }

    /// A link's start used up for the browser that brought it. `by_app`: an app sent it ([`BY_APP`]).
    async fn opened(
        &self,
        core: &Core,
        provider: &str,
        start: Option<Secret<String>>,
        trail: &mut Trail,
        by_app: bool,
    ) -> Result<Started, AuthError> {
        let refused = || AuthError::new(401, "provider_invalid", "The link's start is wrong");
        let provider = self.provider(provider)?;
        let start = secret_text(start);
        if start.expose().is_empty() {
            return Err(trail.refuse("no_start", refused()));
        }
        let failed = || AuthError::internal("Error starting a link");
        let key = random_hex::<32>().ok_or_else(failed)?;
        let state = new_state(by_app).ok_or_else(failed)?;
        let now = core.clock.now();
        let made_after = now - self.settings.lifetime;
        let (start_hash, state_hash, browser_hash) = (sha256_hex(&start), sha256_hex(&state), sha256_hex(&key));
        let started = self
            .store
            .start_link(&start_hash, &provider.name, &state_hash, &browser_hash, made_after)
            .await;
        let started = started.map_err(|error| AuthError::from_store(error, "Database error starting a link"))?;
        // Unknown, used, run out, or another provider's.
        let Some(user_id) = started else {
            return Err(trail.refuse("no_flow", refused()));
        };
        trail.who = Who::User(user_id);
        let callback = Self::callback_url(&core.config, &provider.name);
        let start = client::Start {
            state: &state,
            nonce: &nonce_of(&key),
            verifier: &key,
            callback: &callback,
            now,
            again: None,
        };
        let url = self.http.authorization_url(provider, start).await;
        let url = url.map_err(|_| trail.refuse("provider_unavailable", refused()))?;
        Ok(Started {
            location: Secret::new(url.to_string()),
            key,
        })
    }

    /// `POST /oidc/link`: the code a link's flow landed with, the app's verifier, and the bearer of the
    /// user and the session that started it, for the account added to the user as a way in
    /// ([`Core::add_identity_with`]: a fresh proof still, the audit entry and the notice). The address the
    /// provider gave is not looked at: the user has proved itself. The code is used up in the store's
    /// step that adds the account. Every refusal of the code is `invalid_grant`, as a sign-in's; an
    /// account that is another user's is `identity_taken`, and one that is the caller's already
    /// `identity_linked`, neither using the code up.
    #[tracing::instrument(skip_all)]
    pub async fn finish_link(
        &self,
        core: &Core,
        origin: Origin,
        request: LinkCodeRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<Identity, AuthError> {
        let caller = core.authenticate(bearer).await?;
        let (code, verifier) = (secret_text(request.code), secret_text(request.code_verifier));
        if code.expose().is_empty() || verifier.expose().is_empty() {
            return Err(AuthError::validation("code and code_verifier are required"));
        }
        self.add_by_code(core, origin, &caller, code, verifier).await
    }

    /// A link's code and its verifier, for the account added to the caller. Without either (a landing
    /// without its code or its cookie), the refusal is a wrong code's.
    async fn add_by_code(
        &self,
        core: &Core,
        origin: Origin,
        caller: &Authenticated,
        code: Secret<String>,
        verifier: Secret<String>,
    ) -> Result<Identity, AuthError> {
        let code_hash = sha256_hex(&code);
        let mut trail = Trail::of(caller.user.id).with("by", "user").with("kind", NAME);
        let checked = match (code.expose().is_empty(), verifier.expose().is_empty()) {
            (true, _) => Err(trail.refuse("no_code", invalid_grant())),
            (_, true) => Err(trail.refuse("no_verifier", invalid_grant())),
            _ => self.linkable(core, caller, &code_hash, &verifier, &mut trail).await,
        };
        let subject = match checked {
            Ok(subject) => subject,
            Err(refusal) => {
                let refused = Err(refusal);
                core.refused(origin, "identity_add_refused", trail, &refused).await;
                return refused;
            }
        };
        let (user_id, session_id, now) = (caller.user.id, caller.session_id, core.clock.now());
        let store = &self.store;
        let add = |entry| store.add_linked(&code_hash, user_id, session_id, &subject, now, entry);
        core.add_identity_with(origin, caller, self, &subject, add).await
    }

    /// The account of a link's code that is the caller's, from the session that started it, with the
    /// verifier of its challenge, while it is good and the account no way in of the caller's yet.
    async fn linkable(
        &self,
        core: &Core,
        caller: &Authenticated,
        code_hash: &Secret<String>,
        verifier: &Secret<String>,
        trail: &mut Trail,
    ) -> Result<String, AuthError> {
        // Before anything: a stale proof leaves the code for after the user proves itself again.
        core.require_fresh_proof(caller)?;
        let found = self.store.answered_link(code_hash).await;
        let found = found.map_err(|error| AuthError::from_store(error, "Database error finding the link"))?;
        let Some(found) = found else {
            return Err(trail.refuse("no_flow", invalid_grant()));
        };
        trail.set("provider", found.answered.provider.as_str());
        if found.user_id != caller.user.id || found.session_id != caller.session_id {
            return Err(trail.refuse("other_session", invalid_grant()));
        }
        if found.answered.used {
            // It made no token: there is nothing to end.
            return Err(trail.refuse(CODE_REUSED, invalid_grant()));
        }
        self.good_code(core, &found.answered, verifier, trail)?;
        let subject = found.answered.account.subject;
        let owner = core.store.user_by_identity(NAME, &subject).await;
        let owner = owner.map_err(|error| AuthError::from_store(error, "Database error finding the account"))?;
        if owner.is_some_and(|owner| owner.id == caller.user.id) {
            let linked = AuthError::new(409, "identity_linked", "This account is a way in of the user's already");
            return Err(trail.refuse("identity_linked", linked));
        }
        Ok(subject)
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
        json!({"providers": providers, "lifetime": self.settings.lifetime.as_secs()})
    }

    fn provider_of(&self, subject: &str) -> Option<&str> {
        self.provider_at(subject).map(|provider| provider.name.as_str())
    }

    fn title_of(&self, subject: &str) -> &str {
        self.provider_at(subject)
            .map_or("Provider account", |provider| provider.title.as_str())
    }

    /// A flow goes `kept` after it ran out, answered, traded or not.
    async fn delete_expired(&self, now: Timestamp, kept: Duration) -> Result<u64, StoreError> {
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
