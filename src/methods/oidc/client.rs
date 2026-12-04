//! The calls to a provider, by the openidconnect and oauth2 crates over reqwest: HTTPS only, a timeout,
//! no redirect followed (openidconnect's documentation: following one "opens the client up to SSRF"),
//! and each call checked against the one URL it is for: the discovery document's URL, then its
//! `jwks_uri` and its `token_endpoint` (or GitHub's settings). Nothing a provider answers sends a call
//! anywhere else.

use std::future::Future;
use std::pin::Pin;

use chrono::{DateTime, Utc};
use oauth2::basic::BasicClient;
use openidconnect::core::{
    CoreAuthDisplay, CoreClaimName, CoreClaimType, CoreClient, CoreClientAuthMethod, CoreGrantType, CoreJsonWebKey,
    CoreJweContentEncryptionAlgorithm, CoreJweKeyManagementAlgorithm, CoreResponseMode, CoreResponseType,
    CoreSubjectIdentifierType,
};
use openidconnect::http::header::{ACCEPT, AUTHORIZATION, USER_AGENT};
use openidconnect::url::Url;
use openidconnect::{
    AdditionalProviderMetadata, AsyncHttpClient, AuthType, AuthUrl, AuthenticationFlow, AuthorizationCode,
    ClaimsVerificationError, ClientId, ClientSecret, CsrfToken, HttpRequest, HttpResponse, IssuerUrl, JsonWebKeySet,
    Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, ProviderMetadata, RedirectUrl, Scope,
    TokenResponse, TokenUrl,
};
use serde::{Deserialize, Serialize};

use super::store::Account;
use super::{Protocol, Provider};
use crate::core::secret::Secret;

/// A call that went wrong, said for the log: never with what the provider answered.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(super) struct Failed(String);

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

/// The HTTP client every provider is called with.
pub(super) struct Http {
    client: reqwest::Client,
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
            let response = self
                .client
                .execute(request)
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

/// What the provider is sent to start a sign-in: the browser's state, the nonce, and the PKCE
/// challenge of the browser's key (RFC 7636 section 4.2, S256).
pub(super) struct Start<'a> {
    pub state: &'a Secret<String>,
    pub nonce: &'a str,
    pub verifier: &'a Secret<String>,
    pub callback: &'a str,
}

impl Http {
    pub(super) fn new(timeout: std::time::Duration, roots: Option<&str>) -> Result<Self, String> {
        let builder = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .connect_timeout(timeout);
        let builder = match roots {
            Some(pem) => {
                let roots = reqwest::Certificate::from_pem_bundle(pem.as_bytes())
                    .map_err(|_| "the providers' root certificates are not PEM".to_owned())?;
                if roots.is_empty() {
                    return Err("the providers' root certificates are none".to_owned());
                }
                builder.tls_certs_only(roots)
            }
            None => builder,
        };
        let client = builder
            .build()
            .map_err(|error| format!("the HTTP client for providers: {error}"))?;
        Ok(Self { client })
    }

    fn to(&self, url: &Url) -> To {
        To {
            client: self.client.clone(),
            url: url.clone(),
        }
    }

    /// The provider's discovery document and its keys (OpenID Connect Discovery 1.0 section 4), its
    /// `issuer` exactly the one asked for (section 4.3).
    pub(super) async fn discover(&self, issuer: &str) -> Result<Metadata, Why> {
        let issuer = IssuerUrl::new(issuer.to_owned()).map_err(|error| refused("discovery_failed", error))?;
        // Section 4: the path appended to the issuer, a terminating "/" removed (section 4.1).
        let url = format!(
            "{}/.well-known/openid-configuration",
            issuer.as_str().trim_end_matches('/')
        );
        let url = Url::parse(&url).map_err(|error| refused("discovery_failed", error))?;
        let mut request = HttpRequest::new(Vec::new());
        *request.uri_mut() = url
            .as_str()
            .parse()
            .map_err(|error| refused("discovery_failed", error))?;
        request.headers_mut().insert(
            ACCEPT,
            "application/json"
                .parse()
                .map_err(|error| refused("discovery_failed", error))?,
        );
        let answer = self
            .to(&url)
            .call(request)
            .await
            .map_err(|error| refused("discovery_failed", error))?;
        if !answer.status().is_success() {
            return Err(refused("discovery_failed", answer.status()));
        }
        let metadata: Metadata =
            serde_json::from_slice(answer.body()).map_err(|error| refused("discovery_failed", error))?;
        if metadata.issuer() != &issuer {
            return Err(refused("discovery_failed", "the document names another issuer"));
        }
        let jwks_uri = metadata.jwks_uri().url().clone();
        let keys = JsonWebKeySet::fetch_async(metadata.jwks_uri(), &self.to(&jwks_uri)).await;
        let keys = keys.map_err(|error| refused("discovery_failed", error))?;
        Ok(metadata.set_jwks(keys))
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
                let client =
                    CoreClient::from_provider_metadata(self.discover(issuer).await?, client_id(provider), None)
                        .set_redirect_uri(redirect);
                let nonce = start.nonce.to_owned();
                let (url, _, _) = client
                    .authorize_url(
                        AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
                        move || CsrfToken::new(state),
                        move || Nonce::new(nonce),
                    )
                    .add_scopes(scopes)
                    .set_pkce_challenge(challenge)
                    .url();
                Ok(url)
            }
            Protocol::GitHub { authorization, .. } => {
                let auth = AuthUrl::new(authorization.clone()).map_err(|error| refused("bad_settings", error))?;
                let client = BasicClient::new(client_id(provider))
                    .set_auth_uri(auth)
                    .set_redirect_uri(redirect);
                let (url, _) = client
                    .authorize_url(move || CsrfToken::new(state))
                    .add_scopes(scopes)
                    .set_pkce_challenge(challenge)
                    .url();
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
                let metadata = self.discover(issuer).await?;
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
                let id_token = tokens
                    .id_token()
                    .ok_or_else(|| refused("no_id_token", "the provider answered no ID token"))?;
                // Core section 3.1.3.7: the signature by the provider's published keys, the issuer exactly
                // (step 2), this client in the audience and no audience it does not trust (step 3), `exp`
                // not passed (step 9), and the nonce of this sign-in (step 11).
                let verifier = client.id_token_verifier().set_time_fn(move || now);
                let claims = id_token
                    .claims(&verifier, &Nonce::new(nonce.to_owned()))
                    .map_err(|error| refused(why(&error), error))?;
                let subject = format!("{} {}", claims.issuer().as_str(), claims.subject().as_str());
                Ok(Account {
                    subject,
                    email: claims.email().map(|email| email.as_str().to_owned()),
                    email_verified: claims.email_verified() == Some(true),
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

/// Why an ID token was refused, for the audit log.
fn why(error: &ClaimsVerificationError) -> Why {
    match error {
        ClaimsVerificationError::Expired(_) => "expired_token",
        ClaimsVerificationError::InvalidAudience(_) => "wrong_audience",
        ClaimsVerificationError::InvalidIssuer(_) => "wrong_issuer",
        ClaimsVerificationError::InvalidNonce(_) => "wrong_nonce",
        ClaimsVerificationError::SignatureVerification(_) => "bad_signature",
        _ => "invalid_id_token",
    }
}
