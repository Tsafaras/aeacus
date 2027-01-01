//! This server as a provider's client, by OpenID Connect Core 1.0 and OAuth 2.0 (RFC 6749): where the
//! browser is sent, the code traded, the ID token checked, UserInfo asked, and GitHub's API. Each call goes
//! to the one URL it is for, which the discovery document names (or GitHub's settings), over HTTPS and
//! following no redirect (`calls`). The document, the keys and the signatures checked by them are
//! `methods::issuers`'s.

use std::time::Duration;

use jiff::{SignedDuration, Timestamp};
use reqwest::RequestBuilder;
use reqwest::header::{ACCEPT, CONTENT_TYPE, USER_AGENT};
use serde::de::{DeserializeOwned, Error, IgnoredAny};
use serde::{Deserialize, Deserializer};
use url::{Url, form_urlencoded};

use super::store::Account;
use super::{Protocol, Provider, challenge_of};
use crate::calls::client;
use crate::core::jwt::{Token, audiences};
use crate::core::secret::Secret;
use crate::methods::fetch::{Why, answer, refused};
use crate::methods::issuers::Issuers;

/// The `claims` parameter that asks for `auth_time` in the ID token as an Essential Claim (OpenID
/// Connect Core section 5.5).
const AUTH_TIME_ESSENTIAL: &str = r#"{"id_token":{"auth_time":{"essential":true}}}"#;

/// How far behind this server's clock a provider's may be, in seconds, when its `auth_time`, which
/// is in whole seconds, is held to the time a flow was started.
const CLOCKS_APART: i64 = 60;

/// What a provider's discovery document is read for (OpenID Connect Discovery 1.0 section 3).
#[derive(Deserialize)]
struct Endpoints {
    #[serde(deserialize_with = "https")]
    authorization_endpoint: Url,
    token_endpoint: String,
    userinfo_endpoint: Option<String>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
    /// RFC 9207 section 3.
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
}

/// Section 3: the authorization endpoint's URL "MUST use the https scheme". The browser is sent there, so no
/// call of ours holds it to that, as each of the others is held.
fn https<'de, D: Deserializer<'de>>(url: D) -> Result<Url, D::Error> {
    let url = Url::parse(&String::deserialize(url)?).map_err(D::Error::custom)?;
    if url.scheme() != "https" {
        return Err(D::Error::custom("the authorization endpoint is not at an https:// URL"));
    }
    Ok(url)
}

/// What the token endpoint answers (RFC 6749 section 5.1, OpenID Connect Core section 3.1.3.3).
#[derive(Deserialize)]
struct Tokens {
    access_token: Secret<String>,
    token_type: String,
    id_token: Option<Secret<String>>,
}

/// What an ID token says (OpenID Connect Core section 2), but its audience.
#[derive(Deserialize)]
struct IdToken {
    iss: String,
    sub: String,
    exp: f64,
    /// Required, and not looked at.
    #[serde(rename = "iat")]
    _iat: IgnoredAny,
    nonce: Option<String>,
    auth_time: Option<f64>,
    email: Option<String>,
    email_verified: Option<bool>,
}

/// What UserInfo answers (OpenID Connect Core section 5.3.2).
#[derive(Deserialize)]
struct UserInfo {
    sub: String,
    email: Option<String>,
    email_verified: Option<bool>,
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

/// What a request is answered, as JSON: the answer's type, if it says one, is JSON's (RFC 6749 section 5.1,
/// OpenID Connect Core section 5.3.2).
async fn json<T: DeserializeOwned>(request: RequestBuilder, why: Why) -> Result<T, Why> {
    let (body, headers) = answer(request, why).await?;
    if let Some(said) = headers.get(CONTENT_TYPE) {
        let said = said.to_str().unwrap_or_default().to_ascii_lowercase();
        if !said.starts_with("application/json") {
            return Err(refused(why, "the answer's type is not application/json"));
        }
    }
    // serde_json's own words may quote a token.
    serde_json::from_slice(&body).map_err(|_| refused(why, "the answer is not the JSON it should be"))
}

/// The same, asked with the access token (RFC 6750 section 2.1).
async fn json_with<T: DeserializeOwned>(request: RequestBuilder, access: &Secret<String>, why: Why) -> Result<T, Why> {
    // RFC 6749 appendix A.12: an access token is of %x20-7E.
    if !access.expose().bytes().all(|byte| matches!(byte, b' '..=b'~')) {
        return Err(refused(why, "the access token has a character none may have"));
    }
    json(request.bearer_auth(access.expose()), why).await
}

/// What the provider is sent to start a sign-in: the browser's state, the nonce, and the PKCE
/// challenge of the browser's key (RFC 7636 section 4.2, S256).
pub(super) struct Start<'a> {
    pub state: &'a Secret<String>,
    pub nonce: &'a str,
    pub verifier: &'a Secret<String>,
    pub callback: &'a str,
    pub now: Timestamp,
    /// For a flow that proves a user again, when it was started: the provider is asked to
    /// authenticate the user, and its answer taken only if it says it did since.
    pub again: Option<Timestamp>,
}

/// The HTTP client every provider is called with, and what is kept of each issuer.
pub(super) struct Http {
    client: reqwest::Client,
    issuers: Issuers<Endpoints>,
}

impl Http {
    pub(super) fn new(timeout: Duration, roots: Option<&str>) -> Result<Self, String> {
        let client = client(timeout, roots, "providers'")?;
        Ok(Self {
            issuers: Issuers::new(client.clone()),
            client,
        })
    }

    /// Where the browser is sent to sign in at the provider (RFC 6749 section 4.1.1, OpenID Connect Core
    /// section 3.1.2.1, RFC 7636 section 4.3). A query the endpoint has is kept (RFC 6749 section 3.1).
    pub(super) async fn authorization_url(&self, provider: &Provider, start: Start<'_>) -> Result<Url, Why> {
        let mut url = match &provider.protocol {
            Protocol::OpenIdConnect { issuer } => {
                let (endpoints, _) = self.issuers.kept(issuer, start.now).await?;
                endpoints.authorization_endpoint.clone()
            }
            Protocol::GitHub { authorization, .. } => {
                Url::parse(authorization).map_err(|error| refused("bad_settings", error))?
            }
        };
        let mut query = url.query_pairs_mut();
        query.extend_pairs([
            ("response_type", "code"),
            ("client_id", &provider.client_id),
            ("redirect_uri", start.callback),
            ("scope", &provider.scopes.join(" ")),
            ("state", start.state.expose()),
            ("code_challenge", &challenge_of(start.verifier)),
            ("code_challenge_method", "S256"),
        ]);
        if provider.protocol.has_id_token() {
            query.append_pair("nonce", start.nonce);
        }
        if start.again.is_none() {
            query.extend_pairs(&provider.sign_in_parameters);
        } else {
            // A provider taken at the weaker proof is asked for no `auth_time`: it is not checked.
            if provider.held_to_auth_time() {
                // OpenID Connect Core section 3.1.2.1: past `max_age` "the OP MUST attempt to
                // actively re-authenticate the End-User"; with it "the ID Token returned MUST
                // include an auth_time". It is the minute the check below allows, not 0, which
                // doorkeeper-openid_connect holds to one second and finds run out as the user
                // comes back. GitLab can ask for ever all the same: `Provider::gitlab`.
                query.append_pair("max_age", &CLOCKS_APART.to_string());
                // Section 5.5.1: `auth_time` asked for as an Essential Claim too, which section 2
                // makes "REQUIRED" as `max_age` does. Some providers answer only this (Google).
                query.append_pair("claims", AUTH_TIME_ESSENTIAL);
            }
            query.extend_pairs(&provider.again_parameters);
        }
        drop(query);
        Ok(url)
    }

    /// The code traded at the token endpoint (RFC 6749 section 4.1.3) with the browser's PKCE verifier (RFC
    /// 7636 section 4.5), this client authenticated in the body or by HTTP Basic (RFC 6749 section 2.3.1).
    async fn tokens(
        &self,
        provider: &Provider,
        url: &str,
        in_body: bool,
        code: &Secret<String>,
        start: &Start<'_>,
    ) -> Result<Tokens, Why> {
        let (id, secret) = (provider.client_id.as_str(), provider.client_secret.expose().as_str());
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code.expose()),
            ("redirect_uri", start.callback),
            ("code_verifier", start.verifier.expose()),
        ];
        let mut request = self.client.post(url).header(ACCEPT, "application/json");
        if in_body {
            form.extend([("client_id", id), ("client_secret", secret)]);
        } else {
            // Form-encoded each, before the two are joined.
            let encoded = |text: &str| form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>();
            request = request.basic_auth(encoded(id), Some(encoded(secret)));
        }
        let form = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let request = request
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form);
        let tokens: Tokens = json(request, "token_refused").await?;
        // RFC 6749 section 7.1: a client "MUST NOT use an access token if it does not understand the token
        // type"; OpenID Connect Core section 3.1.3.3: it "MUST be Bearer", in any case.
        if !tokens.token_type.eq_ignore_ascii_case("Bearer") {
            return Err(refused("token_refused", "the token type is not Bearer"));
        }
        Ok(tokens)
    }

    /// What an ID token says, if it is good for this sign-in: OpenID Connect Core section 3.1.3.7, whose
    /// steps are named. Its last, `auth_time`, is the caller's.
    async fn id_token(
        &self,
        provider: &Provider,
        issuer: &str,
        id_token: &Secret<String>,
        start: &Start<'_>,
    ) -> Result<IdToken, Why> {
        // Step 1: no encryption was asked for, and an encrypted token has five parts.
        let no_token = || refused("token_refused", "the ID token is none");
        let token = Token::read(id_token.expose()).ok_or_else(no_token)?;
        // RFC 8725 section 3.11: a token of another kind is never taken for an ID token. `JOSE` says its form
        // alone (RFC 7515 section 4.1.9).
        if token.header.typ.is_some() && !token.typed("jwt") && !token.typed("jose") {
            return Err(refused("invalid_id_token", "the token is of another type"));
        }
        let said = token.unverified().ok_or_else(no_token)?;
        let audiences = audiences(&said);
        // Section 2: what has to be there is, and what is read is of its type.
        let said = IdToken::deserialize(&said).map_err(|_| no_token())?;
        // Step 2.
        if said.iss != issuer {
            return Err(refused("wrong_issuer", "the ID token is another issuer's"));
        }
        // Step 3: no audience beside this client is trusted.
        if audiences.is_empty() || audiences.iter().any(|aud| *aud != provider.client_id) {
            return Err(refused("wrong_audience", "the ID token is not for this client alone"));
        }
        // Steps 6 to 8: a signature by the provider's published keys. A MAC is none, though step 8 has one:
        // its key is the client secret, which is shared.
        let signed = self.issuers.verify(issuer, &token, start.now).await;
        signed.map_err(|why| match why {
            "unknown_key" | "wrong_algorithm" | "bad_signature" => refused("bad_signature", why),
            why => why,
        })?;
        // Step 9.
        if said.exp <= start.now.as_second() as f64 {
            return Err(refused("expired_token", "the ID token has run out"));
        }
        // Step 11.
        if said.nonce.as_deref() != Some(start.nonce) {
            return Err(refused("wrong_nonce", "the ID token is not of this sign-in"));
        }
        Ok(said)
    }

    /// The account the provider vouches for, from its answer's code: the code traded for tokens, then, for
    /// OpenID Connect, the ID token checked, or, for GitHub, its API asked. The provider's tokens are
    /// thrown away: what they open is not this server's business.
    pub(super) async fn account(
        &self,
        provider: &Provider,
        code: &Secret<String>,
        iss: Option<&str>,
        start: Start<'_>,
    ) -> Result<Account, Why> {
        match &provider.protocol {
            Protocol::OpenIdConnect { issuer } => {
                let (endpoints, _) = self.issuers.kept(issuer, start.now).await?;
                // RFC 9207 section 2.4: the `iss` of the answer is the issuer's, compared as strings, and
                // required of a provider whose metadata says it sends one.
                match iss {
                    Some(iss) if iss != issuer => return Err(refused("wrong_issuer", iss)),
                    None if endpoints.authorization_response_iss_parameter_supported => {
                        return Err(refused("no_issuer", "the answer has no iss"));
                    }
                    _ => {}
                }
                // Client authentication: `client_secret_basic`, Discovery's default, unless the provider
                // lists `client_secret_post` without it.
                let methods = endpoints.token_endpoint_auth_methods_supported.as_deref();
                let lists = |method: &str| methods.unwrap_or_default().iter().any(|listed| listed == method);
                let in_body = lists("client_secret_post") && !lists("client_secret_basic");
                let tokens = self.tokens(provider, &endpoints.token_endpoint, in_body, code, &start);
                let tokens = tokens.await?;
                let id_token = tokens
                    .id_token
                    .ok_or_else(|| refused("no_id_token", "the provider answered no ID token"))?;
                let said = self.id_token(provider, issuer, &id_token, &start).await?;
                // Step 13: `max_age` was sent for a flow that proves a user again, so `auth_time` is
                // checked: there (section 2: "REQUIRED" then), and not before the flow was started. A
                // session still open at the provider is no proof made again. Kept only where it was
                // checked: the time of the step a proof again adds.
                let authenticated_at = match start.again.filter(|_| provider.held_to_auth_time()) {
                    None => None,
                    Some(since) => {
                        let at = said.auth_time.and_then(|at| Timestamp::from_second(at as i64).ok());
                        let at = at.filter(|at| since - *at <= SignedDuration::from_secs(CLOCKS_APART));
                        let stale = "no auth_time since the flow was started, though max_age was sent";
                        Some(at.ok_or_else(|| refused("not_authenticated_again", stale))?)
                    }
                };
                let (email, email_verified) = match (said.email, said.email_verified, &endpoints.userinfo_endpoint) {
                    (Some(email), Some(verified), _) => (Some(email), verified),
                    // Core section 5.4: with an access token issued, the `email` scope's claims "are returned
                    // from the UserInfo Endpoint". The address and whether it is verified are taken together,
                    // from one place.
                    (_, _, Some(url)) => {
                        let request = self.client.get(url).header(ACCEPT, "application/json");
                        let info: UserInfo = json_with(request, &tokens.access_token, "userinfo_failed").await?;
                        // Section 5.3.2: its `sub` "MUST be verified to exactly match the sub Claim in the
                        // ID Token", or its values "MUST NOT be used".
                        if info.sub != said.sub {
                            return Err(refused("wrong_subject", "UserInfo is of another account"));
                        }
                        (info.email, info.email_verified == Some(true))
                    }
                    _ => (None, false),
                };
                Ok(Account {
                    subject: format!("{issuer} {}", said.sub),
                    email,
                    email_verified,
                    authenticated_at,
                })
            }
            Protocol::GitHub {
                authorization,
                token,
                api,
            } => {
                // GitHub takes the client's credentials in the body.
                let tokens = self.tokens(provider, token, true, code, &start).await?;
                // As its documentation asks: a `User-Agent`, its media type and an API version.
                let get = |path: &str| {
                    let request = self.client.get(format!("{api}{path}")).header(USER_AGENT, "aeacus");
                    let request = request.header(ACCEPT, "application/vnd.github+json");
                    request.header("x-github-api-version", "2022-11-28")
                };
                let user: GitHubUser = json_with(get("/user"), &tokens.access_token, "api_failed").await?;
                let emails: Vec<GitHubEmail> =
                    json_with(get("/user/emails"), &tokens.access_token, "api_failed").await?;
                // The one address marked primary, and verified only if GitHub says so.
                let primary: Vec<&GitHubEmail> = emails.iter().filter(|email| email.primary).collect();
                let (email, email_verified) = match primary.as_slice() {
                    [one] => (Some(one.email.clone()), one.verified),
                    _ => (None, false),
                };
                // Its accounts are named under the origin of its authorization endpoint, as under an issuer.
                let issuer = Url::parse(authorization).map(|url| url.origin().ascii_serialization());
                Ok(Account {
                    subject: format!("{} {}", issuer.unwrap_or_default(), user.id),
                    email,
                    email_verified,
                    authenticated_at: None,
                })
            }
        }
    }
}
