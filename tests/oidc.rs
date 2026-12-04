//! Signing in with a provider, against providers run in the test itself over HTTPS: two OpenID Connect
//! issuers and a GitHub, on one local server with a certificate made for the run, which the method is
//! told to trust (`OidcSettings::roots`), its HTTPS checks left whole. Its ID tokens are signed with a
//! key the test holds. A sign-in that links the account to the user of its verified address, and one by
//! the account alone; GitHub's primary address; every refusal of the callback the same to the byte (a
//! replayed state, a wrong nonce, another key, another issuer, an expired token, another audience,
//! another browser, another provider's answer); the code traded once with the app's verifier; and what
//! none of it tells.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use aeacus::core::error::StoreError;
use aeacus::core::ports::Mailer;
use aeacus::http::answer as json_answer;
use aeacus::methods::oidc::store::{Account, Answered, Flow, NewFlow, OidcStore};
use aeacus::methods::oidc::{Protocol, Provider};
use aeacus::store::postgres::PgStore;
use aeacus::store::{Grant, Link, Linked};
use aeacus::{Oidc, OidcSettings, Secret, SignInMethod};
use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use common::leaks::{Part, Probe, Recording, Rule, check};
use common::*;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p256::pkcs8::EncodePrivateKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

// --- the providers ---------------------------------------------------------------------------------------

const CLIENT_ID: &str = "the-test-client";
const CLIENT_SECRET: &str = "the-test-client-secret";

/// What an ID token or GitHub's answer is made to say, for the case a test plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Twist {
    None,
    WrongNonce,
    OtherKey,
    OtherIssuer,
    Expired,
    OtherAudience,
}

/// The sign-in a test plays at a provider: who signs in there, and what was asked.
#[derive(Debug, Clone)]
struct Grant_ {
    tenant: String,
    sub: String,
    emails: Vec<(String, bool, bool)>,
    nonce: String,
    challenge: String,
    redirect_uri: String,
    twist: Twist,
}

struct Server {
    base: String,
    roots: String,
    codes: Mutex<HashMap<String, Grant_>>,
    tokens: Mutex<HashMap<String, Grant_>>,
}

/// The providers' server, started once for the run on a thread and a runtime of its own.
fn server() -> &'static Server {
    static SERVER: OnceLock<&'static Server> = OnceLock::new();
    SERVER.get_or_init(|| {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(serve(sender));
        });
        receiver.recv().unwrap()
    })
}

async fn serve(ready: std::sync::mpsc::Sender<&'static Server>) {
    use tokio_rustls::rustls;
    let made = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![made.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(made.signing_key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server: &'static Server = Box::leak(Box::new(Server {
        base: format!("https://127.0.0.1:{}", listener.local_addr().unwrap().port()),
        roots: made.cert.pem(),
        codes: Mutex::default(),
        tokens: Mutex::default(),
    }));
    let app = Router::new()
        .route("/{tenant}/.well-known/openid-configuration", get(discovery))
        .route("/{tenant}/jwks", get(jwks))
        .route("/{tenant}/token", post(token))
        .route("/github/login/oauth/access_token", post(github_token))
        .route("/github/api/user", get(github_user))
        .route("/github/api/user/emails", get(github_emails))
        .with_state(server);
    ready.send(server).unwrap();
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let (acceptor, app) = (acceptor.clone(), app.clone());
        tokio::spawn(async move {
            let Ok(stream) = acceptor.accept(stream).await else {
                return;
            };
            let service = hyper_util::service::TowerToHyperService::new(app);
            let io = hyper_util::rt::TokioIo::new(stream);
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await;
        });
    }
}

type Provided = State<&'static Server>;

fn issuer(tenant: &str) -> String {
    format!("{}/{tenant}", server().base)
}

async fn discovery(State(server): Provided, Path(tenant): Path<String>) -> Response {
    let issuer = format!("{}/{tenant}", server.base);
    json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
        // RFC 9207 section 3: this provider says it sends `iss` with its answers.
        "authorization_response_iss_parameter_supported": true,
    }))
}

/// The test's signing key, published: its public part.
async fn jwks() -> Response {
    let key: Value = serde_json::from_str::<Vec<Value>>(JWKS).unwrap().remove(0);
    json(
        json!({"keys": [{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": key["kid"],
        "x": key["x"], "y": key["y"]}]}),
    )
}

fn signing_key(jwks: &str) -> EncodingKey {
    let key: Value = serde_json::from_str::<Vec<Value>>(jwks).unwrap().remove(0);
    let private = URL_SAFE_NO_PAD.decode(key["d"].as_str().unwrap()).unwrap();
    let der = p256::SecretKey::from_slice(&private).unwrap().to_pkcs8_der().unwrap();
    EncodingKey::from_ec_der(der.as_bytes())
}

/// The code of a grant, if the token request fits it: the client's credentials, the redirection URI,
/// and the PKCE verifier of its challenge.
fn redeemed(server: &Server, form: &HashMap<String, String>, client_ok: bool) -> Option<Grant_> {
    let grant = server.codes.lock().unwrap().remove(form.get("code")?)?;
    let verifier = form.get("code_verifier")?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let fits = client_ok
        && form.get("grant_type").map(String::as_str) == Some("authorization_code")
        && form.get("redirect_uri") == Some(&grant.redirect_uri)
        && challenge == grant.challenge;
    fits.then_some(grant)
}

fn bad_grant() -> Response {
    json_answer(StatusCode::BAD_REQUEST, &json!({"error": "invalid_grant"}))
}

async fn token(State(server): Provided, Path(tenant): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    let form = form_of(&body);
    let basic = format!("Basic {}", STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}")));
    let client_ok = headers
        .get("authorization")
        .is_some_and(|value| value == basic.as_str());
    let Some(grant) = redeemed(server, &form, client_ok).filter(|grant| grant.tenant == tenant) else {
        return bad_grant();
    };
    let now = Utc::now().timestamp();
    let (email, verified) = grant
        .emails
        .first()
        .map_or((None, false), |(email, _, verified)| (Some(email.clone()), *verified));
    let mut claims = json!({"iss": issuer(&tenant), "sub": grant.sub, "aud": CLIENT_ID, "iat": now,
        "exp": now + 300, "nonce": grant.nonce, "email": email, "email_verified": verified});
    let mut key = signing_key(JWKS);
    match grant.twist {
        Twist::None => {}
        Twist::WrongNonce => claims["nonce"] = json!("another-sign-in-s-nonce"),
        Twist::OtherKey => key = signing_key(STRANGER_JWKS),
        Twist::OtherIssuer => claims["iss"] = json!(issuer("other")),
        Twist::Expired => claims["exp"] = json!(now - 600),
        Twist::OtherAudience => claims["aud"] = json!("someone-else"),
    }
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some("test-key".to_owned());
    let id_token = jsonwebtoken::encode(&header, &claims, &key).unwrap();
    json(
        json!({"access_token": Uuid::new_v4().to_string(), "token_type": "Bearer", "expires_in": 3600,
        "id_token": id_token}),
    )
}

fn json(body: Value) -> Response {
    json_answer(StatusCode::OK, &body)
}

fn form_of(body: &Bytes) -> HashMap<String, String> {
    url::form_urlencoded::parse(body).into_owned().collect()
}

async fn github_token(State(server): Provided, body: Bytes) -> Response {
    let form = form_of(&body);
    // GitHub takes the client's credentials in the body.
    let client_ok = form.get("client_id").map(String::as_str) == Some(CLIENT_ID)
        && form.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET);
    let Some(grant) = redeemed(server, &form, client_ok) else {
        return bad_grant();
    };
    let access = Uuid::new_v4().to_string();
    server.tokens.lock().unwrap().insert(access.clone(), grant);
    json(json!({"access_token": access, "token_type": "bearer", "scope": "user:email"}))
}

fn github_grant(server: &Server, headers: &HeaderMap) -> Option<Grant_> {
    let bearer = headers.get("authorization")?.to_str().ok()?.strip_prefix("Bearer ")?;
    let known = headers.get("user-agent").is_some() && headers.get("x-github-api-version").is_some();
    known.then(|| server.tokens.lock().unwrap().get(bearer).cloned())?
}

async fn github_user(State(server): Provided, headers: HeaderMap) -> Response {
    match github_grant(server, &headers) {
        Some(grant) => json(json!({"id": grant.sub.parse::<u64>().unwrap(), "login": "someone"})),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

async fn github_emails(State(server): Provided, headers: HeaderMap) -> Response {
    let Some(grant) = github_grant(server, &headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let emails: Vec<Value> = grant
        .emails
        .iter()
        .map(|(email, primary, verified)| {
            json!({"email": email, "primary": primary, "verified": verified, "visibility": null})
        })
        .collect();
    json(json!(emails))
}

// --- a server with the providers -----------------------------------------------------------------------

fn settings() -> OidcSettings {
    let server = server();
    let secret = || Secret::new(CLIENT_SECRET.to_owned());
    let github = Provider {
        name: "github".to_owned(),
        protocol: Protocol::GitHub {
            authorization: format!("{}/github/login/oauth/authorize", server.base),
            token: format!("{}/github/login/oauth/access_token", server.base),
            api: format!("{}/github/api", server.base),
        },
        client_id: CLIENT_ID.to_owned(),
        client_secret: secret(),
        scopes: vec!["user:email".to_owned()],
    };
    let mut settings = OidcSettings::new(vec![
        Provider::openid_connect("good", &issuer("good"), CLIENT_ID, secret()),
        Provider::openid_connect("other", &issuer("other"), CLIENT_ID, secret()),
        github,
    ]);
    settings.roots = Some(server.roots.clone());
    settings
}

fn oidc(store: &Arc<PgStore>) -> Vec<Arc<dyn SignInMethod>> {
    vec![Arc::new(Oidc::new(store.clone(), settings()).unwrap())]
}

const PROVIDERS: Methods = Methods {
    others: oidc,
    ..Methods::BOTH
};

/// A sign-in started by the app: where the provider was asked, with what, the browser's cookie, and the
/// app's verifier.
struct Started {
    asked: HashMap<String, String>,
    cookie: String,
    verifier: String,
}

async fn start(h: &Harness, provider: &str) -> Started {
    let (verifier, challenge) = pkce();
    let uri = format!(
        "/oidc/{provider}/authorize?code_challenge={challenge}&code_challenge_method=S256&redirect_to={LANDING}"
    );
    let started = h.send("GET", &uri, &[], None).await;
    assert!(started.not_stored());
    let cookie = started.headers["set-cookie"].to_str().unwrap().to_owned();
    assert!(
        cookie.ends_with("; Path=/auth/v1/oidc; Max-Age=600; Secure; HttpOnly; SameSite=Lax"),
        "{cookie}"
    );
    let cookie = cookie.split(';').next().unwrap().to_owned();
    let (page, asked, _) = started.landing();
    let at = if provider == "github" {
        format!("{}/github/login/oauth/authorize", server().base)
    } else {
        format!("{}/authorize", issuer(provider))
    };
    assert_eq!(page, at);
    assert_eq!(asked["response_type"], "code");
    assert_eq!(asked["client_id"], CLIENT_ID);
    assert_eq!(asked["code_challenge_method"], "S256");
    assert_eq!(asked["redirect_uri"], format!("{ISSUER}/oidc/{provider}/callback"));
    Started {
        asked,
        cookie,
        verifier,
    }
}

/// The provider's sign-in, as the test plays it: the code it answers with.
fn at_provider(started: &Started, tenant: &str, sub: &str, emails: &[(&str, bool, bool)], twist: Twist) -> String {
    let code = Uuid::new_v4().to_string();
    let grant = Grant_ {
        tenant: tenant.to_owned(),
        sub: sub.to_owned(),
        emails: emails.iter().map(|(e, p, v)| ((*e).to_owned(), *p, *v)).collect(),
        nonce: started.asked.get("nonce").cloned().unwrap_or_default(),
        challenge: started.asked["code_challenge"].clone(),
        redirect_uri: started.asked["redirect_uri"].clone(),
        twist,
    };
    server().codes.lock().unwrap().insert(code.clone(), grant);
    code
}

/// The browser back at the callback, with its cookie.
async fn callback(h: &Harness, provider: &str, query: &str, cookie: &str) -> Answer {
    let uri = format!("/oidc/{provider}/callback?{query}");
    h.send("GET", &uri, &[("cookie", cookie)], None).await
}

/// The provider's answer as it sends it: the code, the state, and its issuer (RFC 9207).
fn answer(started: &Started, code: &str, tenant: &str) -> String {
    let state = &started.asked["state"];
    format!("code={code}&state={state}&iss={}", issuer(tenant))
}

async fn trade(h: &Harness, code: &str, verifier: &str) -> Answer {
    let body = json!({"code": code, "code_verifier": verifier});
    h.call("POST", "/oidc/session", body).await
}

/// A whole sign-in at an OpenID Connect provider: the session's answer.
async fn sign_in(h: &Harness, sub: &str, email: &str, verified: bool) -> Answer {
    let started = start(h, "good").await;
    let code = at_provider(&started, "good", sub, &[(email, true, verified)], Twist::None);
    let landed = callback(h, "good", &answer(&started, &code, "good"), &started.cookie).await;
    let (page, query, _) = landed.landing();
    assert_eq!(page, LANDING, "{query:?}");
    trade(h, &query["code"], &started.verifier).await
}

/// The one refusal of the callback.
fn refused_landing() -> String {
    format!(
        "{SITE}?error=access_denied&error_code=provider_invalid&error_description=The+provider%27s+answer+is+wrong%2C+used+or+has+run+out"
    )
}

fn seen(answer: &Answer) -> (StatusCode, Vec<(String, String)>, String) {
    let mut headers: Vec<(String, String)> = answer
        .headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect();
    headers.sort();
    (answer.status, headers, answer.text.clone())
}

fn account(sub: &str) -> String {
    format!("{} {sub}", issuer("good"))
}

// --- the tests -------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_verified_address_links_the_account_which_then_signs_in_by_itself() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let sub = Uuid::new_v4().to_string();
    // The account is added after the address: oldest first.
    h.advance(1);

    let session = sign_in(&h, &sub, &user.email, true).await;
    let session = session.ok();
    assert!(session["access_token"].is_string());
    assert_eq!(session["user"]["id"], user.id.as_str());
    let claims = claims_of(session["access_token"].as_str().unwrap());
    // The step names the method and the provider.
    assert_eq!(claims["amr"], json!(["oidc:good"]));
    let identities = h
        .as_user(
            session["access_token"].as_str().unwrap(),
            "GET",
            "/me/identities",
            json!({}),
        )
        .await;
    let kinds: Vec<(Value, Value)> = identities.ok()["identities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|identity| (identity["kind"].clone(), identity["subject"].clone()))
        .collect();
    assert_eq!(
        kinds,
        vec![
            (json!("email"), json!(user.email)),
            (json!("oidc"), json!(account(&sub)))
        ]
    );
    let entries = h.audit(&user.id).await;
    let answered = entries.iter().filter(|e| e["action"] == "signed_in").count();
    assert_eq!(answered, 1);
    assert!(
        entries
            .iter()
            .any(|e| e["action"] == "identity_added" && e["by"] == "sign_in")
    );

    // Then the account alone, whatever address it says now: matched by the issuer and `sub` together.
    let again = sign_in(&h, &sub, "another@example.test", false).await;
    assert_eq!(again.ok()["user"]["id"], user.id.as_str());
    // The provider's answer was recorded, naming nobody yet: the account is all it knows.
    let answered: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log_entries WHERE payload ->> 'action' = 'provider_answered'")
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert!(answered >= 2);
}

/// With a second step every user must have.
const WITH_SECOND_STEP: Methods = Methods {
    second: |store| Some(common::totp::totp(store.clone(), true)),
    ..PROVIDERS
};

#[tokio::test]
async fn a_provider_s_sign_in_is_a_first_step_and_the_second_is_asked() {
    let h = harness!(|_| {}, None, WITH_SECOND_STEP);
    let user = h.user(json!({})).await;
    let asked = sign_in(&h, &Uuid::new_v4().to_string(), &user.email, true).await;
    let asked = asked.ok();
    assert_eq!(
        (&asked["second_step"], &asked["enroll"]),
        (&json!("totp"), &json!(true))
    );
    assert!(asked["ticket"].is_string() && asked.get("access_token").is_none());
    let audit = h.audit(&user.id).await;
    let entry = audit
        .iter()
        .find(|entry| entry["action"] == "second_step_asked")
        .unwrap();
    assert_eq!((&entry["method"], &entry["provider"]), (&json!("oidc"), &json!("good")));
}

#[tokio::test]
async fn an_unverified_address_is_no_user_s_and_no_user_is_made() {
    let h = harness!(|config| config.sign_up = true, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let sub = Uuid::new_v4().to_string();
    let refused = sign_in(&h, &sub, &user.email, false).await;
    refused.refused(403, "no_user");
    assert!(h.told(&user.id).await.is_empty());
    let reasons: Vec<String> = sqlx::query_scalar(
        "SELECT payload ->> 'reason' FROM audit_log_entries WHERE payload ->> 'action' = 'sign_in_refused' \
         AND payload ->> 'method' = 'oidc' AND payload ->> 'provider' = 'good' AND created_at > now() - interval '1 minute'",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap();
    assert!(
        reasons.iter().any(|reason| reason == "unverified_address"),
        "{reasons:?}"
    );
    // A verified address no user has makes none: sign-up is by an e-mailed proof only.
    let nobody = format!("nobody-{}@example.test", Uuid::new_v4().simple());
    sign_in(&h, &sub, &nobody, true).await.refused(403, "no_user");
    assert!(h.audit(&nobody).await.iter().any(|e| e["reason"] == "no_user"));
}

#[tokio::test]
async fn github_counts_the_one_primary_address_and_only_if_verified() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let id = u64::from(Uuid::new_v4().as_fields().0);
    // The user's address, verified but not primary: not counted.
    let other = "primary@example.test";
    github(&h, id, &[(&user.email, false, true), (other, true, true)])
        .await
        .refused(403, "no_user");
    // Primary but not verified: not counted.
    github(&h, id, &[(&user.email, true, false)])
        .await
        .refused(403, "no_user");
    // Primary and verified.
    let session = github(&h, id, &[(other, false, true), (&user.email, true, true)]).await;
    let session = session.ok();
    assert_eq!(session["user"]["id"], user.id.as_str());
    assert_eq!(
        claims_of(session["access_token"].as_str().unwrap())["amr"],
        json!(["oidc:github"])
    );
    let subject: String =
        sqlx::query_scalar("SELECT subject FROM identities WHERE user_id = $1::uuid AND kind = 'oidc'")
            .bind(&user.id)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(subject, format!("{} {id}", server().base));
}

/// A whole sign-in at GitHub, by the user of this id with these addresses: the session's answer.
async fn github(h: &Harness, id: u64, emails: &[(&str, bool, bool)]) -> Answer {
    let started = start(h, "github").await;
    assert!(!started.asked.contains_key("nonce"));
    assert_eq!(started.asked["scope"], "user:email");
    let code = at_provider(&started, "github", &id.to_string(), emails, Twist::None);
    // GitHub sends no `iss`.
    let query = format!("code={code}&state={}", started.asked["state"]);
    let landed = callback(h, "github", &query, &started.cookie).await;
    let (page, query, _) = landed.landing();
    assert_eq!(page, LANDING, "{query:?}");
    trade(h, &query["code"], &started.verifier).await
}

#[tokio::test]
async fn every_refusal_of_the_callback_is_the_same_to_the_byte() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let mut seen_refusals = Vec::new();
    let mut refuse = async |query: String, provider: &str, cookie: &str, why: &str| {
        let landed = callback(&h, provider, &query, cookie).await;
        assert!(landed.not_stored());
        let (page, _, _) = landed.landing();
        assert_eq!(landed.headers["location"], refused_landing().as_str(), "{why}: {page}");
        // The cookie is cleared, whatever the answer.
        assert_eq!(
            landed.headers["set-cookie"],
            "aeacus_oidc=; Path=/auth/v1/oidc; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
        );
        seen_refusals.push((why.to_owned(), seen(&landed)));
    };
    let twisted = async |twist: Twist| {
        let started = start(&h, "good").await;
        let code = at_provider(&started, "good", "someone", &[(&user.email, true, true)], twist);
        (answer(&started, &code, "good"), started.cookie)
    };

    for (twist, why) in [
        (Twist::WrongNonce, "wrong_nonce"),
        (Twist::OtherKey, "bad_signature"),
        (Twist::OtherIssuer, "wrong_issuer"),
        (Twist::Expired, "expired_token"),
        (Twist::OtherAudience, "wrong_audience"),
    ] {
        let (query, cookie) = twisted(twist).await;
        refuse(query, "good", &cookie, why).await;
    }
    // A mix-up: the answer says it is another issuer's (RFC 9207).
    let started = start(&h, "good").await;
    let code = at_provider(&started, "good", "someone", &[(&user.email, true, true)], Twist::None);
    refuse(
        answer(&started, &code, "other"),
        "good",
        &started.cookie,
        "wrong_issuer",
    )
    .await;
    // No `iss`, from a provider that says it sends one.
    let started = start(&h, "good").await;
    let code = at_provider(&started, "good", "someone", &[(&user.email, true, true)], Twist::None);
    let query = format!("code={code}&state={}", started.asked["state"]);
    refuse(query, "good", &started.cookie, "no_issuer").await;
    // The answer to one provider, at another's redirection URI.
    let started = start(&h, "good").await;
    let code = at_provider(&started, "good", "someone", &[(&user.email, true, true)], Twist::None);
    refuse(
        answer(&started, &code, "good"),
        "other",
        &started.cookie,
        "wrong_provider",
    )
    .await;
    // Another browser: no cookie, or another's.
    let started = start(&h, "good").await;
    let code = at_provider(&started, "good", "someone", &[(&user.email, true, true)], Twist::None);
    refuse(answer(&started, &code, "good"), "good", "", "other_browser").await;
    let elsewhere = start(&h, "good").await;
    refuse(
        answer(&started, &code, "good"),
        "good",
        &elsewhere.cookie,
        "other_browser",
    )
    .await;
    // The provider's refusal, a state nobody was given, none at all, a provider nobody named.
    let query = format!("error=access_denied&state={}", started.asked["state"]);
    refuse(query, "good", &started.cookie, "provider_error").await;
    refuse("code=x&state=nobody-s".to_owned(), "good", &started.cookie, "no_flow").await;
    refuse("code=x".to_owned(), "good", &started.cookie, "no_state").await;
    refuse(
        answer(&started, &code, "good"),
        "nobody",
        &started.cookie,
        "provider_not_found",
    )
    .await;
    // A replayed state: good once.
    let (query, cookie) = twisted(Twist::None).await;
    let landed = callback(&h, "good", &query, &cookie).await;
    assert_eq!(landed.landing().0, LANDING);
    refuse(query, "good", &cookie, "no_flow").await;
    // Run out: a state is good for ten minutes.
    let (query, cookie) = twisted(Twist::None).await;
    h.advance(601);
    refuse(query, "good", &cookie, "expired").await;

    let (_, first) = &seen_refusals[0];
    for (why, other) in &seen_refusals {
        assert_eq!(other, first, "{why}");
    }
    // The audit log has each cause.
    let reasons: Vec<String> = sqlx::query_scalar(
        "SELECT payload ->> 'reason' FROM audit_log_entries WHERE payload ->> 'action' = 'sign_in_refused' \
         AND payload ->> 'method' = 'oidc' ORDER BY created_at",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap();
    for (why, _) in &seen_refusals {
        assert!(reasons.contains(why), "{why} not in {reasons:?}");
    }
}

#[tokio::test]
async fn the_code_is_traded_once_and_only_with_the_app_s_verifier() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let started = start(&h, "good").await;
    let code = at_provider(&started, "good", "trader", &[(&user.email, true, true)], Twist::None);
    let landed = callback(&h, "good", &answer(&started, &code, "good"), &started.cookie).await;
    let (_, query, _) = landed.landing();
    let code = &query["code"];
    // A page that merely saw the redirect has no verifier.
    let (other, _) = pkce();
    let wrong = trade(&h, code, &other).await;
    let detail = wrong.refused(400, "invalid_grant").to_owned();
    assert!(wrong.not_stored());
    trade(&h, code, &started.verifier).await.ok();
    let used = trade(&h, code, &started.verifier).await;
    assert_eq!(used.refused(400, "invalid_grant"), detail);
    assert_eq!(used.text, wrong.text);
    // Nothing of it is kept but hashes, and the traded flow is gone.
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM oidc_flows WHERE code_hash IS NOT NULL AND subject = $1")
        .bind(account("trader"))
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    // A code run out.
    let started = start(&h, "good").await;
    let code = at_provider(&started, "good", "trader", &[(&user.email, true, true)], Twist::None);
    let landed = callback(&h, "good", &answer(&started, &code, "good"), &started.cookie).await;
    let (_, query, _) = landed.landing();
    h.advance(301);
    assert_eq!(trade(&h, &query["code"], &started.verifier).await.text, wrong.text);
}

#[tokio::test]
async fn flows_that_ran_out_are_deleted() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let started = start(&h, "good").await;
    let digest = Sha256::digest(started.asked["state"].as_bytes());
    let state_hash: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let count = || {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM oidc_flows WHERE state_hash = $1")
            .bind(&state_hash)
            .fetch_one(&h.pool)
    };
    assert_eq!(count().await.unwrap(), 1);
    h.service.delete_expired(chrono::Duration::hours(1)).await.unwrap();
    assert_eq!(count().await.unwrap(), 1);
    // Aged rather than the clock moved: the tests share a database.
    sqlx::query("UPDATE oidc_flows SET created_at = created_at - interval '2 days' WHERE state_hash = $1")
        .bind(&state_hash)
        .execute(&h.pool)
        .await
        .unwrap();
    let deleted = h.service.delete_expired(chrono::Duration::hours(1)).await.unwrap();
    assert!(deleted.methods["oidc"] >= 1, "{deleted:?}");
    assert_eq!(count().await.unwrap(), 0);
}

#[tokio::test]
async fn the_settings_name_the_providers() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let settings = h.send("GET", "/settings", &[], None).await;
    assert_eq!(
        settings.ok()["methods"]["oidc"],
        json!({"providers": ["good", "other", "github"], "lifetime": 600})
    );
    // A provider nobody named, and a malformed request: refused before anything is kept.
    let (_, challenge) = pkce();
    let uri = format!("/oidc/nobody/authorize?code_challenge={challenge}&code_challenge_method=S256");
    h.send("GET", &uri, &[], None).await.refused(404, "provider_not_found");
    let uri = format!("/oidc/good/authorize?code_challenge={challenge}&code_challenge_method=plain");
    h.send("GET", &uri, &[], None).await.refused(400, "invalid_request");
}

// --- the no-leak harness ---------------------------------------------------------------------------------

#[async_trait]
impl OidcStore for Recording {
    async fn save_flow(&self, new: &NewFlow, now: DateTime<Utc>) -> Result<(), StoreError> {
        self.note("save_flow");
        self.inner.save_flow(new, now).await
    }
    async fn flow(&self, state_hash: &Secret<String>) -> Result<Option<Flow>, StoreError> {
        self.note("flow");
        self.inner.flow(state_hash).await
    }
    async fn issue_code(
        &self,
        state_hash: &Secret<String>,
        code_hash: &Secret<String>,
        account: &Account,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        self.note("issue_code");
        self.inner.issue_code(state_hash, code_hash, account, now).await
    }
    async fn answered(&self, code_hash: &Secret<String>) -> Result<Option<Answered>, StoreError> {
        self.note("answered");
        self.inner.answered(code_hash).await
    }
    async fn redeem(
        &self,
        code_hash: &Secret<String>,
        link: Link,
        grant: Grant,
        now: DateTime<Utc>,
    ) -> Result<Option<Linked>, StoreError> {
        self.note("redeem");
        self.inner.redeem(code_hash, link, grant, now).await
    }
    async fn delete_expired_flows(
        &self,
        unanswered_before: DateTime<Utc>,
        issued_before: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError> {
        self.note("delete_expired_flows");
        self.inner
            .delete_expired_flows(unanswered_before, issued_before, limit)
            .await
    }
}

struct OidcPart;

impl Part for OidcPart {
    fn method(&self, store: &Arc<Recording>, _: Arc<dyn Mailer>) -> Arc<dyn SignInMethod> {
        Arc::new(Oidc::new(store.clone(), settings()).unwrap())
    }

    fn probes(&self, _: &str) -> Vec<Probe> {
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let authorize = format!("/oidc/good/authorize?code_challenge={challenge}&code_challenge_method=S256");
        let session = json!({"code": "0".repeat(64), "code_verifier": "v".repeat(43)});
        vec![
            // A flow is kept for anyone who asks, about no user; the state and the key are random.
            Probe::new(Rule::Challenge("save_flow"), "GET", "/oidc/{provider}/authorize", None)
                .at(authorize)
                .varying_headers(&["location", "set-cookie"]),
            Probe::new(Rule::Proof, "GET", "/oidc/{provider}/callback", None)
                .at("/oidc/good/callback?code=x&state=nobody-s"),
            Probe::new(Rule::Proof, "POST", "/oidc/session", Some(session)),
        ]
    }
}

#[tokio::test]
async fn no_route_of_signing_in_with_a_provider_tells_who_has_an_account() {
    if database_url().is_none() {
        return;
    }
    if let Err(failures) = check(&[&OidcPart]).await {
        panic!("{failures}");
    }
}
