//! Providers run in the test itself, over HTTPS: two OpenID Connect issuers and a GitHub, on one local
//! server with a certificate made for the run, which the method is told to trust
//! (`OidcSettings::roots`), its HTTPS checks left whole. Its ID tokens are signed with a key the test
//! holds. And what a test plays at them: a sign-in started, answered, and its code traded.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use aeacus::http::answer as json_answer;
use aeacus::methods::oidc::{Protocol, Provider};
use aeacus::{Oidc, OidcSettings, Secret, SignInMethod};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jiff::Timestamp;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p256::pkcs8::EncodePrivateKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::{Answer, Harness, ISSUER, JWKS, LANDING, Methods, SITE, STRANGER_JWKS, TestStore, User, pkce};

// --- the providers ---------------------------------------------------------------------------------------

pub const CLIENT_ID: &str = "the-test-client";
pub const CLIENT_SECRET: &str = "the-test-client-secret";

/// What an ID token or GitHub's answer is made to say, for the case a test plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Twist {
    None,
    WrongNonce,
    OtherKey,
    OtherIssuer,
    Expired,
    OtherAudience,
    /// The address only at UserInfo (OpenID Connect Core section 5.4), not in the ID token.
    ClaimsAtUserInfo,
    /// The same, UserInfo answering of another `sub` (section 5.3.2).
    UserInfoOfAnother,
    /// The ID token names a `kid` the provider never published.
    MadeUpKid,
    /// The ID token has a MAC under the client secret in place of a signature (section 3.1.3.7, step 8).
    Mac(Algorithm),
    /// The same, its MAC cut short.
    ShortMac,
    /// The address only at UserInfo, and the access token to ask with ending in this.
    AccessTokenWith(&'static str),
    /// The access token is of another type than `Bearer`.
    OtherTokenType,
    /// The ID token is signed `RS256` by this key.
    Rsa(Rsa),
}

/// The sign-in a test plays at a provider: who signs in there, and what was asked.
#[derive(Debug, Clone)]
pub struct Grant_ {
    pub tenant: String,
    pub sub: String,
    pub emails: Vec<(String, bool, bool)>,
    pub nonce: String,
    pub challenge: String,
    pub redirect_uri: String,
    pub twist: Twist,
    /// When the user authenticated, said in the ID token: asked for by `max_age` (OpenID Connect Core
    /// section 3.1.2.1).
    pub auth_time: Option<i64>,
}

impl Grant_ {
    fn token_type(&self) -> &'static str {
        if self.twist == Twist::OtherTokenType {
            "DPoP"
        } else {
            "Bearer"
        }
    }
}

pub struct Server {
    pub base: String,
    pub roots: String,
    pub codes: Mutex<HashMap<String, Grant_>>,
    pub tokens: Mutex<HashMap<String, Grant_>>,
    /// Every token the providers gave: secrets of the run.
    pub issued: Mutex<Vec<String>>,
    /// How often each tenant's discovery document and keys were asked for.
    pub hits: Mutex<HashMap<String, usize>>,
    /// What a test has it answer at a path, in place of what it would.
    pub played: Mutex<HashMap<String, Played>>,
    /// The last request each path had, with its body.
    pub asked: Mutex<HashMap<String, (Parts, String)>>,
    /// The tenants whose signing key was rotated.
    pub rotated: Mutex<std::collections::HashSet<String>>,
    /// The logout requests a back end of the host's got here: how it was to answer, the request's
    /// content type, and its body.
    pub logouts: Mutex<Vec<(String, String, String)>>,
}

/// The providers' server, started once for the run on a thread and a runtime of its own.
pub fn server() -> &'static Server {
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

pub async fn serve(ready: std::sync::mpsc::Sender<&'static Server>) {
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
        issued: Mutex::default(),
        hits: Mutex::default(),
        played: Mutex::default(),
        asked: Mutex::default(),
        rotated: Mutex::default(),
        logouts: Mutex::default(),
    }));
    let app = Router::new()
        .route("/{tenant}/.well-known/openid-configuration", get(discovery))
        .route("/{tenant}/jwks", get(jwks))
        .route("/{tenant}/token", post(token))
        .route("/{tenant}/userinfo", get(userinfo))
        .route("/logout/{answer}", post(logout))
        .route("/github/login/oauth/access_token", post(github_token))
        .route("/github/api/user", get(github_user))
        .route("/github/api/user/emails", get(github_emails))
        .layer(from_fn_with_state(server, played))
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

pub type Provided = State<&'static Server>;

/// An answer as a test has it: the status, the content type if there is one, or a redirect's location,
/// and the body.
pub type Played = (u16, String, String);

/// A good answer that is JSON.
pub fn good(body: &Value) -> Played {
    (200, "application/json".to_owned(), body.to_string())
}

/// What a test plays at a path, to be kept ten minutes, or else the providers' own answer.
pub async fn played(State(server): Provided, request: Request, next: Next) -> Response {
    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    let path = parts.uri.path().to_owned();
    let asked = (parts.clone(), String::from_utf8(body.to_vec()).unwrap());
    server.asked.lock().unwrap().insert(path.clone(), asked);
    let played = server.played.lock().unwrap().get(&path).cloned();
    let Some((status, said, text)) = played else {
        return next.run(Request::from_parts(parts, body.into())).await;
    };
    let mut answer = Response::builder()
        .status(status)
        .header("cache-control", "max-age=600");
    if !said.is_empty() {
        let redirect = (300..400).contains(&status);
        answer = answer.header(if redirect { "location" } else { "content-type" }, said);
    }
    answer.body(text.into()).unwrap()
}

/// A back end of the host's, told that a session ended: it answers with the status its path names.
pub async fn logout(State(server): Provided, Path(answer): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    let content_type = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let body = String::from_utf8(body.to_vec()).unwrap();
    let got = (answer.clone(), content_type.to_owned(), body);
    server.logouts.lock().unwrap().push(got);
    StatusCode::from_u16(answer.parse().unwrap()).unwrap().into_response()
}

impl Server {
    /// Has a path of a tenant's (`token`) answer this from now on: a tenant no other test uses.
    pub fn play(&self, tenant: &str, path: &str, answer: Played) {
        self.played.lock().unwrap().insert(format!("/{tenant}/{path}"), answer);
    }

    /// Has a tenant publish these keys and no other.
    pub fn publish(&self, tenant: &str, keys: Vec<Value>) {
        self.play(tenant, "jwks", good(&json!({ "keys": keys })));
    }

    /// The last request a path of a tenant's had, with its body.
    pub fn asked(&self, tenant: &str, path: &str) -> (Parts, String) {
        self.asked.lock().unwrap()[&format!("/{tenant}/{path}")].clone()
    }

    fn hit(&self, tenant: &str, what: &str) {
        *self.hits.lock().unwrap().entry(format!("{tenant} {what}")).or_default() += 1;
    }

    /// How often a tenant's discovery document (`discovery`) or keys (`jwks`) were asked for.
    pub fn hits(&self, tenant: &str, what: &str) -> usize {
        self.hits
            .lock()
            .unwrap()
            .get(&format!("{tenant} {what}"))
            .copied()
            .unwrap_or(0)
    }
}

pub fn issuer(tenant: &str) -> String {
    format!("{}/{tenant}", server().base)
}

pub async fn discovery(State(server): Provided, Path(tenant): Path<String>) -> Response {
    server.hit(&tenant, "discovery");
    // A tenant named `down-...` is down: slow to say so, as a server that is.
    if tenant.starts_with("down-") {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    cached(document(&tenant))
}

/// Where a tenant's discovery document is.
pub const DOCUMENT: &str = ".well-known/openid-configuration";

/// A tenant's discovery document.
pub fn document(tenant: &str) -> Value {
    let issuer = issuer(tenant);
    let mut authorize = format!("{issuer}/authorize");
    // A tenant named `plain-...` sends the browser to sign in over plain HTTP.
    if tenant.starts_with("plain-") {
        authorize = authorize.replacen("https://", "http://", 1);
    }
    json!({
        "issuer": issuer,
        "authorization_endpoint": authorize,
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        // OpenID Connect Discovery 1.0 section 3 lets a provider list MACs: what the crate takes is not the
        // provider's to say.
        "id_token_signing_alg_values_supported": ["RS256", "ES256", "HS256", "HS384", "HS512"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
        // RFC 9207 section 3: this provider says it sends `iss` with its answers.
        "authorization_response_iss_parameter_supported": true,
    })
}

/// The test's signing key, published: its public part; and, once the tenant's key is rotated, the new
/// one too, under its own `kid`.
pub async fn jwks(State(server): Provided, Path(tenant): Path<String>) -> Response {
    server.hit(&tenant, "jwks");
    let public = |jwks: &str, kid: &str| {
        let key: Value = serde_json::from_str::<Vec<Value>>(jwks).unwrap().remove(0);
        json!({"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid, "x": key["x"], "y": key["y"]})
    };
    let mut keys = vec![public(JWKS, "test-key")];
    if server.rotated.lock().unwrap().contains(&tenant) {
        keys.push(public(STRANGER_JWKS, ROTATED_KID));
    }
    for key in [RSA_1024, RSA_2048] {
        let published = Jwk::from_encoding_key(&key.signer(), Algorithm::RS256).unwrap();
        let mut published = serde_json::to_value(published).unwrap();
        published["kid"] = json!(key.kid);
        keys.push(published);
    }
    for (kid, crv, octets) in ODD_KEYS {
        let x = URL_SAFE_NO_PAD.encode(vec![7; octets]);
        keys.push(json!({"kty": "OKP", "crv": crv, "alg": "EdDSA", "use": "sig", "kid": kid, "x": x}));
    }
    cached(json!({"keys": keys}))
}

/// Keys every tenant publishes that no signature can be checked by, Ed25519's being of 32 octets (RFC 8032
/// section 5.1.5): the `kid`, the curve and the octets of each.
pub const ODD_KEYS: [(&str, &str, usize); 3] = [
    ("ed25519-short", "Ed25519", 31),
    ("ed25519-long", "Ed25519", 33),
    ("p256-as-eddsa", "P-256", 31),
];

/// An RSA key every tenant publishes: its `kid`, and the private key (RFC 8017's `RSAPrivateKey`, base64).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rsa {
    pub kid: &'static str,
    private: &'static str,
}

impl Rsa {
    pub fn signer(self) -> EncodingKey {
        EncodingKey::from_rsa_der(&STANDARD.decode(self.private).unwrap())
    }

    /// The signature of [`RSA_2048`] over a text in RSASSA-PSS with SHA-256 (RFC 8017 sections 8.1.1 and
    /// 9.1.1), its salt of this many bytes: no library here makes one that is not as long as the hash.
    pub fn salted(self, text: &str, salt: usize) -> Vec<u8> {
        use p256::elliptic_curve::bigint::modular::{FixedMontyForm, FixedMontyParams};
        use p256::elliptic_curve::bigint::{Odd, U2048};
        // Where the key's DER has the modulus and the private exponent.
        let private = STANDARD.decode(self.private).unwrap();
        let (n, d) = (
            U2048::from_be_slice(&private[12..268]),
            U2048::from_be_slice(&private[277..533]),
        );
        let hashed = Sha256::digest(text);
        let salt = vec![7; salt];
        let hash = Sha256::new()
            .chain_update([0; 8])
            .chain_update(hashed)
            .chain_update(&salt)
            .finalize();
        // PS || 0x01 || salt under the mask of MGF1 (appendix B.2.1), its top bit clear.
        let mut encoded = vec![0; 255 - hash.len()];
        let at = encoded.len() - salt.len();
        encoded[at - 1] = 1;
        encoded[at..].copy_from_slice(&salt);
        for (counter, block) in (0_u32..).zip(encoded.chunks_mut(hash.len())) {
            let mask = Sha256::new()
                .chain_update(hash)
                .chain_update(counter.to_be_bytes())
                .finalize();
            block.iter_mut().zip(mask).for_each(|(byte, mask)| *byte ^= mask);
        }
        encoded[0] &= 0x7f;
        encoded.extend_from_slice(&hash);
        encoded.push(0xbc);
        let params = FixedMontyParams::new_vartime(Odd::new(n).unwrap());
        let signed = FixedMontyForm::new(&U2048::from_be_slice(&encoded), &params).pow(&d);
        signed.retrieve().to_be_bytes().as_ref().to_vec()
    }
}

// Keys made for these tests alone.
pub const RSA_1024: Rsa = Rsa {
    kid: "rsa-1024",
    private: "MIICWwIBAAKBgQC4owZMQ3lY2Wv+7t57ZDxkUdpFtPi3WtkuGzPzYk3vte7MBULJr7ZcQSigZvQiUzQI0lASgMuLocLkUSvaZt+a8Z2P2\
        s5cm89A5mj1XwFrOJnWlEzROSOJmUmcbuSgyNO2Ax84TqN5msBTR0ock/AqCUk/xbq7pq/KTnu4zwfrNQIDAQABAoGAP5bN9XgLk+EVw7\
        Aq6Z5E+lwCa51/R06/m5R82ObTZqpm+tcZAHNGwBEk19F9ZVD4i807DJRVBdsJTy7xhn+FpLXvEY51ZMpR5tXhRbuF5rwhdfQjyEbZVYh\
        rdZVMFsVuheco2e2I8aIiY51/5uPAjMhfo5ewNQbBVSmQr0Ti9uUCQQDwRbxm84rrDsKJf5Zd6kTgzxXdsLOC39buRNh5euFyL6d0lz27\
        Q2QG4eXZnq2ERRD3qrJhm6YQ6AMGVl2GEZR7AkEAxLj/oozfx8p+136dBkoJ0UYYj8FTC9JL4N7We519IR1bChUMqWoNTvRmVF8EuP/OH\
        zDgLCx1so/xWbR+jVcoDwJAUq8c46zh3Hwq1Bh1DYKmC1sYYj8Bt4MCOuK0QDHaTWo6zTOSydOqI3gvmhEyEzeVXDWAx3hB0MWW7OJhst\
        Zv6wJAQdF/vjwR9z+Z9rGnCd6lsD4ao6ZUCcV/m6oS6uMDZZvzxMjMJraT41HEFwB/jQIRTcBFkKIDcw3T+2Z3XQTHIwJARC/GsNj0i+K\
        CxZtfiYUbRQhkqbp9cGFrAlDMgzWKV2Fo9RmR3DbE7TWbViNdVIBqadDhmUwky7/7p3EXIJP64A==",
};
pub const RSA_2048: Rsa = Rsa {
    kid: "rsa-2048",
    private: "MIIEowIBAAKCAQEAlb4FwTF1DeJtvjO3TVkivpg4xe9E40PN00KK20cFOnLtK0Xzg4J2bjG2fXyTaRgxRMZt2EzD2nb/qk0tHmhWN7rnZ\
        NEqzpZlWdBwmJGGclM1cD8b8pPMzDDLVUoo8Zil8TjmGIWo7C9ak6/a8hGNnluxnHi9IbOo96hZKNFfGZv8cg1c265hjl1pIXKEHIt9X9\
        SWWnDfmxPELv4LgZOwDuEb+9Ua4cwnqVrlQM9vkjl442XDgYvwxxernQlwMRGKvxh2LIRGwF77BFRunKq/Tv4GZ3iGghsAjYOF3rIwvzS\
        XZCd+Bl1YigY8Xb4ZjXtqncO1HkVqGad523dU+fO1NQIDAQABAoIBAA/by9a50uyJRDeeWQWlUMdwLiUSUdCi2+/JjpSqCRz3UnRgiGlv\
        XfUOKUZRdPguonsm67e6a4ydyTZjTYm4oZbt4bc86sRty6aPK3mRAfTmKJTubhqK+ifO7B3oiH0LvllVfhLvRuRaoIRfHbhA0SeKDP2mE\
        Nu6oAS4jNbEk8aNo9UN0CjA/F5vkRyFNdJj1UPmJM53w+sJc9E7c23G101x8mV4j7qc/lOjsQ6e8BJ3Kma2nqQ8NWjXeKeCuQIIZkN+qK\
        QUfi2J6ovhSoH7KoiacugqHxs13afnMfSx7P+10N6yxplhvYd03ubEyCjf1oCZieTp5PKSyT9sRcmIWdkCgYEAzCPU0Lvzu9zSkrGXuUY\
        BmmXdxoCxTzMDdUmGOnDQ2TG+gVklU6bbiW6K06z19mDgFyo4w1wzXGOTbqWD5AWqXFtIvL/znCO1n9akPmESyZG1Jflc99hTTeKsVlWM\
        vjzioLDEZipZTEbZXnz2PwtXVtvS8wMLshEKFRVEvhxQFR0CgYEAu8h1ApwwAaNYMdcudZ1fXQGtF6isB3lgSVasI60n+KXbGg2RVSlDs\
        15NqMxPLizQGxYhhqEA/oBFkFVw7czfraRs1/IY6gz1oNvxEiKLDzA5UhUy2ThtspVqq4iGDC3+GxX9dWivyAU7oBogwUPV2gAIU7ve44\
        xdHLImjrjAHPkCgYBfI0fYa+/gmr5sbWXni8/NdDIShAGehojTDYwICnHa90rwn2o8/SONfj4m/pG23FkzkpLXwU2SfjnEtFCuYVGPL1/\
        Lz62qFB5eOrta8wS9ejGxW/DO9TuFreFhbwdj1Z5NA3TUpGHvoYlGdviQUynGKja62K2HtFc9kibybuGHpQKBgFs+F7zg72KcX+o3yFdV\
        1FR40AZC6vPmwiZgetwK8vUagc+y7/8VQdQR6mIug/rHw4alxjyIVtdStHphSbICbl0NG+YBuKFhEqjKteQ97JvArtl3e3GYvZScjWwzt\
        g6M+n9mu/UknOTvxf0RNQEzWOHISkOFcdPXDBc5aQrIMnDhAoGBALv+ta53eK2k0LYCKfwF+pHPYwjJoHQTBgiTDtombmTD+KaraDDxO/\
        AELAXMW99jmH+ajQOKWX5bgMb0lck1+JZXvDM6IlTFndnDWvpkQO8aNq2lo2uGwHMQtGSccTKNkYDLS7OKahMzTguhiNBVU8nHx1Pzdob\
        tSLc9w5g49A7Z",
};

/// The `kid` of a tenant's key once rotated.
pub const ROTATED_KID: &str = "rotated-key";

/// A JSON answer its server says may be kept ten minutes (RFC 9111 section 5.2.2.1).
pub fn cached(body: Value) -> Response {
    let mut answer = json(body);
    let age = axum::http::HeaderValue::from_static("public, max-age=600");
    answer.headers_mut().insert("cache-control", age);
    answer
}

pub fn signing_key(jwks: &str) -> EncodingKey {
    let key: Value = serde_json::from_str::<Vec<Value>>(jwks).unwrap().remove(0);
    let private = URL_SAFE_NO_PAD.decode(key["d"].as_str().unwrap()).unwrap();
    let der = p256::SecretKey::from_slice(&private).unwrap().to_pkcs8_der().unwrap();
    EncodingKey::from_ec_der(der.as_bytes())
}

/// The code of a grant, if the token request fits it: the client's credentials, the redirection URI,
/// and the PKCE verifier of its challenge.
pub fn redeemed(server: &Server, form: &HashMap<String, String>, client_ok: bool) -> Option<Grant_> {
    let grant = server.codes.lock().unwrap().remove(form.get("code")?)?;
    let verifier = form.get("code_verifier")?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let fits = client_ok
        && form.get("grant_type").map(String::as_str) == Some("authorization_code")
        && form.get("redirect_uri") == Some(&grant.redirect_uri)
        && challenge == grant.challenge;
    fits.then_some(grant)
}

pub fn bad_grant() -> Response {
    json_answer(StatusCode::BAD_REQUEST, &json!({"error": "invalid_grant"}))
}

pub async fn token(State(server): Provided, Path(tenant): Path<String>, headers: HeaderMap, body: Bytes) -> Response {
    let form = form_of(&body);
    let basic = format!("Basic {}", STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}")));
    let client_ok = headers
        .get("authorization")
        .is_some_and(|value| value == basic.as_str());
    let Some(grant) = redeemed(server, &form, client_ok).filter(|grant| grant.tenant == tenant) else {
        return bad_grant();
    };
    let now = Timestamp::now().as_second();
    let (email, verified) = grant
        .emails
        .first()
        .map_or((None, false), |(email, _, verified)| (Some(email.clone()), *verified));
    let mut claims = json!({"iss": issuer(&tenant), "sub": grant.sub, "aud": CLIENT_ID, "iat": now,
        "exp": now + 3600, "nonce": grant.nonce, "email": email, "email_verified": verified});
    if let Some(at) = grant.auth_time {
        claims["auth_time"] = json!(at);
    }
    let mut key = signing_key(JWKS);
    let mut kid = "test-key".to_owned();
    let mut algorithm = Algorithm::ES256;
    let client_secret = || EncodingKey::from_secret(CLIENT_SECRET.as_bytes()).unwrap();
    if server.rotated.lock().unwrap().contains(&tenant) {
        (key, kid) = (signing_key(STRANGER_JWKS), ROTATED_KID.to_owned());
    }
    match grant.twist {
        Twist::None | Twist::OtherTokenType => {}
        Twist::WrongNonce => claims["nonce"] = json!("another-sign-in-s-nonce"),
        Twist::OtherKey => key = signing_key(STRANGER_JWKS),
        Twist::OtherIssuer => claims["iss"] = json!(issuer("other")),
        Twist::Expired => claims["exp"] = json!(now - 600),
        Twist::OtherAudience => claims["aud"] = json!("someone-else"),
        Twist::MadeUpKid => kid = format!("made-up-{}", Uuid::new_v4()),
        Twist::Mac(mac) => (algorithm, key) = (mac, client_secret()),
        Twist::Rsa(rsa) => {
            (algorithm, key) = (Algorithm::RS256, rsa.signer());
            rsa.kid.clone_into(&mut kid);
        }
        Twist::ShortMac => (algorithm, key) = (Algorithm::HS256, client_secret()),
        Twist::ClaimsAtUserInfo | Twist::UserInfoOfAnother | Twist::AccessTokenWith(_) => {
            let claims = claims.as_object_mut().unwrap();
            claims.remove("email");
            claims.remove("email_verified");
        }
    }
    let mut header = Header::new(algorithm);
    header.kid = Some(kid);
    let mut id_token = jsonwebtoken::encode(&header, &claims, &key).unwrap();
    if grant.twist == Twist::ShortMac {
        // 40 characters are left of its 43: base64url still, of 30 bytes.
        id_token.truncate(id_token.len() - 3);
    }
    let mut access = Uuid::new_v4().to_string();
    // Without what a twist adds: a log that had the token might write that another way.
    server.issued.lock().unwrap().extend([access.clone(), id_token.clone()]);
    if let Twist::AccessTokenWith(end) = grant.twist {
        access.push_str(end);
    }
    let kind = grant.token_type();
    server.tokens.lock().unwrap().insert(access.clone(), grant);
    json(json!({"access_token": access, "token_type": kind, "expires_in": 3600, "id_token": id_token}))
}

/// UserInfo (OpenID Connect Core section 5.3), for the access token the token endpoint gave.
pub async fn userinfo(State(server): Provided, headers: HeaderMap) -> Response {
    let bearer = headers.get("authorization").and_then(|value| value.to_str().ok());
    let bearer = bearer
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    let Some(grant) = server.tokens.lock().unwrap().get(bearer).cloned() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let sub = match grant.twist {
        Twist::UserInfoOfAnother => "someone-else".to_owned(),
        _ => grant.sub.clone(),
    };
    let (email, verified) = grant
        .emails
        .first()
        .cloned()
        .map_or((None, false), |(e, _, v)| (Some(e), v));
    json(json!({"sub": sub, "email": email, "email_verified": verified}))
}

pub fn json(body: Value) -> Response {
    json_answer(StatusCode::OK, &body)
}

pub fn form_of(body: &Bytes) -> HashMap<String, String> {
    url::form_urlencoded::parse(body).into_owned().collect()
}

pub async fn github_token(State(server): Provided, body: Bytes) -> Response {
    let form = form_of(&body);
    // GitHub takes the client's credentials in the body.
    let client_ok = form.get("client_id").map(String::as_str) == Some(CLIENT_ID)
        && form.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET);
    let Some(grant) = redeemed(server, &form, client_ok) else {
        return bad_grant();
    };
    let access = Uuid::new_v4().to_string();
    server.issued.lock().unwrap().push(access.clone());
    let kind = grant.token_type().to_ascii_lowercase();
    server.tokens.lock().unwrap().insert(access.clone(), grant);
    json(json!({"access_token": access, "token_type": kind, "scope": "user:email"}))
}

pub fn github_grant(server: &Server, headers: &HeaderMap) -> Option<Grant_> {
    let bearer = headers.get("authorization")?.to_str().ok()?.strip_prefix("Bearer ")?;
    let known = headers.get("user-agent").is_some() && headers.get("x-github-api-version").is_some();
    known.then(|| server.tokens.lock().unwrap().get(bearer).cloned())?
}

pub async fn github_user(State(server): Provided, headers: HeaderMap) -> Response {
    match github_grant(server, &headers) {
        Some(grant) => json(json!({"id": grant.sub.parse::<u64>().unwrap(), "login": "someone"})),
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

pub async fn github_emails(State(server): Provided, headers: HeaderMap) -> Response {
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

pub fn settings() -> OidcSettings {
    let server = server();
    let secret = || Secret::new(CLIENT_SECRET.to_owned());
    let github = Provider {
        name: "github".to_owned(),
        protocol: Protocol::GitHub {
            authorization: format!("{}/github/login/oauth/authorize", server.base),
            token: format!("{}/github/login/oauth/access_token", server.base),
            api: format!("{}/github/api", server.base),
        },
        ..Provider::github(CLIENT_ID, secret())
    };
    let mut settings = OidcSettings::new(vec![
        // As `Provider::google` is: a sign-in asks for the account to be picked.
        Provider {
            sign_in_parameters: vec![("prompt".to_owned(), "select_account".to_owned())],
            ..Provider::openid_connect("good", &issuer("good"), CLIENT_ID, secret())
        },
        Provider::openid_connect("other", &issuer("other"), CLIENT_ID, secret()),
        github,
    ]);
    settings.roots = Some(server.roots.clone());
    settings
}

/// The method with one provider, the tenant of that name, alone: what it keeps is the test's own.
pub fn at_tenant(store: &Arc<TestStore>, tenant: &str) -> Vec<Arc<dyn SignInMethod>> {
    let secret = Secret::new(CLIENT_SECRET.to_owned());
    at_provider_of(
        store,
        Provider::openid_connect(tenant, &issuer(tenant), CLIENT_ID, secret),
    )
}

/// The same, with a provider as the test sets it.
pub fn at_provider_of(store: &Arc<TestStore>, provider: Provider) -> Vec<Arc<dyn SignInMethod>> {
    let mut settings = OidcSettings::new(vec![provider]);
    settings.roots = Some(server().roots.clone());
    vec![Arc::new(Oidc::new(store.clone(), settings).unwrap())]
}

pub fn oidc(store: &Arc<TestStore>) -> Vec<Arc<dyn SignInMethod>> {
    vec![Arc::new(Oidc::new(store.clone(), settings()).unwrap())]
}

pub const PROVIDERS: Methods = Methods {
    others: oidc,
    ..Methods::BOTH
};

/// A host that renders its pages on the server, as a test plays it: a session is kept in a cookie of
/// its own and the browser sent to the page it asked for, a ticket is taken to the page of the second
/// step, a proof made again is said in a cookie, and a refusal is a page that says it. Who is signed
/// in is who its cookie names. A link's answer is the trait's own.
pub struct Host;

#[async_trait::async_trait]
impl aeacus::methods::oidc::Landing for Host {
    async fn signed_in(&self, headers: &HeaderMap) -> Option<Secret<String>> {
        let cookies = headers.get_all("cookie").iter().filter_map(|value| value.to_str().ok());
        let mut pairs = cookies.flat_map(|value| value.split("; "));
        let token = pairs.find_map(|pair| pair.strip_prefix("host_session="))?;
        Some(Secret::new(token.to_owned()))
    }

    async fn landed(
        &self,
        outcome: Result<aeacus::core::model::SignedIn, aeacus::AuthError>,
        redirect_to: &str,
    ) -> Response {
        let see_other = |to: &str, cookie: String| {
            let headers = [("location", to.to_owned()), ("set-cookie", cookie)];
            (StatusCode::SEE_OTHER, headers).into_response()
        };
        match outcome.map(|signed_in| signed_in.to_json()) {
            Ok(session) if session["access_token"].is_string() => {
                let token = session["access_token"].as_str().unwrap();
                see_other(redirect_to, format!("host_session={token}; Path=/; HttpOnly"))
            }
            Ok(proved) if proved["auth_time"].is_number() => {
                see_other(redirect_to, "host_proved=again; Path=/; HttpOnly".to_owned())
            }
            Ok(asked) => {
                let ticket = asked["ticket"].as_str().unwrap();
                see_other(
                    &format!("{SITE}/second-step"),
                    format!("host_ticket={ticket}; Path=/; HttpOnly"),
                )
            }
            Err(error) => {
                let status = StatusCode::from_u16(error.status).unwrap();
                let code = error.code.unwrap_or_default();
                (status, format!("{code}: {} (from {redirect_to})", error.message)).into_response()
            }
        }
    }
}

/// The providers, with the routes that hold the verifier for a browser, answered by [`Host`].
pub fn hosted(store: &Arc<TestStore>) -> Vec<Arc<dyn SignInMethod>> {
    let method = Oidc::new(store.clone(), settings()).unwrap();
    vec![Arc::new(method.landing(Arc::new(Host)))]
}

pub const HOSTED: Methods = Methods {
    others: hosted,
    ..Methods::BOTH
};

/// The same, of a host that takes the weaker proof again from GitHub, which has no ID token.
pub fn weak(store: &Arc<TestStore>) -> Vec<Arc<dyn SignInMethod>> {
    let mut settings = settings();
    settings.providers[2].weak_proof_again = true;
    let method = Oidc::new(store.clone(), settings).unwrap();
    vec![Arc::new(method.landing(Arc::new(Host)))]
}

pub const WEAK: Methods = Methods {
    others: weak,
    ..Methods::BOTH
};

/// The same, for the provider with an ID token, which asks for the account to be picked as Google's does.
pub fn weak_id_token(store: &Arc<TestStore>) -> Vec<Arc<dyn SignInMethod>> {
    let mut settings = settings();
    settings.providers[0].weak_proof_again = true;
    settings.providers[0].again_parameters = vec![("prompt".to_owned(), "select_account".to_owned())];
    let method = Oidc::new(store.clone(), settings).unwrap();
    vec![Arc::new(method.landing(Arc::new(Host)))]
}

pub const WEAK_ID_TOKEN: Methods = Methods {
    others: weak_id_token,
    ..Methods::BOTH
};

/// The same, the provider with an ID token being `Provider::gitlab` at the fake provider's issuer;
/// `strict`: the host turned its weaker proof again off.
fn gitlab_preset(store: &Arc<TestStore>, strict: bool) -> Vec<Arc<dyn SignInMethod>> {
    let mut settings = settings();
    let good = &settings.providers[0];
    settings.providers[0] = Provider {
        name: good.name.clone(),
        protocol: good.protocol.clone(),
        ..Provider::gitlab(CLIENT_ID, Secret::new(CLIENT_SECRET.to_owned()))
    };
    if strict {
        settings.providers[0].weak_proof_again = false;
    }
    let method = Oidc::new(store.clone(), settings).unwrap();
    vec![Arc::new(method.landing(Arc::new(Host)))]
}

pub const GITLAB: Methods = Methods {
    others: |store| gitlab_preset(store, false),
    ..Methods::BOTH
};

pub const GITLAB_STRICT: Methods = Methods {
    others: |store| gitlab_preset(store, true),
    ..Methods::BOTH
};

/// A host that keeps its sessions in the crate's cookies: all it writes of a landing is where the
/// browser goes. Who is signed in is the trait's own to say, from the cookies the routes take.
pub struct CookieHost(pub aeacus::cookies::SessionCookies);

#[async_trait::async_trait]
impl aeacus::methods::oidc::Landing for CookieHost {
    async fn landed(
        &self,
        outcome: Result<aeacus::core::model::SignedIn, aeacus::AuthError>,
        redirect_to: &str,
    ) -> Response {
        use aeacus::core::model::SignedIn;
        let mut response = aeacus::http::see_other(redirect_to);
        match outcome {
            Ok(SignedIn::Session(session)) => self.0.set(response.headers_mut(), &session),
            Ok(SignedIn::Step { .. }) => {}
            Ok(SignedIn::SecondStep { .. }) => return StatusCode::NOT_IMPLEMENTED.into_response(),
            Err(error) => return aeacus::http::refuse(error),
        }
        response
    }
}

pub fn cookie_hosted(store: &Arc<TestStore>) -> Vec<Arc<dyn SignInMethod>> {
    let config = aeacus::AuthConfig::new(ISSUER, SITE, super::AUDIENCE);
    let host = CookieHost(aeacus::cookies::SessionCookies::new(&config));
    let method = Oidc::new(store.clone(), settings()).unwrap();
    vec![Arc::new(method.landing(Arc::new(host)))]
}

pub const COOKIE_HOSTED: Methods = Methods {
    others: cookie_hosted,
    ..Methods::BOTH
};

/// A sign-in started by the app: where the provider was asked, with what, the browser's cookie, and the
/// app's verifier.
pub struct Started {
    pub asked: HashMap<String, String>,
    pub cookie: String,
    pub verifier: String,
}

pub async fn start(h: &Harness, provider: &str) -> Started {
    start_for(h, provider, "").await
}

/// The same, with what else the app asks for in the query (`&intent=again`).
pub async fn start_for(h: &Harness, provider: &str, more: &str) -> Started {
    let (verifier, challenge) = pkce();
    let uri = format!(
        "/oidc/{provider}/authorize?code_challenge={challenge}&code_challenge_method=S256&redirect_to={LANDING}{more}"
    );
    let started = h.send("GET", &uri, &[], None).await;
    sent_to(&started, provider, verifier)
}

/// The browser sent to the provider, with its cookie: what it was asked.
pub fn sent_to(started: &Answer, provider: &str, verifier: String) -> Started {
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
pub fn at_provider(started: &Started, tenant: &str, sub: &str, emails: &[(&str, bool, bool)], twist: Twist) -> String {
    let code = Uuid::new_v4().to_string();
    let grant = Grant_ {
        tenant: tenant.to_owned(),
        sub: sub.to_owned(),
        emails: emails.iter().map(|(e, p, v)| ((*e).to_owned(), *p, *v)).collect(),
        nonce: started.asked.get("nonce").cloned().unwrap_or_default(),
        challenge: started.asked["code_challenge"].clone(),
        redirect_uri: started.asked["redirect_uri"].clone(),
        twist,
        // Asked to authenticate the user, the provider does, and says when: a second after what the
        // test did so far, as a sign-in at the provider comes after the session it proves again.
        auth_time: started
            .asked
            .contains_key("max_age")
            .then(|| Timestamp::now().as_second() + 1),
    };
    server().codes.lock().unwrap().insert(code.clone(), grant);
    code
}

/// What the provider says of when the user of a code authenticated: a time, or nothing.
pub fn authenticated_at(code: &str, at: Option<i64>) {
    server().codes.lock().unwrap().get_mut(code).unwrap().auth_time = at;
}

/// The browser back at the callback, with its cookie.
pub async fn callback(h: &Harness, provider: &str, query: &str, cookie: &str) -> Answer {
    let uri = format!("/oidc/{provider}/callback?{query}");
    h.send("GET", &uri, &[("cookie", cookie)], None).await
}

/// The provider's answer as it sends it: the code, the state, and its issuer (RFC 9207).
pub fn answer(started: &Started, code: &str, tenant: &str) -> String {
    let state = &started.asked["state"];
    format!("code={code}&state={state}&iss={}", issuer(tenant))
}

pub async fn trade(h: &Harness, code: &str, verifier: &str) -> Answer {
    let body = json!({"code": code, "code_verifier": verifier});
    h.call("POST", "/oidc/session", body).await
}

/// A code traded with the token of a user signed in.
pub async fn trade_as(h: &Harness, token: &str, code: &str, verifier: &str) -> Answer {
    let body = json!({"code": code, "code_verifier": verifier});
    h.as_user(token, "POST", "/oidc/session", body).await
}

/// A whole sign-in at an OpenID Connect provider: the session's answer.
pub async fn sign_in(h: &Harness, sub: &str, email: &str, verified: bool) -> Answer {
    sign_in_with(h, sub, email, verified, Twist::None).await
}

/// The same, with what the provider is made to say.
pub async fn sign_in_with(h: &Harness, sub: &str, email: &str, verified: bool, twist: Twist) -> Answer {
    sign_in_at(h, "good", sub, email, verified, twist).await
}

/// The same, at a provider of the tenant's name.
pub async fn sign_in_at(h: &Harness, tenant: &str, sub: &str, email: &str, verified: bool, twist: Twist) -> Answer {
    let started = start(h, tenant).await;
    let code = at_provider(&started, tenant, sub, &[(email, true, verified)], twist);
    let landed = callback(h, tenant, &answer(&started, &code, tenant), &started.cookie).await;
    let (page, query, _) = landed.landing();
    assert_eq!(page, LANDING, "{query:?}");
    trade(h, &query["code"], &started.verifier).await
}

/// The one refusal of the callback.
pub fn refused_landing() -> String {
    format!(
        "{SITE}?error=access_denied&error_code=provider_invalid&error_description=The+provider%27s+answer+is+wrong%2C+used+or+has+run+out"
    )
}

pub fn seen(answer: &Answer) -> (StatusCode, Vec<(String, String)>, String) {
    let mut headers: Vec<(String, String)> = answer
        .headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect();
    headers.sort();
    (answer.status, headers, answer.text.clone())
}

pub fn account(sub: &str) -> String {
    format!("{} {sub}", issuer("good"))
}

// --- a user signed in linking an account ---------------------------------------------------------------

/// A session for the user, proved again in it: its access token, fresh for a change to its ways in.
pub async fn proved(h: &Harness, user: &User) -> String {
    let session = h.sign_in(user).await;
    let token = session["access_token"].as_str().unwrap().to_owned();
    // An admin's link holds the address to its interval.
    h.advance(61);
    let link = h.generate(user).await;
    let again = json!({"token": link["token"]});
    h.as_user(&token, "POST", "/magic-link/verify", again).await.ok();
    token
}

/// `POST /oidc/{provider}/link` with the user's token, as the app asks: the answer, and the verifier.
pub async fn ask_link(h: &Harness, token: &str, provider: &str) -> (Answer, String) {
    let (verifier, challenge) = pkce();
    let body = json!({"code_challenge": challenge, "code_challenge_method": "S256", "redirect_to": LANDING});
    let asked = h.as_user(token, "POST", &format!("/oidc/{provider}/link"), body).await;
    (asked, verifier)
}

/// The browser sent with a link's start, as the app sends it: a navigation to the URL answered.
pub async fn open_link(h: &Harness, url: &str) -> Answer {
    let path = url.strip_prefix(ISSUER).expect("the start is at the issuer");
    h.send("GET", path, &[], None).await
}

/// A link started and its browser sent to the provider.
pub async fn link_started(h: &Harness, token: &str, provider: &str) -> Started {
    let (asked, verifier) = ask_link(h, token, provider).await;
    assert!(asked.not_stored());
    let url = asked.ok()["url"].as_str().unwrap().to_owned();
    assert_eq!(asked.body["expires_in"], 600);
    sent_to(&open_link(h, &url).await, provider, verifier)
}

/// A link's code posted with the user's token.
pub async fn finish_link(h: &Harness, token: &str, code: &str, verifier: &str) -> Answer {
    let body = json!({"code": code, "code_verifier": verifier});
    h.as_user(token, "POST", "/oidc/link", body).await
}

/// A link at the provider `good` of the account `sub`, whose address there is not verified, to its
/// callback: the code it landed with, and the verifier.
pub async fn link_answered(h: &Harness, token: &str, sub: &str, email: &str) -> (String, String) {
    let started = link_started(h, token, "good").await;
    let code = at_provider(&started, "good", sub, &[(email, true, false)], Twist::None);
    let landed = callback(h, "good", &answer(&started, &code, "good"), &started.cookie).await;
    let (page, query, _) = landed.landing();
    assert_eq!(page, LANDING, "{query:?}");
    (query["code"].clone(), started.verifier)
}

/// A whole link of the account `sub`: the finish's answer.
pub async fn link(h: &Harness, token: &str, sub: &str, email: &str) -> Answer {
    let (code, verifier) = link_answered(h, token, sub, email).await;
    finish_link(h, token, &code, &verifier).await
}
