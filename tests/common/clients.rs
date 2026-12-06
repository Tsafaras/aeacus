//! Clients of a user's, as the tests make and use them: a server with them, a client's keys, and its
//! assertions and tokens signed as a client or a CI platform signs them.

use std::sync::Arc;

use aeacus::core::ports::Clock;
use aeacus::methods::clients::JWT_BEARER;
use aeacus::{ClientSettings, Clients, SignInMethod};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p256::pkcs8::EncodePrivateKey;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{Answer, Harness, ISSUER, Methods, TestStore};

/// The issuer CI jobs' tokens come from: a tenant of the test's provider.
#[cfg(feature = "oidc")]
pub fn ci() -> String {
    crate::common::provider::issuer("ci")
}

/// Two scopes; a client's key; and, with the test's provider, a CI issuer, trusted by its root.
pub fn settings() -> ClientSettings {
    #[allow(unused_mut)]
    let mut settings = ClientSettings::new(&["deploy", "read"]);
    #[cfg(feature = "oidc")]
    {
        settings.issuers = vec![ci()];
        settings.roots = Some(crate::common::provider::server().roots.clone());
    }
    settings
}

pub fn clients(store: &Arc<TestStore>) -> Vec<Arc<dyn SignInMethod>> {
    vec![Arc::new(Clients::new(store.clone(), settings()).unwrap())]
}

pub const CLIENTS: Methods = Methods {
    others: clients,
    ..Methods::BOTH
};

/// The private key of a JWKS of the tests', to sign with.
pub fn signer(jwks: &str) -> EncodingKey {
    let key: Value = serde_json::from_str::<Vec<Value>>(jwks).unwrap().remove(0);
    let private = URL_SAFE_NO_PAD.decode(key["d"].as_str().unwrap()).unwrap();
    let der = p256::SecretKey::from_slice(&private).unwrap().to_pkcs8_der().unwrap();
    EncodingKey::from_ec_der(der.as_bytes())
}

/// The public half of a JWKS of the tests', as a client is made with it.
pub fn public(jwks: &str) -> Value {
    let key: Value = serde_json::from_str::<Vec<Value>>(jwks).unwrap().remove(0);
    json!({"kty": "EC", "crv": "P-256", "x": key["x"], "y": key["y"]})
}

/// A JWT of these claims, signed with the key of a JWKS, typed `typ` if given.
pub fn signed(jwks: &str, claims: &Value, typ: Option<&str>) -> String {
    let mut header = Header::new(Algorithm::ES256);
    header.typ = typ.map(str::to_owned);
    header.kid = Some("test-key".to_owned());
    jsonwebtoken::encode(&header, claims, &signer(jwks)).unwrap()
}

/// What a client's assertion says, as RFC 7523 and RFC 10070 ask: the client issued it about itself,
/// for this server, for a minute, once.
pub fn claims(h: &Harness, id: &str) -> Value {
    let now = h.clock.now().timestamp();
    json!({"iss": id, "sub": id, "aud": ISSUER, "iat": now, "exp": now + 60, "jti": Uuid::new_v4()})
}

/// A form of these pairs, encoded.
pub fn form(pairs: &[(&str, &str)]) -> String {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.extend_pairs(pairs);
    form.finish()
}

pub async fn token(h: &Harness, form: &str) -> Answer {
    let form_type = ("content-type", "application/x-www-form-urlencoded");
    h.send("POST", "/clients/token", &[form_type], Some(form)).await
}

/// The client credentials grant with an assertion.
pub async fn by_key(h: &Harness, assertion: &str) -> Answer {
    let pairs = [
        ("grant_type", "client_credentials"),
        ("client_assertion_type", JWT_BEARER),
        ("client_assertion", assertion),
    ];
    token(h, &form(&pairs)).await
}
