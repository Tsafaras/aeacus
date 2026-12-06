//! Signing keys from JWKs: private ES256 keys, the one whose
//! `key_ops` has `sign` signing, all of them published and accepted. A shared secret (HS256) is only
//! ever verified, for the admin key; it signs nothing.
//!
//! Two kinds of token, told apart as RFC 8725 section 3.12 asks, by their keys: an access token
//! (RFC 9068), ES256 under a published key's `kid`, typed `at+jwt`, its `iss` and `aud` ours; and an
//! admin key, HS256 under the shared secret, which is nobody's access token.

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use p256::pkcs8::EncodePrivateKey;
use serde_json::Value;

use crate::core::error::AuthError;
use crate::core::model::Json;
use crate::core::ports::{Keys, VerifiedToken};
use crate::core::secret::Secret;

pub struct JwkKeys {
    signing_kid: String,
    signing: EncodingKey,
    verifying: HashMap<String, DecodingKey>,
    shared: Option<DecodingKey>,
    public: Vec<Value>,
}

impl std::fmt::Debug for JwkKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwkKeys")
            .field("signing_kid", &self.signing_kid)
            .finish_non_exhaustive()
    }
}

/// An access token's `typ` (RFC 9068 section 2.1).
pub const ACCESS_TOKEN_TYPE: &str = "at+jwt";
/// A logout token's `typ` (OpenID Connect Back-Channel Logout 1.0 section 2.4).
pub const LOGOUT_TOKEN_TYPE: &str = "logout+jwt";

/// The shortest shared secret taken: HS256's own key size (RFC 7518 section 3.2, RFC 8725 section 3.5).
const SHARED_SECRET_BYTES: usize = 32;

impl JwkKeys {
    /// `jwks` is a JSON list of private EC P-256 JWKs. `shared_secret`, if any, verifies HS256 tokens.
    /// The error names what is wrong and holds no key material.
    pub fn from_json(jwks: &Secret<String>, shared_secret: Option<&Secret<String>>) -> Result<Self, String> {
        let keys: Vec<Json> =
            serde_json::from_str(jwks.expose()).map_err(|_| "the signing keys are not a JSON list of JWKs")?;
        let mut signing = None;
        let mut verifying = HashMap::new();
        let mut public = Vec::new();
        for key in keys {
            let field = |name: &str| key.get(name).and_then(Value::as_str).unwrap_or_default().to_owned();
            let kid = field("kid");
            if kid.is_empty() {
                return Err("a signing key has no kid".to_owned());
            }
            if field("kty") != "EC" || field("crv") != "P-256" {
                // No `oct` key: a shared secret would let whoever verifies tokens sign them too.
                return Err(format!(
                    "signing key {kid} is not an EC P-256 key: user tokens are signed with ES256 only"
                ));
            }
            let decode = |name: &str| {
                URL_SAFE_NO_PAD
                    .decode(field(name))
                    .map_err(|_| format!("signing key {kid} has no valid {name}"))
            };
            let secret = p256::SecretKey::from_slice(&decode("d")?)
                .map_err(|_| format!("signing key {kid} has no valid private part (d)"))?;
            let point = secret.public_key().to_sec1_bytes();
            if point[1..] != [decode("x")?, decode("y")?].concat() {
                return Err(format!("signing key {kid}: x and y are not the public half of d"));
            }
            let der = secret
                .to_pkcs8_der()
                .map_err(|_| format!("signing key {kid} cannot be encoded"))?;
            let signs = key
                .get("key_ops")
                .and_then(Value::as_array)
                .is_some_and(|ops| ops.iter().any(|op| op == "sign"));
            if signs && signing.is_none() {
                signing = Some((kid.clone(), EncodingKey::from_ec_der(der.as_bytes())));
            }
            let decoding = DecodingKey::from_ec_components(&field("x"), &field("y"))
                .map_err(|_| format!("signing key {kid} has no valid public part"))?;
            if verifying.insert(kid.clone(), decoding).is_some() {
                return Err(format!("two signing keys are named {kid}"));
            }
            public.push(public_jwk(key));
        }
        let (signing_kid, signing) = signing.ok_or("no signing key: one key's key_ops must include \"sign\"")?;
        let shared = match shared_secret {
            Some(secret) if secret.expose().len() < SHARED_SECRET_BYTES => {
                return Err(format!("the shared secret is shorter than {SHARED_SECRET_BYTES} bytes"));
            }
            Some(secret) => Some(
                DecodingKey::from_secret(secret.expose().as_bytes()).map_err(|_| "the shared secret is not usable")?,
            ),
            None => None,
        };
        Ok(Self {
            signing_kid,
            signing,
            verifying,
            shared,
            public,
        })
    }
}

/// The public half, as published: no `d`, for verifying signatures.
fn public_jwk(mut key: Json) -> Value {
    key.remove("d");
    key.insert("use".to_owned(), "sig".into());
    key.insert("key_ops".to_owned(), serde_json::json!(["verify"]));
    Value::Object(key)
}

impl JwkKeys {
    /// A token of these claims and this type, signed with the signing key.
    fn signed(&self, claims: &Json, typ: &str) -> Result<Secret<String>, AuthError> {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.signing_kid.clone());
        header.typ = Some(typ.to_owned());
        jsonwebtoken::encode(&header, claims, &self.signing)
            .map(Secret::new)
            .map_err(|error| {
                tracing::error!(kind = ?error.kind(), "signing a token failed");
                AuthError::internal("error generating jwt token")
            })
    }
}

impl Keys for JwkKeys {
    fn sign(&self, claims: &Json) -> Result<Secret<String>, AuthError> {
        // RFC 9068 section 2.1: "the typ value used SHOULD be at+jwt".
        self.signed(claims, ACCESS_TOKEN_TYPE)
    }

    fn sign_logout(&self, claims: &Json) -> Result<Secret<String>, AuthError> {
        self.signed(claims, LOGOUT_TOKEN_TYPE)
    }

    fn verify(&self, token: &Secret<String>, issuer: &str, audience: &str) -> Result<VerifiedToken, String> {
        let token = token.expose();
        if token.split('.').count() != 3 {
            return Err("token is malformed: token contains an invalid number of segments".to_owned());
        }
        let header = jsonwebtoken::decode_header(token).map_err(|_| "token is malformed".to_owned())?;
        // The algorithm is the key's, never the token's to choose (RFC 8725 section 3.1): a key found by
        // its `kid` is ES256's, the shared secret HS256's, and `none` neither.
        let (key, algorithm, symmetric) = match (
            header.alg,
            header.kid.as_deref().and_then(|kid| self.verifying.get(kid)),
        ) {
            (Algorithm::ES256, Some(key)) => (key, Algorithm::ES256, false),
            (Algorithm::HS256, None) => (
                self.shared.as_ref().ok_or("token is unverifiable")?,
                Algorithm::HS256,
                true,
            ),
            _ => return Err("token is unverifiable".to_owned()),
        };
        let mut validation = Validation::new(algorithm);
        // `exp` the service checks against its own clock, which tests move.
        validation.validate_exp = false;
        if symmetric {
            // An admin key: the host's, with no `iss` or `aud` of ours.
            validation.required_spec_claims.clear();
            validation.validate_aud = false;
        } else {
            // RFC 9068 section 4: `typ` is `at+jwt`, case aside (RFC 7515 section 4.1.9), with or
            // without its `application/`.
            let typ = header.typ.as_deref().unwrap_or_default().to_ascii_lowercase();
            if typ != ACCESS_TOKEN_TYPE && typ != format!("application/{ACCESS_TOKEN_TYPE}") {
                return Err("token is not an access token: typ is not at+jwt".to_owned());
            }
            // Section 4 and RFC 8725 sections 3.8 and 3.9: `iss` exactly ours, ours among the `aud`.
            validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
            validation.set_issuer(&[issuer]);
            validation.set_audience(&[audience]);
        }
        match jsonwebtoken::decode::<Json>(token, key, &validation) {
            Ok(data) => Ok(VerifiedToken {
                claims: data.claims,
                symmetric,
            }),
            Err(error) => Err(match error.kind() {
                ErrorKind::InvalidSignature => "token signature is invalid".to_owned(),
                ErrorKind::InvalidIssuer => "token has invalid claims: iss is not this server".to_owned(),
                ErrorKind::InvalidAudience => "token has invalid claims: aud is not this server's".to_owned(),
                ErrorKind::MissingRequiredClaim(claim) => format!("missing {claim} claim"),
                _ => "token is malformed".to_owned(),
            }),
        }
    }

    fn jwks(&self) -> Value {
        serde_json::json!({ "keys": self.public })
    }
}

#[cfg(test)]
#[path = "tests/keys.rs"]
pub(crate) mod tests;
