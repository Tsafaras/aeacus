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

impl Keys for JwkKeys {
    fn sign(&self, claims: &Json) -> Result<Secret<String>, AuthError> {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(self.signing_kid.clone());
        // RFC 9068 section 2.1: "the typ value used SHOULD be at+jwt".
        header.typ = Some(ACCESS_TOKEN_TYPE.to_owned());
        jsonwebtoken::encode(&header, claims, &self.signing)
            .map(Secret::new)
            .map_err(|error| {
                tracing::error!(kind = ?error.kind(), "signing a token failed");
                AuthError::internal("error generating jwt token")
            })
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
pub(crate) mod tests {
    use super::*;

    // A key made for these tests alone.
    pub(crate) const TEST_JWKS: &str = r#"[{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","ext":true,
        "key_ops":["sign","verify"],"kid":"test-key",
        "x":"HCkVNR7H6BAdImSpnd73A1TFPisSYhrgQPwwVN8nR-g","y":"AGOWOW9RctX_7OvRkQ1xESoGauEwa9dVuC8M8br1910",
        "d":"pXfD-pIgKMJ-Gk8LFNLVaD5h1FN2URD2Muie43OC5is"}]"#;
    pub(crate) const TEST_SECRET: &str = "a-shared-secret-of-thirty-two-bytes-at-least";

    pub(crate) fn test_keys() -> JwkKeys {
        JwkKeys::from_json(
            &Secret::new(TEST_JWKS.to_owned()),
            Some(&Secret::new(TEST_SECRET.to_owned())),
        )
        .unwrap()
    }

    const ISS: &str = "https://auth.example/auth/v1";
    const AUD: &str = "https://api.example";

    fn claims() -> Json {
        serde_json::from_value(serde_json::json!({"sub": "someone", "exp": 1, "iss": ISS, "aud": AUD})).unwrap()
    }

    #[test]
    fn signs_with_es256_and_verifies_its_own_tokens() {
        let keys = test_keys();
        let token = keys.sign(&claims()).unwrap();
        let header = jsonwebtoken::decode_header(token.expose()).unwrap();
        assert_eq!(
            (header.alg, header.kid.as_deref(), header.typ.as_deref()),
            (Algorithm::ES256, Some("test-key"), Some("at+jwt"))
        );
        let verified = keys.verify(&token, ISS, AUD).unwrap();
        assert_eq!((verified.claims, verified.symmetric), (claims(), false));
    }

    /// RFC 9068 section 4, what a resource server checks: the type, the issuer, the audience.
    #[test]
    fn an_access_token_is_held_to_its_type_issuer_and_audience() {
        let keys = test_keys();
        let es256 = |typ: Option<&str>, claims: serde_json::Value| {
            let mut header = Header::new(Algorithm::ES256);
            header.kid = Some("test-key".to_owned());
            header.typ = typ.map(str::to_owned);
            Secret::new(jsonwebtoken::encode(&header, &claims, &keys.signing).unwrap())
        };
        let good = serde_json::json!(claims());
        for typ in ["at+jwt", "AT+JWT", "application/at+jwt"] {
            assert!(keys.verify(&es256(Some(typ), good.clone()), ISS, AUD).is_ok(), "{typ}");
        }
        for typ in [None, Some("JWT"), Some("jwt"), Some("secevent+jwt")] {
            let refused = keys.verify(&es256(typ, good.clone()), ISS, AUD).unwrap_err();
            assert!(refused.contains("typ"), "{typ:?}: {refused}");
        }
        let with = |name: &str, value: serde_json::Value| {
            let mut changed = good.clone();
            changed[name] = value;
            keys.verify(&es256(Some("at+jwt"), changed), ISS, AUD)
        };
        assert!(with("iss", "https://other.example".into()).unwrap_err().contains("iss"));
        assert!(with("iss", format!("{ISS}/").into()).unwrap_err().contains("iss"));
        assert!(with("aud", "https://other.example".into()).unwrap_err().contains("aud"));
        assert!(with("aud", serde_json::json!(["https://other.example", AUD])).is_ok());
        for missing in ["iss", "aud", "sub", "exp"] {
            let mut without = good.clone();
            without.as_object_mut().unwrap().remove(missing);
            let refused = keys.verify(&es256(Some("at+jwt"), without), ISS, AUD).unwrap_err();
            assert_eq!(refused, format!("missing {missing} claim"));
        }
    }

    #[test]
    fn publishes_public_halves_only() {
        let document = test_keys().jwks();
        let key = &document["keys"][0];
        assert!(key.get("d").is_none());
        assert_eq!(key["key_ops"], serde_json::json!(["verify"]));
        assert_eq!(
            (key["kid"].as_str(), key["alg"].as_str(), key["use"].as_str()),
            (Some("test-key"), Some("ES256"), Some("sig"))
        );
    }

    #[test]
    fn a_shared_secret_signs_only_tokens_that_say_so() {
        let keys = test_keys();
        let hs256 = |secret: &[u8], kid: Option<&str>| {
            let mut header = Header::new(Algorithm::HS256);
            header.kid = kid.map(str::to_owned);
            Secret::new(jsonwebtoken::encode(&header, &claims(), &EncodingKey::from_secret(secret).unwrap()).unwrap())
        };
        assert!(
            keys.verify(&hs256(TEST_SECRET.as_bytes(), None), ISS, AUD)
                .unwrap()
                .symmetric
        );
        assert_eq!(
            keys.verify(&hs256(b"another-secret-of-thirty-two-bytes-at-least", None), ISS, AUD)
                .unwrap_err(),
            "token signature is invalid"
        );
        // The classic confusion: HS256 under the published key's name, with that key as the secret.
        let published = serde_json::to_vec(&keys.jwks()["keys"][0]).unwrap();
        assert_eq!(
            keys.verify(&hs256(&published, Some("test-key")), ISS, AUD).unwrap_err(),
            "token is unverifiable"
        );
    }

    #[test]
    fn tokens_nobody_signed_are_refused() {
        let keys = test_keys();
        let token = keys.sign(&claims()).unwrap();
        let parts: Vec<&str> = token.expose().split('.').collect();
        let none = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","kid":"test-key","typ":"at+jwt"}"#);
        for forged in [
            format!("{none}.{}.", parts[1]),
            format!("{}.{}.", parts[0], parts[1]),
            format!(
                "{}.{}.{}",
                parts[0],
                URL_SAFE_NO_PAD.encode(r#"{"sub":"another","exp":1}"#),
                parts[2]
            ),
            "no-token".to_owned(),
        ] {
            assert!(keys.verify(&Secret::new(forged), ISS, AUD).is_err());
        }
        let without = JwkKeys::from_json(&Secret::new(TEST_JWKS.to_owned()), None).unwrap();
        let mut header = Header::new(Algorithm::HS256);
        header.kid = None;
        let hs256 = jsonwebtoken::encode(
            &header,
            &claims(),
            &EncodingKey::from_secret(TEST_SECRET.as_bytes()).unwrap(),
        );
        assert!(without.verify(&Secret::new(hs256.unwrap()), ISS, AUD).is_err());
    }

    #[test]
    fn unsafe_keys_are_refused_without_being_quoted() {
        let refuse = |jwks: &str, secret: Option<&str>| {
            let secret = secret.map(|secret| Secret::new(secret.to_owned()));
            JwkKeys::from_json(&Secret::new(jwks.to_owned()), secret.as_ref()).unwrap_err()
        };
        assert!(refuse("not json", None).contains("JSON"));
        assert!(refuse(r#"[{"kty":"oct","kid":"shared","k":"c2VjcmV0"}]"#, None).contains("ES256 only"));
        assert!(refuse(&TEST_JWKS.replace(r#""sign","verify""#, r#""verify""#), None).contains("no signing key"));
        assert!(refuse(&TEST_JWKS.replace("HCkV", "ICkV"), None).contains("public half"));
        assert!(refuse(TEST_JWKS, Some("short")).contains("shorter"));
        let leaked = refuse(&TEST_JWKS.replace("HCkV", "ICkV"), None);
        assert!(!leaked.contains("pXfD-pIg"));
    }
}
