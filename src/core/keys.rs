//! Signing keys from JWKs: private ES256 keys, the one whose
//! `key_ops` has `sign` signing, all of them published and accepted. No shared secret: whoever
//! verifies a token could sign one.
//!
//! Two kinds of token, told apart as RFC 8725 section 3.12 asks, by their type and their keys: an
//! access token (RFC 9068), under a published key's `kid`, typed `at+jwt`, its `iss` and `aud` ours;
//! and an admin key, typed `admin+jwt`, under a key of the host's own whose public half the server
//! was given, which is nobody's access token. Both are ES256.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use p256::pkcs8::EncodePrivateKey;
use rand::TryRng;
use rand::rngs::SysRng;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::core::error::AuthError;
use crate::core::model::Json;
use crate::core::ports::{Keys, VerifiedToken};
use crate::core::secret::{Secret, random_hex};

/// The signing keys a host loads from JWKs: [`Keys`] by ES256, and the public keys an admin key is
/// verified by.
pub struct JwkKeys {
    signing_kid: String,
    signing: EncodingKey,
    verifying: HashMap<String, DecodingKey>,
    admin: HashMap<String, DecodingKey>,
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

/// An admin key's `typ`: a type of its own, so that no other token of the host's is taken for one
/// (RFC 8725 section 3.11: "Explicit typing is RECOMMENDED for new uses of JWTs").
pub const ADMIN_KEY_TYPE: &str = "admin+jwt";

/// Whether a header's `typ` is `kind`, case aside (RFC 7515 section 4.1.9), with or without its
/// `application/`.
fn typed(typ: Option<&str>, kind: &str) -> bool {
    let typ = typ.unwrap_or_default().to_ascii_lowercase();
    typ == kind || typ == format!("application/{kind}")
}

impl JwkKeys {
    /// `jwks` is a JSON list of private EC P-256 JWKs. `admin_keys`, if any, is a JWK Set (RFC 7517
    /// section 5, as [`Keys::jwks`] gives one) of the public EC P-256 keys an admin key is verified by:
    /// the host's own, whose private halves the server never sees. Without it there is no admin key,
    /// and `/admin/*` refuse everyone. The error names what is wrong and holds no key material.
    pub fn from_json(jwks: &Secret<String>, admin_keys: Option<&str>) -> Result<Self, String> {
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
        let admin = admin_keys.map(admin_keys_of).transpose()?.unwrap_or_default();
        Ok(Self {
            signing_kid,
            signing,
            verifying,
            admin,
            public,
        })
    }
}

impl JwkKeys {
    /// A new private JWKS of one ES256 key that signs, as [`JwkKeys::from_json`] takes it: for the host to
    /// keep where it keeps its other secrets. Its `kid` is the key's JWK Thumbprint (RFC 7638 section
    /// 3.4: "a typical usage"), so that two keys never share one.
    pub fn generate() -> Result<Secret<String>, String> {
        // RFC 8725 section 3.5 and RFC 7515 section 10.1: keys "randomly generate[d]", by the operating
        // system's generator. 32 bytes past the curve's order, about once in 2^32, are drawn again.
        let secret = (0..8)
            .find_map(|_| {
                let mut d = [0u8; 32];
                SysRng.try_fill_bytes(&mut d).ok()?;
                p256::SecretKey::from_slice(&d).ok()
            })
            .ok_or("no randomness for a signing key")?;
        // Uncompressed: 0x04, then x and y, each the full 32 bytes RFC 7518 section 6.2.1.2 and 6.2.1.3 ask.
        let point = secret.public_key().to_sec1_bytes();
        let (Some(x), Some(y)) = (point.get(1..33), point.get(33..65)) else {
            return Err("the public key is not an uncompressed point".to_owned());
        };
        let (x, y) = (URL_SAFE_NO_PAD.encode(x), URL_SAFE_NO_PAD.encode(y));
        // RFC 7638 section 3.2: the required members, in lexicographic order, with no whitespace.
        let members = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let kid = URL_SAFE_NO_PAD.encode(Sha256::digest(members.as_bytes()));
        // `key_ops` and no `use`: RFC 7517 section 4.3, they "SHOULD NOT be used together".
        let jwk = serde_json::json!({
            "kty": "EC", "crv": "P-256", "alg": "ES256", "key_ops": ["sign", "verify"], "kid": kid,
            "x": x, "y": y,
            // RFC 7518 section 6.2.2.1: the full 32 bytes.
            "d": URL_SAFE_NO_PAD.encode(secret.to_bytes()),
        });
        Ok(Secret::new(serde_json::json!([jwk]).to_string()))
    }

    /// The keys in the JWKS at `path`, made there ([`JwkKeys::generate`]) if there is no file: for a host
    /// on one server. A file that is there but is not keys is refused, never written over. The file is
    /// made whole or not at all, readable by its owner alone on Unix (mode 0600 from its creation), on a
    /// file system that has hard links; of two processes starting at once, both load the one that was
    /// kept first. The error names the path and holds nothing of the file.
    pub fn from_file(path: &Path, admin_keys: Option<&str>) -> Result<Self, String> {
        let jwks = match std::fs::read_to_string(path) {
            Ok(text) => Secret::new(text),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => keep_new(path)?,
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        Self::from_json(&jwks, admin_keys).map_err(|error| format!("{}: {error}", path.display()))
    }
}

/// The public keys of a JWK Set, by `kid`: EC P-256 each, named, and with no private part.
fn admin_keys_of(set: &str) -> Result<HashMap<String, DecodingKey>, String> {
    let set: Value = serde_json::from_str(set).map_err(|_| "the admin keys are not a JWK Set")?;
    let keys = set.get("keys").and_then(Value::as_array);
    let mut admin = HashMap::new();
    for key in keys.ok_or("the admin keys are not a JWK Set: no keys")? {
        let field = |name: &str| key.get(name).and_then(Value::as_str).unwrap_or_default();
        let kid = field("kid");
        if kid.is_empty() {
            return Err("an admin key has no kid".to_owned());
        }
        if field("kty") != "EC" || field("crv") != "P-256" {
            return Err(format!("admin key {kid} is not an EC P-256 key"));
        }
        // The private half is the host's alone: a server that held it could make admin keys.
        if key.get("d").is_some() {
            return Err(format!(
                "admin key {kid} has its private part (d): give the public half only"
            ));
        }
        // Said here, not at the first admin token: 32 bytes each (RFC 7518 sections 6.2.1.2 and 6.2.1.3),
        // and a point of the curve.
        let coordinate = |name| URL_SAFE_NO_PAD.decode(field(name)).ok().filter(|c| c.len() == 32);
        let decoding = coordinate("x")
            .zip(coordinate("y"))
            .filter(|(x, y)| p256::PublicKey::from_sec1_bytes(&[&[4], &x[..], y].concat()).is_ok())
            .and_then(|_| DecodingKey::from_ec_components(field("x"), field("y")).ok())
            .ok_or_else(|| format!("admin key {kid} has no valid public part"))?;
        if admin.insert(kid.to_owned(), decoding).is_some() {
            return Err(format!("two admin keys are named {kid}"));
        }
    }
    Ok(admin)
}

/// A new key, kept at `path` unless another process kept one there first: then that one. Written whole
/// to a file of its own beside it, then linked to `path`, which a link never writes over.
fn keep_new(path: &Path) -> Result<Secret<String>, String> {
    let failed = |error: std::io::Error| format!("{}: {error}", path.display());
    let jwks = JwkKeys::generate()?;
    let suffix = random_hex::<8>().ok_or("no randomness for a file's name")?;
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".{}.tmp", suffix.expose()));
    let written = PathBuf::from(name);
    let linked = write_private(&written, jwks.expose()).and_then(|()| std::fs::hard_link(&written, path));
    // Not needed either way: `path` holds the key now, or this key is not kept.
    std::fs::remove_file(&written).ok();
    match linked {
        Ok(()) => Ok(jwks),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::read_to_string(path).map(Secret::new).map_err(failed)
        }
        Err(error) => Err(failed(error)),
    }
}

/// A new file of this text, readable by its owner alone from the moment it is made, and on disk.
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

/// The public half, as published: no `d`, for verifying signatures.
fn public_jwk(mut key: Json) -> Value {
    key.remove("d");
    // `use` and no `key_ops`: RFC 7517 section 4.3, they "SHOULD NOT be used together".
    key.remove("key_ops");
    key.insert("use".to_owned(), "sig".into());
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

    /// An admin key signed with these keys, for a host's own back end that holds them: good until
    /// `expires_at` at the server whose issuer is `issuer`, which was given their public half
    /// ([`JwkKeys::from_json`]).
    pub fn admin_key(&self, issuer: &str, expires_at: DateTime<Utc>) -> Result<Secret<String>, AuthError> {
        let claims = serde_json::json!({ "aud": issuer, "exp": expires_at.timestamp() });
        let Value::Object(claims) = claims else {
            return Err(AuthError::internal("error generating jwt token"));
        };
        self.signed(&claims, ADMIN_KEY_TYPE)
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
        // The algorithm is the keys', never the token's to choose (RFC 8725 section 3.1): ES256, and so
        // never `none`, and never HS256 with a published key as its secret.
        if header.alg != Algorithm::ES256 {
            return Err("token is unverifiable".to_owned());
        }
        // The type says which keys may have signed it, so no key of one kind signs the other (RFC 8725
        // section 3.12).
        let admin = typed(header.typ.as_deref(), ADMIN_KEY_TYPE);
        let keys = if admin { &self.admin } else { &self.verifying };
        let key = header.kid.as_deref().and_then(|kid| keys.get(kid));
        let key = key.ok_or("token is unverifiable")?;
        let mut validation = Validation::new(Algorithm::ES256);
        // `exp` the service checks against its own clock, which tests move.
        validation.validate_exp = false;
        if admin {
            // Made for this server and no other: RFC 8725 section 3.9, held as RFC 10070 section 4
            // holds a client's assertion, the issuer identifier "as its sole audience value".
            validation.set_required_spec_claims(&["exp", "aud"]);
            validation.set_audience(&[issuer]);
        } else {
            // RFC 9068 section 4: `typ` is `at+jwt`.
            if !typed(header.typ.as_deref(), ACCESS_TOKEN_TYPE) {
                return Err("token is not an access token: typ is not at+jwt".to_owned());
            }
            // Section 4 and RFC 8725 sections 3.8 and 3.9: `iss` exactly ours, ours among the `aud`.
            validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
            validation.set_issuer(&[issuer]);
            validation.set_audience(&[audience]);
        }
        match jsonwebtoken::decode::<Json>(token, key, &validation) {
            Ok(data) => {
                let sole = match data.claims.get("aud") {
                    Some(Value::String(_)) => true,
                    Some(Value::Array(all)) => all.len() == 1,
                    _ => false,
                };
                if admin && !sole {
                    return Err("token has invalid claims: aud is not this server alone".to_owned());
                }
                Ok(VerifiedToken {
                    claims: data.claims,
                    admin,
                })
            }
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
