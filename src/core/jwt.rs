//! The form every token has, ours and others': a JWT (RFC 7519) in JWS's compact form (RFC 7515 section 7.1),
//! read in its parts, checked by a key, and signed. Its algorithm is its key's, never its own to choose
//! (RFC 8725 section 3.1). The cryptography is `p256`'s; for other servers' keys, AWS-LC's
//! (`methods::jwk`).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde::de::{Error, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

use crate::core::model::Json;

/// A key that checks signatures, by the one algorithm it is for.
pub(crate) trait PublicKey {
    /// Whether a token of this key's says this `alg`.
    fn is_for(&self, alg: &str) -> bool;
    /// Whether the signature is this key's, over just what was signed.
    fn verifies(&self, signed: &[u8], signature: &[u8]) -> bool;
}

/// ES256 (RFC 7518 section 3.4): the signature is R and S, 32 octets each.
impl PublicKey for VerifyingKey {
    fn is_for(&self, alg: &str) -> bool {
        alg == "ES256"
    }

    fn verifies(&self, signed: &[u8], signature: &[u8]) -> bool {
        Signature::from_slice(signature).is_ok_and(|signature| self.verify(signed, &signature).is_ok())
    }
}

/// The ES256 key of a JWK's `x` and `y`, if they are a point of P-256.
pub(crate) fn es256(x: &str, y: &str) -> Option<VerifyingKey> {
    VerifyingKey::from_sec1_bytes(&point(x, y, 32)?).ok()
}

/// A JWK's `x` and `y` as SEC 1 writes a point, uncompressed: each of the full size of its curve's
/// coordinates (RFC 7518 sections 6.2.1.2 and 6.2.1.3). Whether it is on the curve is not checked.
pub(crate) fn point(x: &str, y: &str, size: usize) -> Option<Vec<u8>> {
    let (x, y) = (decoded(x)?, decoded(y)?);
    (x.len() == size && y.len() == size).then(|| [&[4], &x[..], &y].concat())
}

/// base64url with nothing else in it: no padding, no space, no bit that says nothing (RFC 7515 section 2).
pub(crate) fn decoded(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

/// A JSON object and nothing after it, no member of it named twice: a header (RFC 7515 section 4) or
/// claims (RFC 7519 section 4). serde_json alone would keep the last of two.
fn object(json: &[u8]) -> Option<Json> {
    struct Once;

    impl<'de> Visitor<'de> for Once {
        type Value = Json;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
            let mut members = Json::new();
            while let Some((name, value)) = map.next_entry()? {
                if members.insert(name, value).is_some() {
                    return Err(A::Error::custom("a member is named twice"));
                }
            }
            Ok(members)
        }
    }

    let mut json = serde_json::Deserializer::from_slice(json);
    let members = json.deserialize_map(Once).ok()?;
    json.end().ok()?;
    Some(members)
}

/// What a header says that is read. RFC 7515 section 4: any other parameter "MUST be ignored when not
/// understood", but `crit`.
#[derive(Deserialize)]
pub(crate) struct Header {
    /// Section 4.1.1: it "MUST be present".
    alg: String,
    /// The key's name, if it has one.
    pub(crate) kid: Option<String>,
    /// What kind of token it is, if it says ([`Token::typed`]).
    pub(crate) typ: Option<String>,
}

/// A token in its parts, its signature not checked yet.
pub(crate) struct Token<'a> {
    pub(crate) header: Header,
    signed: &'a str,
    claims: &'a str,
    signature: Vec<u8>,
}

impl<'a> Token<'a> {
    /// Reads a token's three parts, its claims left as they are until its signature is checked. None for what
    /// is no token.
    pub(crate) fn read(token: &'a str) -> Option<Self> {
        let (signed, signature) = token.rsplit_once('.')?;
        let (header, claims) = signed.split_once('.').filter(|(_, claims)| !claims.contains('.'))?;
        let header = object(&decoded(header)?)?;
        // RFC 7515 section 4.1.11: what a `crit` names has to be understood, and no extension is. RFC 7797
        // section 7: a JWT's claims are never left out of base64url.
        if header.contains_key("crit") || header.get("b64") == Some(&Value::Bool(false)) {
            return None;
        }
        Some(Self {
            header: serde_json::from_value(Value::Object(header)).ok()?,
            signed,
            claims,
            signature: decoded(signature)?,
        })
    }

    /// Whether its `typ` is `kind`, case aside, with or without its `application/` (RFC 7515 section 4.1.9).
    pub(crate) fn typed(&self, kind: &str) -> bool {
        let typ = self.header.typ.as_deref().unwrap_or_default().to_ascii_lowercase();
        typ.strip_prefix("application/").unwrap_or(&typ) == kind
    }

    /// Its claims, if the key signed them, by the key's algorithm; else why not, as the audit log has it.
    /// What they say is the caller's to check.
    pub(crate) fn claims(&self, key: &impl PublicKey) -> Result<Json, &'static str> {
        if !self.fits(key) {
            return Err("wrong_algorithm");
        }
        if !key.verifies(self.signed.as_bytes(), &self.signature) {
            return Err("bad_signature");
        }
        self.unverified().ok_or("malformed")
    }

    /// Whether it says the algorithm of this key: it may be the key's, and nothing more.
    pub(crate) fn fits(&self, key: &impl PublicKey) -> bool {
        key.is_for(&self.header.alg)
    }

    /// Its claims, whoever signed them: none to act on before a key is known to have ([`Token::claims`]).
    pub(crate) fn unverified(&self) -> Option<Json> {
        decoded(self.claims).and_then(|claims| object(&claims)).filter(sound)
    }
}

/// Whether each claim that is read is what RFC 7519 section 4.1 says it is, if it is there.
fn sound(claims: &Json) -> bool {
    claims.iter().all(|(name, value)| match name.as_str() {
        "iss" | "sub" => value.is_string(),
        "aud" => audiences(claims).iter().all(Value::is_string),
        "exp" | "nbf" => value.is_number(),
        _ => true,
    })
}

/// Whom claims are for: a list, or one alone (RFC 7519 section 4.1.3).
pub(crate) fn audiences(claims: &Json) -> &[Value] {
    match claims.get("aud") {
        Some(Value::Array(all)) => all,
        Some(one) => std::slice::from_ref(one),
        None => &[],
    }
}

/// A token of these claims, typed `typ`, signed with ES256 by the key named `kid`.
pub(crate) fn sign(claims: &Json, typ: &str, kid: &str, key: &SigningKey) -> Option<String> {
    let header = format!(r#"{{"typ":{},"alg":"ES256","kid":{}}}"#, json!(typ), json!(kid));
    let claims = serde_json::to_vec(claims).ok()?;
    let signed = format!("{}.{}", URL_SAFE_NO_PAD.encode(header), URL_SAFE_NO_PAD.encode(claims));
    let signature: Signature = key.try_sign(signed.as_bytes()).ok()?;
    Some(format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes())))
}

#[cfg(test)]
#[path = "tests/jwt.rs"]
mod tests;
