//! The keys another server signs its tokens with, a provider's or a client's issuer's, as its JWK Set has them
//! (RFC 7517).
//! The cryptography is AWS-LC's, which is in the build already, for the TLS of the calls to that server.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, EcdsaVerificationAlgorithm, ParsedPublicKey,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RSA_PSS_2048_8192_SHA256,
    RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512, RsaParameters, RsaPublicKeyComponents,
};
use serde_json::Value;

use crate::core::jwt::{PublicKey, decoded, point};

/// A key of another server's, with the algorithm it signs with.
#[derive(Clone)]
pub(crate) struct Key {
    /// Its name, if it has one.
    pub(crate) kid: Option<String>,
    /// What its tokens say as their `alg`: one algorithm, whose names may be two.
    algs: &'static [&'static str],
    key: ParsedPublicKey,
}

impl Key {
    /// A key of a JWK Set, if it is one to check signatures with: its algorithm is its `alg`, or, without one,
    /// the one its type and curve allow. RFC 7518 section 3.1's are taken that are asymmetric, never a MAC, whose
    /// key would have to be shared. A key for another use, of another kind, too short or off its curve is None,
    /// to be left out (RFC 7517 section 5).
    pub(crate) fn read(jwk: &Value) -> Option<Self> {
        let field = |name: &str| jwk.get(name).and_then(Value::as_str);
        // RFC 7517 sections 4.2 and 4.3: what it is for, said in one of two ways.
        let checks = |ops: &Vec<Value>| ops.iter().any(|op| op == "verify");
        let for_signatures = field("use").is_none_or(|use_| use_ == "sig")
            && jwk.get("key_ops").and_then(Value::as_array).is_none_or(checks);
        if !for_signatures {
            return None;
        }
        let rsa = |parameters: &'static RsaParameters| {
            // Some servers put a zero octet before the modulus (RFC 7518 section 6.3.1.1).
            let number = |name| Some(decoded(field(name)?)?.into_iter().skip_while(|octet| *octet == 0));
            let (n, e): (Vec<u8>, Vec<u8>) = (number("n")?.collect(), number("e")?.collect());
            // Sections 3.3 and 3.5: "A key of size 2048 bits or larger MUST be used". AWS-LC would say so only of
            // each signature.
            let bits = n.len() * 8 - n.first()?.leading_zeros() as usize;
            if bits < 2048 {
                return None;
            }
            RsaPublicKeyComponents { n, e }.to_parsed_public_key(parameters).ok()
        };
        let ec = |algorithm: &'static EcdsaVerificationAlgorithm, size| {
            ParsedPublicKey::new(algorithm, point(field("x")?, field("y")?, size)?).ok()
        };
        // 32 octets (RFC 8032 section 5.1.5): of another length, AWS-LC would read them as a key in DER.
        let ed25519 = || {
            let x = decoded(field("x")?).filter(|x| x.len() == 32)?;
            ParsedPublicKey::new(&ED25519, x).ok()
        };
        let (algs, key): (&[&str], _) = match (field("kty")?, field("crv"), field("alg")) {
            ("RSA", _, None | Some("RS256")) => (&["RS256"], rsa(&RSA_PKCS1_2048_8192_SHA256)),
            ("RSA", _, Some("RS384")) => (&["RS384"], rsa(&RSA_PKCS1_2048_8192_SHA384)),
            ("RSA", _, Some("RS512")) => (&["RS512"], rsa(&RSA_PKCS1_2048_8192_SHA512)),
            ("RSA", _, Some("PS256")) => (&["PS256"], rsa(&RSA_PSS_2048_8192_SHA256)),
            ("RSA", _, Some("PS384")) => (&["PS384"], rsa(&RSA_PSS_2048_8192_SHA384)),
            ("RSA", _, Some("PS512")) => (&["PS512"], rsa(&RSA_PSS_2048_8192_SHA512)),
            ("EC", Some("P-256"), None | Some("ES256")) => (&["ES256"], ec(&ECDSA_P256_SHA256_FIXED, 32)),
            ("EC", Some("P-384"), None | Some("ES384")) => (&["ES384"], ec(&ECDSA_P384_SHA384_FIXED, 48)),
            // RFC 8037 section 3.1's name for it, or RFC 9864 section 2.2's. A key without an `alg` is the same key by
            // either name (its section 5), so a token of it may say either.
            ("OKP", Some("Ed25519"), None) => (&["EdDSA", "Ed25519"], ed25519()),
            ("OKP", Some("Ed25519"), Some("EdDSA")) => (&["EdDSA"], ed25519()),
            ("OKP", Some("Ed25519"), Some("Ed25519")) => (&["Ed25519"], ed25519()),
            _ => return None,
        };
        let kid = field("kid").map(str::to_owned);
        Some(Self { kid, algs, key: key? })
    }
}

impl PublicKey for Key {
    fn is_for(&self, alg: &str) -> bool {
        self.algs.contains(&alg)
    }

    fn verifies(&self, signed: &[u8], signature: &[u8]) -> bool {
        self.key.verify_sig(signed, signature).is_ok()
    }
}

#[cfg(test)]
#[path = "tests/jwk.rs"]
mod tests;
