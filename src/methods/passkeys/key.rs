//! A passkey's public key: a COSE_Key (RFC 9052 section 7) of an algorithm that is offered, and the check of a
//! signature with it, by aws-lc-rs.

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents, UnparsedPublicKey,
};

use super::cbor::Reader;

/// The algorithms' identifiers for COSE (section 5.8.5).
const ED_DSA: i64 = -8;
const ES256: i64 = -7;
const RS256: i64 = -257;

/// What a registration offers, the most preferred first: the three that section 5.4 says a site that wants a wide
/// range of authenticators SHOULD offer, in its order.
pub(super) const OFFERED: [i64; 3] = [ED_DSA, ES256, RS256];

/// The exponent of every RSA key a device makes, 65537, and the only one read: a signature by another takes
/// another time to check, which would tell that the passkey is someone's ([`verified`]).
const EXPONENT: &[u8] = &[1, 0, 1];

/// Nobody's keys, for [`verified`].
const NOBODY_ED_DSA: &[u8; 32] = b"\x9b\xb7\xb9\xdc\x8c\x8e\x44\xd2\x39\x52\x96\x5d\xca\xcf\xb9\xf8\
    \x3c\x09\x0e\x80\xe2\x2f\xde\x0a\x22\x0e\x68\x27\x83\x57\xd4\x5d";
const NOBODY_ES256: &[u8; 65] = b"\x04\
    \xc2\x7e\x7f\x6d\xfc\x17\x83\x15\xfc\x06\xdf\x63\x2c\xfe\x8c\x1b\
    \xe6\x11\x5e\x05\x85\x1c\x68\x29\x90\x45\xab\x95\xa1\x1a\xc8\xf3\
    \x8f\x7b\xb7\x9c\x18\xb2\x15\xf8\x75\x9f\xa2\x45\xab\x34\xbc\xfc\
    \x1a\x3b\x06\x2f\x67\x5c\x13\x3a\x75\x67\xf9\x00\xdb\x08\x5f\xc4";

/// A public key of an algorithm that is offered.
pub(super) enum PublicKey<'a> {
    /// The point, as RFC 8032 section 5.1.2 encodes it. Whether it is one is seen as a signature is checked.
    EdDsa(&'a [u8; 32]),
    /// The point, not compressed (SEC 1 section 2.3.3), and on the curve.
    Es256([u8; 65]),
    /// The modulus, of 2048 to 8192 bits, which are those aws-lc-rs checks.
    Rs256(&'a [u8]),
}

impl<'a> PublicKey<'a> {
    /// Reads a COSE_Key, and nothing after it. It has the parameters of its type and `alg`, and "MUST NOT contain
    /// any other" (section 6.5.1): so they are asked for one by one, in the canonical order of their labels.
    pub(super) fn read(cose: &'a [u8]) -> Option<Self> {
        let mut key = Reader(cose);
        let members = key.map()?;
        key.is(1)?;
        let kty = key.integer()?;
        key.is(3)?;
        let alg = key.integer()?;
        let read = match (members, kty, alg) {
            // An octet key pair (RFC 9053 section 7.2) on Ed25519, the one curve of this algorithm here
            // (section 5.8.5).
            (4, 1, ED_DSA) => {
                key.is(-1)?;
                key.is(6)?;
                key.is(-2)?;
                Self::EdDsa(key.bytes()?.try_into().ok()?)
            }
            // A key of two coordinates (RFC 9053 section 7.1.1) on P-256, never compressed: `y` is no boolean
            // (section 5.8.5, whose note asks for the point to be on the curve).
            (5, 2, ES256) => {
                key.is(-1)?;
                key.is(1)?;
                key.is(-2)?;
                let x: &[u8; 32] = key.bytes()?.try_into().ok()?;
                key.is(-3)?;
                let y: &[u8; 32] = key.bytes()?.try_into().ok()?;
                let point = [&[4], &x[..], y].concat().try_into().ok()?;
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point).parse().ok()?;
                Self::Es256(point)
            }
            // An RSA key (RFC 8230 section 4), whose numbers have no byte before their first.
            (4, 3, RS256) => {
                key.is(-1)?;
                let n = key.bytes()?;
                let sizes = match n.first()? {
                    0 => return None,
                    1..=0x7f => 257..=1024,
                    0x80.. => 256..=1024,
                };
                let odd = n.last()? & 1 == 1;
                key.is(-2)?;
                if !sizes.contains(&n.len()) || !odd || key.bytes()? != EXPONENT {
                    return None;
                }
                Self::Rs256(n)
            }
            _ => return None,
        };
        key.end()?;
        Some(read)
    }

    /// Its algorithm's identifier.
    pub(super) fn algorithm(&self) -> i64 {
        match self {
            Self::EdDsa(_) => ED_DSA,
            Self::Es256(_) => ES256,
            Self::Rs256(_) => RS256,
        }
    }

    /// Whether this is its signature of what is signed, in the form section 6.5.5 gives its algorithm.
    pub(super) fn signed(&self, signed: &[u8], signature: &[u8]) -> bool {
        let checked = match self {
            Self::EdDsa(point) => UnparsedPublicKey::new(&ED25519, point).verify(signed, signature),
            Self::Es256(point) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point).verify(signed, signature),
            Self::Rs256(n) => {
                let key = RsaPublicKeyComponents { n: *n, e: EXPONENT };
                key.verify(&RSA_PKCS1_2048_8192_SHA256, signed, signature)
            }
        };
        checked.is_ok()
    }
}

/// Whether a signature is by the passkey found, if one was. Section 14.6.2 asks for a refusal "indistinguishable
/// whether verification failed because the signature is invalid or because no such user or credential is
/// registered", and a signature of each algorithm takes its own time: so it is checked by a key of every one,
/// the passkey's own and nobody's for the rest, whose word is let go.
pub(super) fn verified(own: Option<&PublicKey>, signed: &[u8], signature: &[u8]) -> bool {
    let mut right = false;
    checks(own, signature, |key, signature, own| {
        right |= key.signed(signed, signature) && own;
    });
    right
}

/// The keys that check a signature, each with the signature it checks, and whether it is the passkey's own.
fn checks(own: Option<&PublicKey>, signature: &[u8], mut check: impl FnMut(&PublicKey, &[u8], bool)) {
    match own {
        Some(key @ PublicKey::EdDsa(_)) => check(key, signature, true),
        _ => check(&PublicKey::EdDsa(NOBODY_ED_DSA), signature, false),
    }
    match own {
        Some(key @ PublicKey::Es256(_)) => check(key, signature, true),
        _ => check(&PublicKey::Es256(*NOBODY_ES256), signature, false),
    }
    // An RSA signature that is not as long as the modulus, or not less, is refused before any arithmetic
    // (RFC 8017 sections 8.2.2 step 1 and 5.2.2 step 1): by one key, and not by another. One that doesn't fit
    // the passkey's is not its, and is checked as if it were nobody's: any signature of its length, by any
    // modulus of its length.
    match own {
        Some(key @ PublicKey::Rs256(n)) if signature.len() == n.len() && signature < *n => check(key, signature, true),
        _ => check(
            &PublicKey::Rs256(&vec![0xff; signature.len()]),
            &vec![1; signature.len()],
            false,
        ),
    }
}

#[cfg(test)]
#[path = "tests/key.rs"]
mod tests;
