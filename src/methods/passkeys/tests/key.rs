use sha2::{Digest as _, Sha256};

use super::super::tests::{holds, unhex, vectors};
use super::*;

/// The key of a vector's credential, what its sign-in signs, and the signature.
fn signed_in(section: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (_, vector) = vectors().into_iter().find(|(name, _)| name == section).unwrap();
    // The key is the end of what is made; before it, the credential's id.
    let (made, id) = (vector(true, "attestationObject"), vector(true, "credential_id"));
    let at = made.windows(id.len()).position(|part| part == id).unwrap() + id.len();
    let data = vector(false, "authenticatorData");
    let signed = [&data[..], &Sha256::digest(vector(false, "clientDataJSON"))].concat();
    (made[at..].to_vec(), signed, vector(false, "signature"))
}

const ED_DSA_S: &str = "16.11";
const ES256_S: &str = "16.2";
const RS256_S: &str = "16.10";

/// Somebody else's keys and signatures (section 16), so that this is not held to itself.
#[test]
fn the_standard_s_signatures_are_checked_by_the_algorithms_offered_and_no_other() {
    for (section, _) in vectors() {
        let (cose, signed, signature) = signed_in(&section);
        let key = PublicKey::read(&cose);
        let expected = match section.as_str() {
            ED_DSA_S => Some(ED_DSA),
            RS256_S => Some(RS256),
            // ES384, ES512 and Ed448.
            "16.8" | "16.9" | "16.12" => None,
            _ => Some(ES256),
        };
        assert_eq!(key.as_ref().map(PublicKey::algorithm), expected, "{section}");
        let Some(key) = key else { continue };
        holds(&cose, |cose| PublicKey::read(cose).is_some());
        assert!(
            key.signed(&signed, &signature) && verified(Some(&key), &signed, &signature),
            "{section}"
        );

        // Every bit of what is signed counts, and of the signature, and its length; and nobody's keys say no.
        assert!(!verified(None, &signed, &signature), "{section}");
        let is_wrong = |signed: &[u8], signature: &[u8]| {
            !key.signed(signed, signature) && !verified(Some(&key), signed, signature)
        };
        for at in 0..signed.len() {
            let mut other = signed.clone();
            other[at] ^= 1 << (at % 8);
            assert!(is_wrong(&other, &signature), "{section}, what is signed, {at}");
        }
        for at in 0..signature.len() {
            let mut other = signature.clone();
            other[at] ^= 1 << (at % 8);
            assert!(is_wrong(&signed, &other), "{section}, its signature, {at}");
            assert!(
                is_wrong(&signed, &signature[..at]),
                "{section}, its signature up to {at}"
            );
        }
        assert!(is_wrong(&signed, &[&signature[..], &[0]].concat()), "{section}");
        for other in [ED_DSA_S, ES256_S, RS256_S] {
            let (other, ..) = signed_in(other);
            let by_other = verified(PublicKey::read(&other).as_ref(), &signed, &signature);
            assert_eq!(by_other, other == cose, "{section}");
        }
    }
}

/// Sections 5.8.5 and 6.5.1, and RFC 8230 section 4.
#[test]
fn a_key_is_read_only_as_the_standard_has_it() {
    let (ed_dsa, es256, rs256) = (signed_in(ED_DSA_S).0, signed_in(ES256_S).0, signed_in(RS256_S).0);
    let read = |cose: &[u8]| PublicKey::read(cose).is_some();
    let (x, y) = (&es256[10..42], &es256[45..77]);
    // The vector's modulus is of 3482 bits, which is no size anyone makes, and one like any other.
    let n = &rs256[11..rs256.len() - 5];
    let ec = |head: &str, x: &[u8], y: &[u8]| [&unhex(head), x, &unhex("225820"), y].concat();
    let modulus = |first: u8, bytes: usize| [&[first][..], &vec![0xff; bytes - 1]].concat();
    let rsa = |n: &[u8], e: &str| {
        let length = u16::try_from(n.len()).unwrap().to_be_bytes();
        [&unhex("a401030339010020")[..], &[0x59], &length, n, &unhex(e)].concat()
    };
    // Made again by hand they are read, so what is refused below is refused for what is changed in it.
    assert_eq!(ec("a5010203262001215820", x, y), es256);
    assert_eq!(rsa(n, "2143010001"), rs256);
    assert!(read(&ed_dsa) && read(&es256) && read(&rs256));

    let mut off_its_curve = es256.clone();
    off_its_curve[76] ^= 1;
    let point = [&unhex("a4010103272006215820")[..], &ed_dsa[10..]].concat();
    assert_eq!(point, ed_dsa);
    let refused = [
        ("ES256 on P-384", ec("a5010203262002215820", x, y)),
        ("ES256 on secp256k1", ec("a5010203262008215820", x, y)),
        ("ES256's key of ES384's", ec("a501020338222001215820", x, y)),
        (
            "ES256's under its other identifier (ESP256)",
            ec("a5010203282001215820", x, y),
        ),
        ("ES256's of another type", ec("a5010103262001215820", x, y)),
        ("a point compressed", [&es256[..42], &[0x22, 0xf5]].concat()),
        ("a point off its curve", off_its_curve),
        ("the point at infinity", ec("a5010203262001215820", &[0; 32], &[0; 32])),
        ("a coordinate a byte short", ec("a501020326200121581f", &x[1..], y)),
        ("no algorithm", [&unhex("a401022001215820")[..], &es256[10..]].concat()),
        ("a parameter more", [&[0xa6], &es256[1..], &[0x23, 0x40]].concat()),
        ("a private key", [&[0xa5], &ed_dsa[1..], &[0x23, 0x40]].concat()),
        ("a parameter less than it says", [&[0xa6], &es256[1..]].concat()),
        (
            "EdDSA on Ed448",
            [&unhex("a4010103272007215820")[..], &ed_dsa[10..]].concat(),
        ),
        (
            "EdDSA on X25519",
            [&unhex("a4010103272004215820")[..], &ed_dsa[10..]].concat(),
        ),
        (
            "Ed25519 under its other identifier",
            [&unhex("a4010103322006215820")[..], &ed_dsa[10..]].concat(),
        ),
        (
            "a point of 33 bytes",
            [&unhex("a4010103272006215821")[..], &ed_dsa[10..], &[0]].concat(),
        ),
        ("PS256", [&unhex("a4010303382420590100")[..], &rs256[11..]].concat()),
        ("an RSA key of 2047 bits", rsa(&modulus(0x7f, 256), "2143010001")),
        ("an RSA key of 1024 bits", rsa(&modulus(0xff, 128), "2143010001")),
        ("an RSA key of 8200 bits", rsa(&modulus(0xff, 1025), "2143010001")),
        (
            "a modulus with a byte before it",
            rsa(&[&[0], n].concat(), "2143010001"),
        ),
        (
            "an even modulus",
            rsa(&[&n[..n.len() - 1], &[0]].concat(), "2143010001"),
        ),
        (
            "no modulus",
            [&unhex("a40103033901002040")[..], &unhex("2143010001")].concat(),
        ),
        ("an exponent of 3", rsa(n, "214103")),
        ("an exponent of 1", rsa(n, "214101")),
        ("an exponent with a byte before it", rsa(n, "214400010001")),
    ];
    for (what, cose) in refused {
        assert!(!read(&cose), "{what}");
    }
    // The least there may be, two that devices make, and the most that is checked.
    for bytes in [256, 384, 512, 1024] {
        assert!(read(&rsa(&modulus(0x80, bytes), "2143010001")), "{bytes}");
    }
}

/// What the time of a refusal is made of (section 14.6.2): one signature of each algorithm, none refused
/// before it is checked for what is kept, or if nothing is; an RSA signature is by its size.
#[test]
fn a_signature_is_checked_as_fully_whatever_is_kept() {
    let keys = [ED_DSA_S, ES256_S, RS256_S].map(|section| signed_in(section).0);
    let own = keys.iter().map(|cose| PublicKey::read(cose)).chain([None]);
    for own in own {
        for signature in [
            &[0xff; 256][..],
            &[7; 256],
            &[0; 256],
            &[0xff; 436],
            &[2; 436],
            &[7; 71],
            &[7; 64],
            &[],
        ] {
            let mut checked = Vec::new();
            checks(own.as_ref(), signature, |key, signature_checked, is_own| {
                assert!(!is_own || Some(key.algorithm()) == own.as_ref().map(PublicKey::algorithm));
                if let PublicKey::Rs256(modulus) = key {
                    assert_eq!(
                        (modulus.len(), signature_checked.len()),
                        (signature.len(), signature.len())
                    );
                    assert!(signature.is_empty() || signature_checked < *modulus);
                } else {
                    assert_eq!(signature_checked, signature);
                    assert_eq!(is_own, Some(key.algorithm()) == own.as_ref().map(PublicKey::algorithm));
                }
                checked.push(key.algorithm());
            });
            assert_eq!(checked, OFFERED);
            assert!(!verified(own.as_ref(), b"anything", signature));
        }
    }
}

/// Nobody's are keys like any other, or checking with them would end sooner.
#[test]
fn nobody_s_keys_are_ones() {
    let ed_dsa = [&unhex("a4010103272006215820")[..], NOBODY_ED_DSA].concat();
    let (x, y) = NOBODY_ES256[1..].split_at(32);
    let es256 = [&unhex("a5010203262001215820")[..], x, &unhex("225820"), y].concat();
    assert!(PublicKey::read(&ed_dsa).is_some() && PublicKey::read(&es256).is_some());
}
