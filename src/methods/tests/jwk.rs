#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;

use super::*;

/// RFC 8037 appendices A.2 and A.4: its key and what it signed, which is no claims.
#[test]
fn the_ed25519_example_of_rfc_8037_is_taken() {
    let key = json!({"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"});
    let key = Key::read(&key).unwrap();
    let signed = b"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc";
    let signature = "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg";
    let signature = decoded(signature).unwrap();
    assert!(key.verifies(signed, &signature));
    assert!(!key.verifies(&signed[1..], &signature));
}

/// RFC 9864 section 5: the key is the same by either name of its algorithm. One it says is the one it is for.
#[test]
fn an_ed25519_key_is_for_the_name_it_says_or_for_both() {
    for (said, eddsa, ed25519) in [
        (json!(null), true, true),
        (json!("EdDSA"), true, false),
        (json!("Ed25519"), false, true),
    ] {
        let key =
            json!({"kty": "OKP", "crv": "Ed25519", "alg": said, "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"});
        let key = Key::read(&key).unwrap();
        assert_eq!((key.is_for("EdDSA"), key.is_for("Ed25519")), (eddsa, ed25519), "{said}");
        assert!(!key.is_for("Ed448"));
    }
}

#[test]
fn an_ed25519_key_is_of_32_octets_and_of_its_curve() {
    let key = |crv: &str, octets: usize| {
        let x = URL_SAFE_NO_PAD.encode(vec![7; octets]);
        Key::read(&json!({"kty": "OKP", "crv": crv, "x": x})).is_some()
    };
    assert!(key("Ed25519", 32));
    for octets in [0, 31, 33, 64] {
        assert!(!key("Ed25519", octets), "{octets}");
    }
    assert!(!key("P-256", 32));
    // The same key in DER (RFC 8410 section 4), which AWS-LC would take.
    let der = [&b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00"[..], &[7; 32]].concat();
    assert!(ParsedPublicKey::new(&ED25519, &der).is_ok());
    let x = URL_SAFE_NO_PAD.encode(der);
    assert!(Key::read(&json!({"kty": "OKP", "crv": "Ed25519", "x": x})).is_none());
    // No `x`, or one that is not base64url.
    assert!(Key::read(&json!({"kty": "OKP", "crv": "Ed25519"})).is_none());
    assert!(Key::read(&json!({"kty": "OKP", "crv": "Ed25519", "x": "!"})).is_none());
}

#[test]
fn an_rsa_key_is_of_2048_bits_or_more_its_leading_zeros_not_counted() {
    let key = |first: &[u8], more: usize| {
        let n = [first, &vec![0xff; more]].concat();
        Key::read(&json!({"kty": "RSA", "e": "AQAB", "n": URL_SAFE_NO_PAD.encode(n)})).is_some()
    };
    // 2048 bits, with and without a zero octet before them, and more.
    assert!(key(&[0x80], 255));
    assert!(key(&[0, 0x80], 255));
    assert!(key(&[0x01], 256));
    // 2047 bits: in as many octets as 2048, and in one more.
    assert!(!key(&[0x7f], 255));
    assert!(!key(&[0, 0x7f], 255));
    assert!(!key(&[0xff], 127));
    assert!(!key(&[0; 256], 0));
    assert!(!key(&[], 0));
    assert!(Key::read(&json!({"kty": "RSA", "e": "AQAB"})).is_none());
}
