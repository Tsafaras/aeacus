#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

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
