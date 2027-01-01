#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

// RFC 7515 appendix A.3: its key, and its token.
const X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
const Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
const D: &str = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI";
const TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.\
    eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.\
    DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

fn signer() -> SigningKey {
    SigningKey::from_slice(&decoded(D).unwrap()).unwrap()
}

/// A token of this header and these claims, as they are written, signed with the RFC's key.
fn written(header: &str, claims: &str) -> String {
    let signed = format!("{}.{}", URL_SAFE_NO_PAD.encode(header), URL_SAFE_NO_PAD.encode(claims));
    let signature: Signature = signer().sign(signed.as_bytes());
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
}

fn checked(token: &str) -> Result<Json, &'static str> {
    Token::read(token).ok_or("no token")?.claims(&es256(X, Y).unwrap())
}

#[test]
fn the_example_of_rfc_7515_is_taken() {
    let claims = checked(TOKEN).unwrap();
    assert_eq!((&claims["iss"], &claims["exp"]), (&json!("joe"), &json!(1_300_819_380)));
}

/// To the byte, so each reads the other's: the header, the claims, and the signature, which RFC 6979 has be
/// the same each time.
#[test]
fn a_token_is_as_someone_else_s_code_signs_it() {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use p256::pkcs8::EncodePrivateKey;
    let Value::Object(claims) = json!({"sub": "Ελένη \"\\\u{1}", "exp": 1, "aud": ["a", "b"]}) else {
        panic!("claims are an object");
    };
    let mut header = Header::new(Algorithm::ES256);
    (header.typ, header.kid) = (Some("at+jwt".to_owned()), Some("a \"key\"".to_owned()));
    let key = EncodingKey::from_ec_der(signer().to_pkcs8_der().unwrap().as_bytes());
    let theirs = encode(&header, &claims, &key).unwrap();
    assert_eq!(sign(&claims, "at+jwt", "a \"key\"", &signer()).unwrap(), theirs);
    assert_eq!(checked(&theirs), Ok(claims));
}

/// What no token of the API's tests shows (`tests/common/tokens.rs`).
#[test]
fn a_token_is_refused_for_its_form() {
    let header = r#"{"alg":"ES256"}"#;
    // A parameter that is not read is ignored, whatever it is (RFC 7515 section 4).
    for header in [header, r#"{"alg":"ES256","jku":1,"b64":true,"ours":{}}"#] {
        assert!(checked(&written(header, "{}")).is_ok(), "{header}");
    }
    for header in [
        // A name nobody registered, twice.
        r#"{"alg":"ES256","ours":1,"ours":1}"#,
        r#"{"alg":"ES256","crit":["b64"],"b64":true}"#,
        // RFC 7797 section 7.
        r#"{"alg":"ES256","b64":false}"#,
    ] {
        assert_eq!(checked(&written(header, "{}")), Err("no token"), "{header}");
    }
    for claims in [
        r#"{"ours":1,"ours":1}"#,
        r#"{"nbf":null}"#,
        r#"{"iss":["joe"]}"#,
        r#"{"aud":["a",1]}"#,
    ] {
        assert_eq!(checked(&written(header, claims)), Err("malformed"), "{claims}");
    }
}

/// RFC 7518 sections 6.2.1.2 and 6.2.1.3: each coordinate is of 32 octets, not the two of 64.
#[test]
fn a_key_s_coordinates_are_of_their_full_size() {
    let (x, y) = (decoded(X).unwrap(), decoded(Y).unwrap());
    let (short, long) = (&x[..31], [&x[31..], &y].concat());
    assert!(es256(&URL_SAFE_NO_PAD.encode(short), &URL_SAFE_NO_PAD.encode(long)).is_none());
}
