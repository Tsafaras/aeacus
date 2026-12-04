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
