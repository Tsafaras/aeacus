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
    assert!(key.get("key_ops").is_none());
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

#[test]
fn a_generated_key_is_es256_named_by_its_thumbprint() {
    let jwks = JwkKeys::generate().unwrap();
    let keys = JwkKeys::from_json(&jwks, None).unwrap();
    let token = keys.sign(&claims()).unwrap();
    assert!(keys.verify(&token, ISS, AUD).is_ok());
    let made: Vec<Json> = serde_json::from_str(jwks.expose()).unwrap();
    let key = &made[0];
    // RFC 7518 sections 6.2.1.2, 6.2.1.3 and 6.2.2.1: 32 bytes each.
    for member in ["x", "y", "d"] {
        let bytes = URL_SAFE_NO_PAD.decode(key[member].as_str().unwrap()).unwrap();
        assert_eq!(bytes.len(), 32, "{member}");
    }
    let field = |name: &str| key[name].as_str().unwrap().to_owned();
    assert_eq!(
        (field("kty"), field("crv"), field("alg")),
        ("EC".into(), "P-256".into(), "ES256".into())
    );
    assert!(key.get("use").is_none());
    // RFC 7638 section 3: the thumbprint of the required members, in their order.
    let members = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        field("x"),
        field("y")
    );
    assert_eq!(field("kid"), URL_SAFE_NO_PAD.encode(Sha256::digest(members)));
    assert_ne!(JwkKeys::generate().unwrap().expose(), jwks.expose());
}

/// A file of the test's own, in a folder of its own among the system's temporary files.
fn temporary(name: &str) -> PathBuf {
    let folder = format!("aeacus-keys-{}", random_hex::<8>().unwrap().expose());
    let dir = std::env::temp_dir().join(folder);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

#[test]
fn a_key_file_is_made_once_then_kept() {
    let path = temporary("signing.jwks");
    let made = JwkKeys::from_file(&path, None).unwrap();
    let kept = JwkKeys::from_file(&path, None).unwrap();
    assert_eq!(made.jwks(), kept.jwks());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Nothing is left beside it.
    assert_eq!(std::fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
}

#[test]
fn a_key_file_that_is_no_keys_is_refused_and_kept() {
    let path = temporary("signing.jwks");
    std::fs::write(&path, "not keys").unwrap();
    let refused = JwkKeys::from_file(&path, None).unwrap_err();
    assert!(refused.contains("JSON"), "{refused}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "not keys");
}

#[test]
fn processes_starting_at_once_load_one_key() {
    let path = temporary("signing.jwks");
    let loaders: Vec<_> = (0..8)
        .map(|_| {
            let path = path.clone();
            std::thread::spawn(move || JwkKeys::from_file(&path, None).unwrap().jwks())
        })
        .collect();
    let all: Vec<Value> = loaders.into_iter().map(|loader| loader.join().unwrap()).collect();
    assert!(all.iter().all(|jwks| *jwks == all[0]));
    assert_eq!(std::fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
}
