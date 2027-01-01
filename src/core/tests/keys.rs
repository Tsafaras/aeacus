use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p256::pkcs8::EncodePrivateKey;

use super::*;

// A key made for these tests alone.
pub(crate) const TEST_JWKS: &str = r#"[{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","ext":true,
    "key_ops":["sign","verify"],"kid":"test-key",
    "x":"HCkVNR7H6BAdImSpnd73A1TFPisSYhrgQPwwVN8nR-g","y":"AGOWOW9RctX_7OvRkQ1xESoGauEwa9dVuC8M8br1910",
    "d":"pXfD-pIgKMJ-Gk8LFNLVaD5h1FN2URD2Muie43OC5is"}]"#;
// The host's own key, for its admin keys: the server is given its public half alone.
const ADMIN_JWKS: &str = r#"[{"kty":"EC","crv":"P-256","alg":"ES256","key_ops":["sign"],"kid":"admin-key",
    "x":"9dHXiKjvLo3junUSPmPdzMsfWOxHXmB3WcMJddlIMA4","y":"brdsD4-vDG9Drs7hWMQykJaCAS4Q6cD-PBA2XUn4fT0",
    "d":"m8no4Js-kT5UuWJ-2JPhUXNjGBz6F1M2ubqIbJsh9VI"}]"#;

fn admin_keys() -> JwkKeys {
    JwkKeys::from_json(&Secret::new(ADMIN_JWKS.to_owned()), None).unwrap()
}

pub(crate) fn test_keys() -> JwkKeys {
    let admin = admin_keys().jwks().to_string();
    JwkKeys::from_json(&Secret::new(TEST_JWKS.to_owned()), Some(&admin)).unwrap()
}

/// The key that signs, for a token made by someone else's code.
fn signer(keys: &JwkKeys) -> EncodingKey {
    EncodingKey::from_ec_der(keys.signing.to_pkcs8_der().unwrap().as_bytes())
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
    assert_eq!((verified.claims, verified.admin), (claims(), false));
}

/// RFC 9068 section 4, what a resource server checks: the type, the issuer, the audience.
#[test]
fn an_access_token_is_held_to_its_type_issuer_and_audience() {
    let keys = test_keys();
    let es256 = |typ: Option<&str>, claims: serde_json::Value| {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some("test-key".to_owned());
        header.typ = typ.map(str::to_owned);
        Secret::new(jsonwebtoken::encode(&header, &claims, &signer(&keys)).unwrap())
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
    // Long past, which the service says, by its clock.
    assert!(with("exp", (-1).into()).is_ok());
    for missing in ["iss", "aud", "sub", "exp"] {
        let mut without = good.clone();
        without.as_object_mut().unwrap().remove(missing);
        let refused = keys.verify(&es256(Some("at+jwt"), without), ISS, AUD).unwrap_err();
        assert_eq!(refused, format!("missing {missing} claim"));
    }
    // RFC 7519 section 4.1 says what each claim's value is: one that is something else makes no token.
    for (name, value) in [
        ("exp", serde_json::json!("1")),
        ("exp", serde_json::json!(null)),
        ("sub", serde_json::json!(1)),
        ("aud", serde_json::json!(1)),
        ("aud", serde_json::json!([AUD, 1])),
        ("aud", serde_json::json!({ AUD: AUD })),
        ("iss", serde_json::json!([ISS])),
        ("nbf", serde_json::json!("1")),
    ] {
        let refused = with(name, value.clone()).unwrap_err();
        assert_eq!(refused, "token is malformed", "{name}: {value}");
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

/// A retired key kept as its public half, as the JWKS published it, beside the key that signs now: what it
/// signed is still good, it is still published, and it signs nothing, first in the list or not.
#[test]
fn a_retired_key_s_public_half_still_verifies_and_never_signs() {
    let old = test_keys();
    let token = old.sign(&claims()).unwrap();
    let retired = old.jwks()["keys"][0].clone();
    let new = JwkKeys::generate().unwrap();
    let new: Vec<Value> = serde_json::from_str(new.expose()).unwrap();
    let load = |keys: &[&Value]| JwkKeys::from_json(&Secret::new(serde_json::json!(keys).to_string()), None);
    for list in [[&new[0], &retired], [&retired, &new[0]]] {
        let keys = load(&list).unwrap();
        assert_eq!(keys.verify(&token, ISS, AUD).unwrap().claims, claims());
        let header = jsonwebtoken::decode_header(keys.sign(&claims()).unwrap().expose()).unwrap();
        assert_eq!(header.kid.as_deref(), new[0]["kid"].as_str());
        let published = keys.jwks()["keys"].clone();
        assert_eq!(published.as_array().unwrap().len(), 2);
        assert!(published.as_array().unwrap().contains(&retired));
    }
    let with = |name: &str, value: Value| {
        let mut key = retired.clone();
        key[name] = value;
        load(&[&new[0], &key])
    };
    assert!(with("key_ops", serde_json::json!(["verify"])).is_ok());
    // Meant to sign, and not able to; alone, so that nothing signs; for another use; and no key at all.
    let refused = with("key_ops", serde_json::json!(["sign", "verify"])).unwrap_err();
    assert!(refused.contains("test-key is to sign") && refused.contains("no private part (d)"));
    let refused = load(&[&retired]).unwrap_err();
    assert!(refused.contains("no signing key") && refused.contains("private part (d)"));
    assert!(with("use", "enc".into()).unwrap_err().contains("not for signatures"));
    let agrees = serde_json::json!(["deriveBits"]);
    assert!(with("key_ops", agrees).unwrap_err().contains("not for signatures"));
    assert!(with("x", "!".into()).unwrap_err().contains("no valid public part"));
    // A private part that is there is one, however empty.
    for d in ["".into(), Value::Null] {
        assert!(with("d", d).unwrap_err().contains("no valid private part"));
    }
}

/// RFC 8725 sections 3.9, 3.11 and 3.12: an admin key has a type of its own, is made for this server
/// alone, and is signed by the host's key and no other.
#[test]
fn an_admin_key_is_typed_signed_by_the_host_and_for_this_server_alone() {
    let (keys, host) = (test_keys(), admin_keys());
    let expires_at = Timestamp::from_second(1).unwrap();
    let key = host.admin_key(ISS, expires_at).unwrap();
    let header = jsonwebtoken::decode_header(key.expose()).unwrap();
    assert_eq!(
        (header.alg, header.kid.as_deref(), header.typ.as_deref()),
        (Algorithm::ES256, Some("admin-key"), Some("admin+jwt"))
    );
    let verified = keys.verify(&key, ISS, AUD).unwrap();
    assert!(verified.admin);
    assert_eq!(verified.claims["aud"], ISS);
    // Made for another server, or for more than this one.
    let other = host.admin_key("https://other.example", expires_at).unwrap();
    assert!(keys.verify(&other, ISS, AUD).unwrap_err().contains("aud"));
    let signed = |keys: &JwkKeys, kid: &str, typ: &str, claims: serde_json::Value| {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(kid.to_owned());
        header.typ = Some(typ.to_owned());
        Secret::new(jsonwebtoken::encode(&header, &claims, &signer(keys)).unwrap())
    };
    let good = serde_json::json!({"aud": ISS, "exp": 1});
    assert!(
        keys.verify(
            &signed(&host, "admin-key", "application/ADMIN+JWT", good.clone()),
            ISS,
            AUD
        )
        .unwrap()
        .admin
    );
    let two = serde_json::json!({"aud": [ISS, "https://other.example"], "exp": 1});
    let refused = keys.verify(&signed(&host, "admin-key", "admin+jwt", two), ISS, AUD);
    assert!(refused.unwrap_err().contains("alone"));
    for missing in ["aud", "exp"] {
        let mut without = good.clone();
        without.as_object_mut().unwrap().remove(missing);
        let refused = keys.verify(&signed(&host, "admin-key", "admin+jwt", without), ISS, AUD);
        assert_eq!(refused.unwrap_err(), format!("missing {missing} claim"));
        // Nor may its value be something else (RFC 7519 section 4.1).
        let mut other = good.clone();
        other[missing] = serde_json::json!({});
        let refused = keys.verify(&signed(&host, "admin-key", "admin+jwt", other), ISS, AUD);
        assert_eq!(refused.unwrap_err(), "token is malformed");
    }
    // The server's own key signs no admin key; the host's signs no access token, even if it claims
    // everything one has; and a server given no admin keys takes none.
    for forged in [
        signed(&keys, "test-key", "admin+jwt", good.clone()),
        signed(&keys, "admin-key", "admin+jwt", good.clone()),
        signed(&host, "admin-key", "at+jwt", serde_json::json!(claims())),
        signed(&host, "test-key", "at+jwt", serde_json::json!(claims())),
    ] {
        assert!(keys.verify(&forged, ISS, AUD).is_err());
    }
    let without = JwkKeys::from_json(&Secret::new(TEST_JWKS.to_owned()), None).unwrap();
    assert_eq!(without.verify(&key, ISS, AUD).unwrap_err(), "token is unverifiable");
}

/// No shared secret: HS256 is never taken, the classic confusion least of all (HS256 under the
/// published key's name, with that key as the secret).
#[test]
fn no_token_signed_with_a_secret_is_taken() {
    let keys = test_keys();
    let hs256 = |secret: &[u8], kid: Option<&str>, typ: &str| {
        let mut header = Header::new(Algorithm::HS256);
        header.kid = kid.map(str::to_owned);
        header.typ = Some(typ.to_owned());
        Secret::new(jsonwebtoken::encode(&header, &claims(), &EncodingKey::from_secret(secret).unwrap()).unwrap())
    };
    let published = serde_json::to_vec(&keys.jwks()["keys"][0]).unwrap();
    let host = serde_json::to_vec(&admin_keys().jwks()["keys"][0]).unwrap();
    for forged in [
        hs256(&published, Some("test-key"), "at+jwt"),
        hs256(&host, Some("admin-key"), "admin+jwt"),
        hs256(b"a-shared-secret-of-thirty-two-bytes-at-least", None, "admin+jwt"),
    ] {
        assert_eq!(keys.verify(&forged, ISS, AUD).unwrap_err(), "token is unverifiable");
    }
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
}

#[test]
fn unsafe_keys_are_refused_without_being_quoted() {
    let refuse =
        |jwks: &str, admin: Option<&str>| JwkKeys::from_json(&Secret::new(jwks.to_owned()), admin).unwrap_err();
    assert!(refuse("not json", None).contains("JSON"));
    assert!(refuse(r#"[{"kty":"oct","kid":"shared","k":"c2VjcmV0"}]"#, None).contains("ES256 only"));
    assert!(refuse(&TEST_JWKS.replace(r#""sign","verify""#, r#""verify""#), None).contains("no signing key"));
    assert!(refuse(&TEST_JWKS.replace("HCkV", "ICkV"), None).contains("public half"));
    // The admin keys: a JWK Set of public EC P-256 keys, each named, none with its private part.
    let public = admin_keys().jwks();
    let set = |key: serde_json::Value| serde_json::json!({ "keys": [key] }).to_string();
    let with = |name: &str, value: serde_json::Value| {
        let mut key = public["keys"][0].clone();
        key[name] = value;
        refuse(TEST_JWKS, Some(&set(key)))
    };
    assert!(refuse(TEST_JWKS, Some("a-shared-secret")).contains("JWK Set"));
    assert!(refuse(TEST_JWKS, Some(&public["keys"].to_string())).contains("JWK Set"));
    assert!(with("kid", "".into()).contains("no kid"));
    assert!(with("kty", "oct".into()).contains("EC P-256"));
    assert!(with("x", "!".into()).contains("public part"));
    assert!(with("y", public["keys"][0]["x"].clone()).contains("public part"));
    let private = with("d", "m8no4Js-kT5UuWJ-2JPhUXNjGBz6F1M2ubqIbJsh9VI".into());
    assert!(private.contains("public half only") && !private.contains("m8no4Js"));
    let twice = serde_json::json!({ "keys": [public["keys"][0], public["keys"][0]] }).to_string();
    assert!(refuse(TEST_JWKS, Some(&twice)).contains("two admin keys"));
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
