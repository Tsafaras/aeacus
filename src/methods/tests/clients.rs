#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::json;

use super::*;

/// A point of P-256: the key nobody holds.
fn key() -> Value {
    json!({"kty": "EC", "crv": "P-256", "x": NOBODY_X, "y": NOBODY_Y})
}

#[test]
fn a_client_s_key_is_a_public_p256_key_and_kept_as_its_four_members() {
    let mut sent = key();
    sent["kid"] = json!("2026-12");
    sent["alg"] = json!("ES256");
    sent["use"] = json!("sig");
    assert_eq!(public_key(&sent).unwrap(), key());
    let refused = |change: &dyn Fn(&mut Value)| {
        let mut sent = key();
        change(&mut sent);
        public_key(&sent).unwrap_err().code
    };
    for change in [
        &(|key: &mut Value| key["d"] = json!("private")) as &dyn Fn(&mut Value),
        &|key| key["crv"] = json!("P-384"),
        &|key| key["kty"] = json!("RSA"),
        &|key| key["alg"] = json!("RS256"),
        &|key| key["use"] = json!("enc"),
        &|key| key["x"] = json!("AAAA"),
        &|key| key["y"] = key["x"].clone(),
    ] {
        assert_eq!(refused(change), Some("invalid_request"));
    }
}

#[test]
fn a_form_has_each_parameter_once_and_an_empty_one_is_none() {
    let form = Form::parse(b"grant_type=client_credentials&scope=&resource=a&resource=b").unwrap();
    assert_eq!(form.get("grant_type"), Some("client_credentials"));
    assert_eq!(form.get("scope"), None);
    assert_eq!(form.all("resource").collect::<Vec<_>>(), ["a", "b"]);
    let twice = Form::parse(b"grant_type=a&grant_type=a").err().unwrap();
    assert_eq!(twice.code, Some("invalid_request"));
}

/// Read in a moment, however many parameters a body has room for: held each to all before it, these would
/// take a processor a minute.
#[test]
fn a_form_of_many_parameters_is_read_at_once() {
    let many: Vec<String> = (0..100_000).map(|at| format!("{at:x}")).collect();
    let started = std::time::Instant::now();
    assert!(Form::parse(many.join("&").as_bytes()).is_ok());
    assert!(started.elapsed().as_secs() < 10);
}

#[test]
fn a_scope_is_plain_words() {
    assert_eq!(asked_scope(None).unwrap(), None);
    assert_eq!(
        asked_scope(Some("read deploy:prod")).unwrap(),
        Some(vec!["read".to_owned(), "deploy:prod".to_owned()])
    );
    for bad in ["Read", "read  deploy", "read\"", &"a".repeat(65)] {
        assert_eq!(asked_scope(Some(bad)).unwrap_err().code, Some("invalid_scope"), "{bad}");
    }
}

#[test]
fn unsafe_settings_are_refused() {
    let with = |change: &dyn Fn(&mut ClientSettings)| {
        let mut settings = ClientSettings::new(&["read"]);
        change(&mut settings);
        settings.check()
    };
    assert!(with(&|_| {}).is_ok());
    assert!(with(&|settings| settings.issuers = vec!["https://gitlab.com".to_owned()]).is_ok());
    for change in [
        &(|settings: &mut ClientSettings| settings.keys = false) as &dyn Fn(&mut ClientSettings),
        &|settings| settings.scopes = vec!["Read".to_owned()],
        &|settings| settings.scopes = vec!["read".to_owned(), "read".to_owned()],
        &|settings| settings.issuers = vec!["http://gitlab.com".to_owned()],
        &|settings| settings.issuers = vec!["https://gitlab.com?a".to_owned()],
        &|settings| settings.issuers = vec!["https://a.test".to_owned(), "https://a.test".to_owned()],
        &|settings| settings.timeout = Duration::seconds(0),
        &|settings| settings.most = 0,
    ] {
        assert!(with(change).is_err());
    }
}

#[test]
fn a_token_is_read_before_it_is_verified_only_whole() {
    let payload = URL_SAFE_NO_PAD.encode(br#"{"sub":"x"}"#);
    assert_eq!(unverified(&format!("h.{payload}.s")).unwrap()["sub"], "x");
    for token in ["", "h.p", &format!("h.{payload}.s.t"), "h.!.s"] {
        assert!(unverified(token).is_none(), "{token}");
    }
}

#[test]
fn an_assertion_is_es256_typed_as_a_client_s_or_not_at_all() {
    // A token of another algorithm, or typed as another kind, is refused before its signature.
    let none = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#),
        URL_SAFE_NO_PAD.encode(b"{}")
    );
    assert_eq!(verify_assertion(&none, &key()).unwrap_err(), "malformed");
    let hs = format!(
        "{}.{}.c2ln",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256"}"#),
        URL_SAFE_NO_PAD.encode(b"{}")
    );
    assert_eq!(verify_assertion(&hs, &key()).unwrap_err(), "wrong_algorithm");
    let typed = |typ: &str| {
        let header = URL_SAFE_NO_PAD.encode(json!({"alg": "ES256", "typ": typ}).to_string());
        format!("{header}.{}.c2ln", URL_SAFE_NO_PAD.encode(b"{}"))
    };
    assert_eq!(verify_assertion(&typed("at+jwt"), &key()).unwrap_err(), "wrong_type");
    for typ in [
        "JWT",
        "client-authentication+jwt",
        "application/client-authentication+jwt",
    ] {
        assert_eq!(
            verify_assertion(&typed(typ), &key()).unwrap_err(),
            "bad_signature",
            "{typ}"
        );
    }
}
