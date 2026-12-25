#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::json;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use super::*;

/// A point of P-256: the key nobody holds.
fn key() -> Value {
    json!({"kty": "EC", "crv": "P-256", "x": NOBODY_X, "y": NOBODY_Y})
}

#[test]
fn a_time_is_read_as_rfc_3339_writes_it_and_no_other_way() {
    let noon = 1_798_200_000_000_000;
    for (text, micros) in [
        ("2026-12-25T12:00:00Z", noon),
        ("2026-12-25t12:00:00z", noon),
        ("2026-12-25 12:00:00Z", noon),
        ("2026-12-25T14:00:00+02:00", noon),
        ("2026-12-24T12:01:00-23:59", noon),
        ("2026-12-25T12:00:00-00:00", noon),
        ("2026-12-25T12:00:00.5Z", noon + 500_000),
        ("2026-12-25T12:00:00.123456Z", noon + 123_456),
        // Any number of digits: those past the ninth are dropped.
        ("2026-12-25T12:00:00.1234569999999+00:00", noon + 123_456),
        ("2028-02-29T00:00:00Z", 1_835_395_200_000_000),
        // A leap second is the one before it.
        ("2026-12-25T11:59:60Z", noon - 1_000_000),
        ("9999-12-30T22:00:00.999999999Z", Timestamp::MAX.as_microsecond()),
    ] {
        assert_eq!(rfc3339(text).map(Timestamp::as_microsecond), Some(micros), "{text:?}");
    }
    for text in [
        "",
        "tomorrow",
        "1798200000",
        "2026-12-25",
        "2026-12-25T12:00:00",
        // What `jiff` takes besides: forms of ISO 8601, and of others.
        "20261225T120000Z",
        "2026-12-25T120000Z",
        "2026-12-25T12:00Z",
        "2026-12-25T12Z",
        "+002026-12-25T12:00:00Z",
        "2026-12-25T12:00:00,5Z",
        "2026-12-25T12:00:00+0200",
        "2026-12-25T12:00:00+02",
        "2026-12-25T12:00:00+02:00:30",
        "2026-12-25T12:00:00+24:00",
        "2026-12-25T12:00:00Z[UTC]",
        // A minus is a hyphen, not U+2212.
        "2026-12-25T12:00:00\u{2212}02:00",
        "2026-12-25T12:00:00.Z",
        "2026-12-25T12:00:00 Z",
        " 2026-12-25T12:00:00Z",
        "2026-12-25T12:00:00Z ",
        "2026-12-25T12:00:0\u{662}Z",
        "2026-02-29T12:00:00Z",
        "2026-13-01T12:00:00Z",
        "2026-12-25T24:00:00Z",
        "2026-12-25T12:60:00Z",
        "2026-12-25T12:00:61Z",
        "2026-12-25T12:00:00+02:60",
        // Past the last time there is.
        "9999-12-30T22:00:01Z",
        "9999-12-31T23:59:59Z",
    ] {
        assert_eq!(rfc3339(text), None, "{text:?}");
    }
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
        &|settings| settings.timeout = Duration::from_secs(0),
        &|settings| settings.most = 0,
    ] {
        assert!(with(change).is_err());
    }
}

#[test]
fn an_assertion_is_es256_typed_as_a_client_s_or_not_at_all() {
    let why = |token: &str| verify_assertion(&Token::read(token).unwrap(), &key()).unwrap_err();
    // A token of another algorithm, or typed as another kind, is refused before its signature.
    let none = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#),
        URL_SAFE_NO_PAD.encode(b"{}")
    );
    assert_eq!(why(&none), "wrong_algorithm");
    let hs = format!(
        "{}.{}.c2ln",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256"}"#),
        URL_SAFE_NO_PAD.encode(b"{}")
    );
    assert_eq!(why(&hs), "wrong_algorithm");
    let typed = |typ: &str| {
        let header = URL_SAFE_NO_PAD.encode(json!({"alg": "ES256", "typ": typ}).to_string());
        format!("{header}.{}.c2ln", URL_SAFE_NO_PAD.encode(b"{}"))
    };
    assert_eq!(why(&typed("at+jwt")), "wrong_type");
    for typ in [
        "JWT",
        "client-authentication+jwt",
        "application/client-authentication+jwt",
    ] {
        assert_eq!(why(&typed(typ)), "bad_signature", "{typ}");
    }
}
