use super::*;

#[test]
fn settings_are_refused_unless_every_origin_is_secure_and_of_the_site_s_id() {
    let made = |rp_id: &str, origins: &[&str]| PasskeySettings::new(rp_id, origins).webauthn().map(|_| ());
    assert!(made("example.com", &["https://example.com"]).is_ok());
    assert!(
        made(
            "example.com",
            &["https://example.com", "https://login.example.com:8443"]
        )
        .is_ok()
    );
    assert!(made("localhost", &["http://localhost:8080"]).is_ok());
    // No origin, plain HTTP off localhost, a path, another site's domain, an id longer than the domain.
    assert!(made("example.com", &[]).is_err());
    assert!(made("example.com", &["http://example.com"]).is_err());
    assert!(made("example.com", &["https://example.com/app"]).is_err());
    assert!(made("example.com", &["https://example.com", "https://example.org"]).is_err());
    assert!(made("login.example.com", &["https://example.com"]).is_err());
    assert!(made("example.com", &["https://notexample.com"]).is_err());
    assert!(made("example.com", &["not a url"]).is_err());
}

#[test]
fn a_challenge_is_good_for_five_to_ten_minutes() {
    let with = |seconds| {
        let settings = PasskeySettings {
            lifetime: Duration::seconds(seconds),
            ..PasskeySettings::new("example.com", &["https://example.com"])
        };
        settings.webauthn().map(|_| ())
    };
    assert!(with(299).is_err());
    assert!(with(300).is_ok());
    assert!(with(600).is_ok());
    assert!(with(601).is_err());
}

#[test]
fn nobody_s_record_is_a_passkey_of_the_credential_asked_for() {
    let id = URL_SAFE_NO_PAD.encode([7u8; 16]);
    let passkey: Passkey = serde_json::from_value(nobody(&id)).unwrap();
    assert_eq!(passkey.cred_id().as_slice(), [7u8; 16].as_slice());
}

#[test]
fn a_name_is_one_to_sixty_four_characters_and_no_control() {
    assert_eq!(name_of(Some("  Laptop  ".to_owned())).unwrap(), "Laptop");
    assert_eq!(name_of(Some("é".repeat(64))).unwrap().chars().count(), 64);
    for refused in [
        None,
        Some(String::new()),
        Some("   ".to_owned()),
        Some("a\nb".to_owned()),
        Some("x".repeat(65)),
    ] {
        assert!(name_of(refused).is_err());
    }
}
