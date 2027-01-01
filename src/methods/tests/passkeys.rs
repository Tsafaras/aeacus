use super::*;

#[test]
fn settings_are_refused_unless_every_origin_is_secure_and_of_the_site_s_id() {
    let made = |rp_id: &str, origins: &[&str]| PasskeySettings::new(rp_id, origins).site().map(|_| ());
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
    assert!(made("", &["https://example.com"]).is_err());
    assert!(made("127.0.0.1", &["https://127.0.0.1"]).is_err());
}

#[test]
fn a_challenge_is_good_for_five_to_ten_minutes() {
    let with = |seconds| {
        let settings = PasskeySettings {
            lifetime: Duration::from_secs(seconds),
            ..PasskeySettings::new("example.com", &["https://example.com"])
        };
        settings.site().map(|_| ())
    };
    assert!(with(299).is_err());
    assert!(with(300).is_ok());
    assert!(with(600).is_ok());
    assert!(with(601).is_err());
}

/// An origin is compared as it is (section 13.4.9), so it is kept as a browser writes one, however it is named.
#[test]
fn an_origin_is_kept_as_a_browser_writes_it() {
    let named = ["https://Example.com:443/", "https://login.example.com:8443"];
    let settings = PasskeySettings {
        framed_by: vec!["HTTPS://partner.example.test:443".to_owned()],
        ..PasskeySettings::new("example.com", &named)
    };
    let site = settings.site().unwrap();
    assert_eq!(site.origins, ["https://example.com", "https://login.example.com:8443"]);
    assert_eq!(site.framed_by, ["https://partner.example.test"]);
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

/// The standard's own answers (WebAuthn section 16), as `tests/each/passkeys.rs` has them.
const VECTORS: &str = include_str!("../../../tests/common/webauthn-vectors.json");

pub(super) fn unhex(hex: &str) -> Vec<u8> {
    let digits: Vec<char> = hex.chars().filter(|digit| !digit.is_whitespace()).collect();
    let byte = |pair: &[char]| u8::from_str_radix(&pair.iter().collect::<String>(), 16).unwrap();
    digits.chunks(2).map(byte).collect()
}

/// Every vector: its section, and what its registration (`true`) or its sign-in has by a name.
pub(super) fn vectors() -> Vec<(String, impl Fn(bool, &str) -> Vec<u8>)> {
    let mut printed: Value = serde_json::from_str(VECTORS).unwrap();
    let vectors = std::mem::take(printed["vectors"].as_array_mut().unwrap());
    let vector = |vector: Value| {
        let section = vector["section"].as_str().unwrap().to_owned();
        let named = move |made: bool, name: &str| {
            let ceremony = if made { "registration" } else { "authentication" };
            unhex(vector[ceremony][name].as_str().unwrap())
        };
        (section, named)
    };
    vectors.into_iter().map(vector).collect()
}

/// Whether what reads some bytes refuses them cut short anywhere, and with each byte after, and never panics,
/// whichever byte of them is changed and to what.
pub(super) fn holds(good: &[u8], reads: impl Fn(&[u8]) -> bool) {
    assert!(reads(good));
    for end in 0..good.len() {
        assert!(!reads(&good[..end]), "cut short at {end}");
    }
    let mut changed = good.to_vec();
    for after in 0..=u8::MAX {
        changed.push(after);
        assert!(!reads(&changed), "{after} after its end");
        changed.pop();
    }
    for at in 0..good.len() {
        for byte in 0..=u8::MAX {
            changed[at] = byte;
            reads(&changed);
        }
        changed[at] = good[at];
    }
}
