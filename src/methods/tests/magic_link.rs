use super::*;

#[test]
fn a_link_s_token_is_random_and_has_its_shape() {
    let token = new_token().unwrap();
    assert_eq!(token.expose().len(), 56);
    assert!(token.expose().chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(token, new_token().unwrap());
}

#[test]
fn unsafe_settings_are_refused() {
    let good = MagicLinkSettings::default();
    let check = |settings: MagicLinkSettings| settings.validate();
    assert_eq!(check(good), Ok(()));
    let short = MagicLinkSettings {
        lifetime: Duration::from_secs(0),
        ..good
    };
    assert!(check(short).unwrap_err().contains("link lifetime"));
    let long = MagicLinkSettings {
        code_lifetime: Duration::from_hours(2),
        ..good
    };
    assert!(check(long).unwrap_err().contains("code lifetime"));
    let limit = |seconds| MagicLinkSettings {
        code_lifetime: Duration::from_secs(seconds),
        ..good
    };
    assert_eq!(check(limit(600)), Ok(()));
    assert!(check(limit(601)).is_err());
    let link = |seconds| MagicLinkSettings {
        lifetime: Duration::from_secs(seconds),
        ..good
    };
    assert_eq!(check(link(600)), Ok(()));
    assert!(check(link(601)).unwrap_err().contains("link lifetime"));
    let template = EmailTemplate::new("Sign in", "{{ code }}", &["code"]).unwrap();
    assert!(
        fits(&template, VARIABLES, &["link"])
            .unwrap_err()
            .contains("{{ code }}")
    );
    let template = EmailTemplate::new("Sign in", "{{ email }}", VARIABLES).unwrap();
    assert!(
        fits(&template, VARIABLES, &["link"])
            .unwrap_err()
            .contains("{{ link }}")
    );
}
