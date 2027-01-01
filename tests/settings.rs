//! The settings a host reads from its own configuration: each type from TOML text and from JSON, to
//! the same value, with the defaults of the one made in code.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fmt::Debug;
use std::time::Duration;

use aeacus::{
    AuthConfig, ClientSettings, EmailCodeSettings, MagicLinkSettings, OidcSettings, PasskeySettings, Settings, SignUp,
    TotpSettings,
};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// The settings read from JSON and from the same as TOML text: one value, or one refusal.
fn read<T: DeserializeOwned + Debug>(settings: Value) -> Result<T, String> {
    let json = serde_json::from_value::<T>(settings.clone()).map_err(|error| error.to_string());
    let text = toml::to_string(&settings).unwrap();
    let toml = toml::from_str::<T>(&text).map_err(|error| error.to_string());
    match (json, toml) {
        (Ok(json), Ok(toml)) => {
            assert_eq!(format!("{json:?}"), format!("{toml:?}"));
            Ok(toml)
        }
        (Err(json), Err(_)) => Err(json),
        (json, toml) => panic!("JSON and TOML disagree on {settings}: {json:?}, {toml:?}"),
    }
}

/// What is read is what the code makes.
fn same<T: Debug>(read: &T, made: &T) {
    assert_eq!(format!("{read:?}"), format!("{made:?}"));
}

#[test]
fn the_core_settings_are_read_over_their_defaults() {
    let made = AuthConfig::new(
        "https://example.com/auth/v1",
        "https://example.com",
        "https://api.example.com",
    );
    // A file as a host writes it: the three it must name, and no more.
    let file = r#"
        issuer = "https://example.com/auth/v1"
        site_url = "https://example.com"
        audience = "https://api.example.com"
    "#;
    let config: AuthConfig = toml::from_str(file).unwrap();
    same(&config, &made);
    assert_eq!(config.validate(), Ok(()));

    let named = json!({
        "issuer": "https://example.com/auth/v1",
        "site_url": "https://example.com",
        "audience": "https://api.example.com",
    });
    let with = |name: &str, value: Value| {
        let mut settings = named.clone();
        settings[name] = value;
        read::<AuthConfig>(settings)
    };
    same(&read::<AuthConfig>(named.clone()).unwrap(), &made);
    // Lengths of time are whole seconds; one that may be absent is named the same way.
    let config = with("session_lifetime", json!(86_400)).unwrap();
    assert_eq!(config.session_lifetime, Some(Duration::from_hours(24)));
    assert_eq!(config.client_id(), "https://example.com");
    assert_eq!(with("client_id", json!("app")).unwrap().client_id(), "app");
    let config = with("redirect_allow_list", json!(["https://*.example.com/**"])).unwrap();
    assert!(config.redirect_allow_list[0].matches("https://app.example.com/landing"));

    assert_eq!(made.sign_up, SignUp::Public);
    let config = with("sign_up", json!("invitation")).unwrap();
    assert_eq!(config.sign_up, SignUp::Invitation);
    // Neither on nor off says who.
    assert!(with("sign_up", json!(true)).is_err());

    // A pattern the code refuses is refused here; so are a misspelt field and one left out.
    assert!(with("redirect_allow_list", json!(["https://[ab].example.com"])).is_err());
    assert!(
        with("acess_token_lifetime", json!(600))
            .unwrap_err()
            .contains("unknown field")
    );
    // What `validate` refuses is read, and refused where a service is made, by `validate`: a value
    // that isn't safe, and one of the three with no default left out.
    for (name, said) in [("issuer", "issuer"), ("site_url", "site URL"), ("audience", "audience")] {
        let mut settings = named.clone();
        settings.as_object_mut().unwrap().remove(name);
        assert!(
            read::<AuthConfig>(settings)
                .unwrap()
                .validate()
                .unwrap_err()
                .contains(said)
        );
    }
    assert!(
        with("issuer", json!("https://example.com/"))
            .unwrap()
            .validate()
            .is_err()
    );
    let unsafe_one = with("access_token_lifetime", json!(5)).unwrap();
    assert!(unsafe_one.validate().unwrap_err().contains("access token"));
    // No length of time is negative, and none too long passes for a short one.
    for name in ["expired_retention", "session_lifetime"] {
        assert!(with(name, json!(-1)).unwrap_err().contains("`-1`"));
        let endless = with(name, json!(i64::MAX)).unwrap().validate();
        assert!(endless.unwrap_err().contains("seconds"));
    }
}

#[test]
fn each_method_s_settings_are_read_over_their_defaults() {
    same(
        &read::<EmailCodeSettings>(json!({})).unwrap(),
        &EmailCodeSettings::default(),
    );
    let code = read::<EmailCodeSettings>(json!({ "attempts": 3 })).unwrap();
    same(
        &code,
        &EmailCodeSettings {
            attempts: 3,
            ..EmailCodeSettings::default()
        },
    );
    let long = read::<EmailCodeSettings>(json!({ "lifetime": 6000 })).unwrap();
    assert!(long.validate().unwrap_err().contains("lifetime"));
    assert!(
        read::<EmailCodeSettings>(json!({ "tries": 3 }))
            .unwrap_err()
            .contains("unknown field")
    );

    same(
        &read::<MagicLinkSettings>(json!({})).unwrap(),
        &MagicLinkSettings::default(),
    );
    let link = read::<MagicLinkSettings>(json!({ "code_lifetime": 60 })).unwrap();
    assert_eq!(link.code_lifetime, Duration::from_secs(60));
    assert_eq!(link.lifetime, MagicLinkSettings::default().lifetime);
    let long = read::<MagicLinkSettings>(json!({ "lifetime": 6000 })).unwrap();
    assert!(long.validate().unwrap_err().contains("lifetime"));
    assert!(
        read::<MagicLinkSettings>(json!({ "life": 60 }))
            .unwrap_err()
            .contains("unknown field")
    );

    same(
        &read::<TotpSettings>(json!({ "issuer": "Example" })).unwrap(),
        &TotpSettings::new("Example"),
    );
    assert!(
        read::<TotpSettings>(json!({ "issuer": "Example", "required": true }))
            .unwrap()
            .required
    );
    assert!(read::<TotpSettings>(json!({})).unwrap_err().contains("issuer"));
    let many = read::<TotpSettings>(json!({ "issuer": "Example", "attempts": 50 })).unwrap();
    assert!(many.validate().unwrap_err().contains("tries"));
    assert!(
        read::<TotpSettings>(json!({ "issuer": "Example", "digits": 8 }))
            .unwrap_err()
            .contains("unknown field")
    );

    let site = json!({ "rp_id": "example.com", "origins": ["https://example.com"] });
    same(
        &read::<PasskeySettings>(site.clone()).unwrap(),
        &PasskeySettings::new("example.com", &["https://example.com"]),
    );
    let mut shown = site.clone();
    shown["rp_name"] = json!("Example");
    shown["framed_by"] = json!(["https://partner.example"]);
    let shown = read::<PasskeySettings>(shown).unwrap();
    assert_eq!(shown.rp_name.as_deref(), Some("Example"));
    assert_eq!(shown.framed_by, ["https://partner.example"]);
    assert!(
        read::<PasskeySettings>(json!({ "rp_id": "example.com" }))
            .unwrap_err()
            .contains("origins")
    );
    assert!(
        read::<PasskeySettings>(json!({ "origins": ["https://example.com"] }))
            .unwrap_err()
            .contains("rp_id")
    );
    let mut misspelt = site;
    misspelt["timeout"] = json!(300);
    assert!(read::<PasskeySettings>(misspelt).unwrap_err().contains("unknown field"));

    same(
        &read::<OidcSettings>(json!({})).unwrap(),
        &OidcSettings::new(Vec::new()),
    );
    assert_eq!(
        read::<OidcSettings>(json!({ "timeout": 5 })).unwrap().timeout,
        Duration::from_secs(5)
    );
    // A provider has a client secret: none is read.
    assert!(
        read::<OidcSettings>(json!({ "providers": [] }))
            .unwrap_err()
            .contains("unknown field")
    );

    same(&read::<ClientSettings>(json!({})).unwrap(), &ClientSettings::new(&[]));
    let clients = read::<ClientSettings>(json!({ "scopes": ["deploy", "read"] })).unwrap();
    same(&clients, &ClientSettings::new(&["deploy", "read"]));
    assert!(
        read::<ClientSettings>(json!({ "scope": ["deploy"] }))
            .unwrap_err()
            .contains("unknown field")
    );
}

/// A file of the test's own, in a folder of its own, with what else is in it.
fn file(text: &str, others: &[(&str, &str)]) -> std::path::PathBuf {
    let folder = std::env::temp_dir().join(format!("aeacus-settings-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&folder).unwrap();
    for (name, text) in others.iter().chain(&[("aeacus.toml", text)]) {
        std::fs::write(folder.join(name), text).unwrap();
    }
    folder.join("aeacus.toml")
}

const AUTH: &str = r#"
[auth]
issuer = "https://example.com/auth/v1"
site_url = "https://example.com"
audience = "https://api.example.com"
"#;

#[test]
fn one_file_has_every_setting() {
    let least = Settings::read(file(AUTH, &[])).unwrap();
    same(
        &least.auth,
        &AuthConfig::new(
            "https://example.com/auth/v1",
            "https://example.com",
            "https://api.example.com",
        ),
    );
    same(&least.email_code, &EmailCodeSettings::default());
    same(&least.magic_link, &MagicLinkSettings::default());
    same(&least.oidc, &OidcSettings::new(Vec::new()));
    same(&least.clients, &ClientSettings::new(&[]));
    assert!(least.passkeys.is_none() && least.totp.is_none());

    let whole = format!(
        r#"{AUTH}
        [emails]
        app_name = "Acme"
        language = "EL"
        [emails.en.words]
        passkeys = "Security key"
        [emails.pt-BR.code]
        intro = "O seu código:"
        [emails.layout]
        file = "layout.html"
        [email_code]
        attempts = 3
        [magic_link]
        lifetime = 300
        [passkeys]
        rp_id = "example.com"
        origins = ["https://example.com"]
        [totp]
        issuer = "Acme"
        [oidc]
        timeout = 5
        [clients]
        scopes = ["read"]
        "#
    );
    let path = file(&whole, &[]);
    let all = Settings::read(&path).unwrap();
    assert_eq!(all.emails.app_name.as_deref(), Some("Acme"));
    assert_eq!(all.emails.language.unwrap().as_str(), "el");
    assert_eq!(all.emails.texts["en"]["words"]["passkeys"], "Security key");
    assert_eq!(all.emails.texts["pt-BR"]["code"]["intro"], "O seu código:");
    // A relative path starts at the file's folder, wherever the process runs.
    assert_eq!(all.emails.folder, path.parent().unwrap());
    assert_eq!(all.email_code.attempts, 3);
    assert_eq!(all.magic_link.lifetime, Duration::from_mins(5));
    assert_eq!(all.passkeys.unwrap().rp_id, "example.com");
    assert_eq!(all.totp.unwrap().issuer, "Acme");
    assert_eq!(all.oidc.timeout, Duration::from_secs(5));
    same(&all.clients, &ClientSettings::new(&["read"]));
}

/// The place is told, and never the line as it is written: a client's secret may be on it by mistake.
#[test]
fn a_file_that_can_t_be_read_says_where() {
    for (added, line, said) in [
        ("[email_codes]\nattempts = 3", 6, "unknown field `email_codes`"),
        ("[email_code]\nattemps = 3", 7, "unknown field `attemps`"),
        ("[totp]\nrequired = true", 6, "missing field `issuer`"),
        ("[emails]\napp_nme = \"Acme\"", 6, "emails.app_nme: invalid type"),
        ("[emails]\nlanguage = \"English!\"", 7, "not a language tag"),
        ("[emails.layout]\nhtm = \"x\"", 7, "unknown field `htm`"),
        ("[emails.en]\ncode = \"x\"", 6, "emails.en: invalid type"),
        (
            "[oidc]\nproviders = [{ name = \"corp\", client_secret = \"hunter2\" }]",
            7,
            "unknown field `providers`",
        ),
    ] {
        let path = file(&format!("{AUTH}{added}\n"), &[]);
        let refused = Settings::read(&path).unwrap_err();
        let place = format!("{}:{line}: ", path.display());
        assert!(refused.starts_with(&place) && refused.contains(said), "{refused}");
        assert!(!refused.contains("hunter2"), "{refused}");
    }
    let refused = Settings::read(file("[emails]\n", &[])).unwrap_err();
    assert!(refused.contains("missing field `auth`"), "{refused}");
    let refused = Settings::read("nowhere/aeacus.toml").unwrap_err();
    assert!(refused.starts_with("nowhere/aeacus.toml: "), "{refused}");
}
