use super::*;
use crate::core::audit::AuditEntry;
use crate::core::error::StoreError;
use crate::methods::oidc::store::{Answered, Flow, LinkAnswered};
use crate::store::{Grant, Link, Linked};

/// A store never reached: the settings are checked before anything is kept.
struct Nowhere;

#[async_trait]
impl OidcStore for Nowhere {
    async fn save_flow(&self, _: &NewFlow, _: Timestamp) -> Result<(), StoreError> {
        Ok(())
    }
    async fn flow(&self, _: &Secret<String>) -> Result<Option<Flow>, StoreError> {
        Ok(None)
    }
    async fn issue_code(
        &self,
        _: &Secret<String>,
        _: &Secret<String>,
        _: &Account,
        _: Timestamp,
        _: AuditEntry,
    ) -> Result<bool, StoreError> {
        Ok(false)
    }
    async fn answered(&self, _: &Secret<String>) -> Result<Option<Answered>, StoreError> {
        Ok(None)
    }
    async fn redeem(&self, _: &Secret<String>, _: Link, _: Grant, _: Timestamp) -> Result<Option<Linked>, StoreError> {
        Ok(None)
    }
    async fn end_reused(&self, _: &Secret<String>, _: Timestamp) -> Result<u64, StoreError> {
        Ok(0)
    }
    async fn save_link(&self, _: &NewLink, _: Timestamp) -> Result<(), StoreError> {
        Ok(())
    }
    async fn start_link(
        &self,
        _: &Secret<String>,
        _: &str,
        _: &Secret<String>,
        _: &Secret<String>,
        _: Timestamp,
    ) -> Result<Option<Uuid>, StoreError> {
        Ok(None)
    }
    async fn answered_link(&self, _: &Secret<String>) -> Result<Option<LinkAnswered>, StoreError> {
        Ok(None)
    }
    async fn add_linked(
        &self,
        _: &Secret<String>,
        _: Uuid,
        _: Uuid,
        _: &str,
        _: Timestamp,
        _: AuditEntry,
    ) -> Result<Option<Identity>, StoreError> {
        Ok(None)
    }
    async fn delete_expired_flows(&self, _: Timestamp, _: Timestamp, _: u32) -> Result<u64, StoreError> {
        Ok(0)
    }
}

fn secret() -> Secret<String> {
    Secret::new("a-client-secret".to_owned())
}

fn made(providers: Vec<Provider>) -> Result<Oidc, String> {
    Oidc::new(Arc::new(Nowhere), OidcSettings::new(providers))
}

#[test]
fn the_presets_are_safe_settings() {
    let presets = vec![
        Provider::google("id", secret()),
        Provider::gitlab("id", secret()),
        Provider::github("id", secret()),
    ];
    assert!(made(presets).is_ok());
    // GitHub's own parameter for a flow that proves a user again; the weaker proof stays off.
    let github = Provider::github("id", secret());
    let picker = ("prompt".to_owned(), "select_account".to_owned());
    assert_eq!(
        (github.weak_proof_again, github.again_parameters),
        (false, vec![picker.clone()])
    );
    // Google's, for a sign-in: the account is picked every time.
    assert_eq!(Provider::google("id", secret()).sign_in_parameters, vec![picker]);
    // A host turns it on for a provider with no ID token.
    assert!(
        made(vec![Provider {
            weak_proof_again: true,
            ..Provider::github("id", secret())
        }])
        .is_ok()
    );
}

#[test]
fn unsafe_settings_are_refused() {
    let at = |issuer: &str| Provider::openid_connect("corp", issuer, "id", secret());
    let refusals = [
        made(Vec::new()),
        // Calls go over HTTPS only.
        made(vec![at("http://idp.example.test")]),
        made(vec![at("https://idp.example.test?tenant=1")]),
        made(vec![at("not a URL")]),
        made(vec![Provider::google("", secret())]),
        made(vec![Provider::google("id", Secret::new(String::new()))]),
        made(vec![
            Provider::google("id", secret()),
            Provider::google("other", secret()),
        ]),
        made(vec![Provider {
            name: "Has Spaces".to_owned(),
            ..Provider::google("id", secret())
        }]),
        made(vec![Provider {
            scopes: vec!["email".to_owned()],
            ..Provider::google("id", secret())
        }]),
        // What the crate sends is not the host's to send again.
        made(vec![Provider {
            again_parameters: vec![("state".to_owned(), "fixed".to_owned())],
            ..Provider::github("id", secret())
        }]),
        made(vec![Provider {
            sign_in_parameters: vec![("nonce".to_owned(), "fixed".to_owned())],
            ..Provider::google("id", secret())
        }]),
        made(vec![Provider {
            again_parameters: vec![("max_age".to_owned(), "3600".to_owned())],
            ..Provider::google("id", secret())
        }]),
    ];
    for refused in refusals {
        assert!(refused.is_err());
    }
    let mut settings = OidcSettings::new(vec![Provider::google("id", secret())]);
    settings.lifetime = Duration::from_secs(3600);
    assert!(Oidc::new(Arc::new(Nowhere), settings).is_err());
    let mut settings = OidcSettings::new(vec![Provider::google("id", secret())]);
    settings.roots = Some("no certificate".to_owned());
    assert!(Oidc::new(Arc::new(Nowhere), settings).is_err());
}

#[test]
fn the_nonce_is_neither_the_key_nor_its_challenge() {
    let key = Secret::new("ab".repeat(32));
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(key.expose().as_bytes()));
    let nonce = nonce_of(&key);
    assert_ne!(&nonce, key.expose());
    assert_ne!(nonce, challenge);
    assert_eq!(nonce, nonce_of(&key));
}

#[test]
fn each_provider_has_its_own_redirection_uri_and_the_cookie_covers_them() {
    let config = AuthConfig::new(
        "https://example.com/auth/v1",
        "https://example.com",
        "https://api.example.com",
    );
    assert_eq!(
        Oidc::callback_url(&config, "google"),
        "https://example.com/auth/v1/oidc/google/callback"
    );
    assert_eq!(Oidc::cookie_path(&config), "/auth/v1/oidc");
}

#[test]
fn an_account_is_told_by_its_provider() {
    let presets = vec![
        Provider::google("id", secret()),
        Provider::gitlab("id", secret()),
        Provider::github("id", secret()),
    ];
    let oidc = made(presets).unwrap();
    for (subject, provider, title) in [
        ("https://accounts.google.com 1", Some("google"), "Google"),
        // A `sub` may hold spaces.
        ("https://gitlab.com a b", Some("gitlab"), "GitLab"),
        ("https://github.com 1", Some("github"), "GitHub"),
        // A provider the host named once, and an issuer that only starts as one does.
        ("https://idp.example.test 1", None, "Provider account"),
        ("https://gitlab.com.example.test 1", None, "Provider account"),
        ("", None, "Provider account"),
    ] {
        assert_eq!(
            (oidc.provider_of(subject), oidc.title_of(subject)),
            (provider, title),
            "{subject}"
        );
    }
}
