use super::*;

#[test]
fn unsafe_or_unworkable_settings_are_refused() {
    let good = AuthConfig::new(
        "https://auth.example/auth/v1/",
        "http://localhost:8080",
        "https://api.example",
    );
    assert_eq!(good.issuer, "https://auth.example/auth/v1");
    assert_eq!(good.validate(), Ok(()));
    let refused = |change: fn(&mut AuthConfig)| {
        let mut config = AuthConfig::new(
            "https://auth.example/auth/v1",
            "http://localhost:8080",
            "https://api.example",
        );
        change(&mut config);
        config.validate().unwrap_err()
    };
    assert!(refused(|c| c.issuer = "auth.example".to_owned()).contains("issuer"));
    assert!(refused(|c| c.issuer = "http://auth.example/auth/v1".to_owned()).contains("https"));
    assert_eq!(
        AuthConfig::new("http://127.0.0.1:9999", "http://localhost:8080", "https://api.example").validate(),
        Ok(())
    );
    assert!(refused(|c| c.site_url = "javascript:alert(1)".to_owned()).contains("site URL"));
    assert!(refused(|c| c.issuer.push_str("?x=1")).contains("query"));
    assert!(refused(|c| c.issuer.push('/')).contains("end with /"));
    assert!(refused(|c| c.client_id = Some(String::new())).contains("client id"));
    assert!(refused(|c| c.access_token_lifetime = Duration::days(30)).contains("access token"));
    // A session unrenewed no longer than its access token lasts would end at its first renewal.
    assert!(refused(|c| c.session_inactivity = Duration::seconds(3600)).contains("unrenewed"));
    assert!(refused(|c| c.session_inactivity = Duration::days(366)).contains("unrenewed"));
    assert!(refused(|c| c.session_lifetime = Some(Duration::days(6))).contains("session lifetime"));
    assert!(refused(|c| c.max_sessions = Some(0)).contains("most sessions"));
    assert!(refused(|c| c.max_user_metadata = 0).contains("most metadata"));
    assert!(refused(|c| c.notify_new_address = true).contains("new address"));
    assert!(refused(|c| c.notify_after_away = Some(Duration::hours(1))).contains("time away"));
    assert!(refused(|c| c.email_interval = Duration::seconds(0)).contains("e-mails"));
    assert!(refused(|c| c.refresh_reuse_interval = Duration::hours(1)).contains("reuse"));
    assert!(refused(|c| c.fresh_proof = Duration::hours(1)).contains("fresh"));
    assert!(refused(|c| c.fresh_proof = Duration::seconds(10)).contains("fresh"));
    assert!(refused(|c| c.audience.clear()).contains("audience"));
    assert!(refused(|c| c.revoked_refresh_token_retention = Duration::days(29)).contains("revoked refresh token"));
    assert!(refused(|c| c.expired_retention = Duration::seconds(-1)).contains("run out"));
    assert!(refused(|c| c.audit_retention = Duration::hours(1)).contains("audit"));
    assert!(refused(|c| c.client_address_header = Some("x forwarded".to_owned())).contains("header"));
    // No header says an address, so none could be kept.
    assert!(refused(|c| c.session_address = true).contains("address header"));
}
