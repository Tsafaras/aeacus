//! The service's settings, checked before anything is served.

use chrono::Duration;
use url::Url;

use crate::core::redirect::Pattern;

/// What the service is set up with: what every way to sign in shares. Each method has its own settings
/// (`methods::*`), checked when it is made. There is no setting for passwords, anonymous users or
/// confirming addresses unproven: the service has none of them.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Where clients find the server: its tokens' `iss` and the start of the links it e-mails.
    pub issuer: String,
    /// Where a link lands when it names no allowed page.
    pub site_url: String,
    /// The other pages a link may land at.
    pub redirect_allow_list: Vec<Pattern>,
    /// Its tokens' `aud`: the resource indicator of the host's services (RFC 9068 section 3), which the
    /// bearer check and a resource server hold a token to (section 4).
    pub audience: String,
    /// Its tokens' `client_id` (RFC 9068 section 2.2): the host's application, the one client there
    /// is, since the API takes no client registration. The site URL unless named.
    pub client_id: String,
    /// Whether asking for an e-mail with an address no user has makes one, unconfirmed, which the
    /// e-mailed proof confirms. On by default; off, only an admin makes users.
    pub sign_up: bool,
    /// The `role` claims that make an admin key (a token signed with the shared secret) an admin's.
    pub admin_roles: Vec<String>,
    pub access_token_lifetime: Duration,
    /// The wait between two e-mails to one address, whichever method sends them.
    pub email_interval: Duration,
    /// How long a used refresh token still renews (two requests racing).
    pub refresh_reuse_interval: Duration,
    /// How recent a session's newest proof must be for its user to add or remove a way in
    /// ([`crate::core::service::Core::require_fresh_proof`]); a renewal is no proof.
    pub fresh_proof: Duration,
    /// E-mails in any hour, all addresses together, counted by each instance from its start.
    pub emails_per_hour: u32,
    /// How long a revoked refresh token is kept, and so how long its reuse is still detected.
    pub revoked_refresh_token_retention: Duration,
    /// How long a link, a code or a flow that has run out is kept before it is deleted.
    pub expired_retention: Duration,
    /// The longest an audit entry is kept.
    pub audit_retention: Duration,
    /// The request header whose value is the client's address, for the audit log: one that the proxy in
    /// front of the server sets itself. None, and no address is recorded.
    pub client_address_header: Option<String>,
}

pub(crate) const DAY: i64 = 86_400;

/// A length of time held to its range, or why not: for a setting of the core's or of a method's.
pub(crate) fn within(name: &str, value: Duration, least: i64, most: i64) -> Result<(), String> {
    if (least..=most).contains(&value.num_seconds()) {
        Ok(())
    } else {
        Err(format!("the {name} must be between {least} and {most} seconds"))
    }
}

impl AuthConfig {
    /// The defaults, for an issuer, a site and an audience. The audience has no default: only the host
    /// knows what its services call themselves, and a wrong one makes the check of `aud` worthless.
    pub fn new(issuer: &str, site_url: &str, audience: &str) -> Self {
        Self {
            issuer: issuer.trim_end_matches('/').to_owned(),
            site_url: site_url.to_owned(),
            redirect_allow_list: Vec::new(),
            audience: audience.to_owned(),
            client_id: site_url.to_owned(),
            sign_up: true,
            admin_roles: vec!["service_role".to_owned()],
            access_token_lifetime: Duration::seconds(3600),
            email_interval: Duration::seconds(60),
            refresh_reuse_interval: Duration::seconds(10),
            fresh_proof: Duration::seconds(300),
            emails_per_hour: 30,
            revoked_refresh_token_retention: Duration::days(365),
            expired_retention: Duration::days(1),
            audit_retention: Duration::days(90),
            client_address_header: None,
        }
    }

    /// Refuses a configuration that can't work or isn't safe, saying which setting.
    pub fn validate(&self) -> Result<(), String> {
        for (name, value) in [("issuer", &self.issuer), ("site URL", &self.site_url)] {
            let url = Url::parse(value).map_err(|_| format!("the {name} is not a URL"))?;
            if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
                return Err(format!("the {name} must be an http(s) URL"));
            }
            if url.query().is_some() || url.fragment().is_some() {
                return Err(format!("the {name} must have no query or fragment"));
            }
        }
        // Links and tokens travel to and from the issuer: in the clear only on this machine.
        let local = |host: &str| matches!(host, "localhost" | "127.0.0.1" | "[::1]");
        if Url::parse(&self.issuer).is_ok_and(|url| url.scheme() != "https" && !url.host_str().is_some_and(local)) {
            return Err("the issuer must be an https URL (http only on localhost)".to_owned());
        }
        if self.audience.is_empty() || self.client_id.is_empty() {
            return Err("the audience and the client id must be set".to_owned());
        }
        if self.admin_roles.iter().any(String::is_empty) {
            return Err("an admin role must not be empty".to_owned());
        }
        within("access token lifetime", self.access_token_lifetime, 30, DAY)?;
        within("wait between two e-mails to an address", self.email_interval, 1, DAY)?;
        within("refresh token reuse interval", self.refresh_reuse_interval, 0, 60)?;
        // Minutes: long enough to sign in again and act, short enough that a session left open is not a proof.
        within("time a proof stays fresh", self.fresh_proof, 60, 900)?;
        // A revoked token deleted is a reuse no longer detected: never sooner than a month.
        let revoked = self.revoked_refresh_token_retention;
        within("time a revoked refresh token is kept", revoked, 30 * DAY, 3650 * DAY)?;
        within("time what has run out is kept", self.expired_retention, 0, 365 * DAY)?;
        within("time an audit entry is kept", self.audit_retention, DAY, 3650 * DAY)?;
        if let Some(header) = &self.client_address_header
            && (header.is_empty() || !header.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err("the client address header is not a header's name".to_owned());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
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
        assert!(refused(|c| c.admin_roles = vec![String::new()]).contains("admin role"));
        assert!(refused(|c| c.client_id.clear()).contains("client id"));
        assert!(refused(|c| c.access_token_lifetime = Duration::days(30)).contains("access token"));
        assert!(refused(|c| c.email_interval = Duration::seconds(0)).contains("e-mails"));
        assert!(refused(|c| c.refresh_reuse_interval = Duration::hours(1)).contains("reuse"));
        assert!(refused(|c| c.fresh_proof = Duration::hours(1)).contains("fresh"));
        assert!(refused(|c| c.fresh_proof = Duration::seconds(10)).contains("fresh"));
        assert!(refused(|c| c.audience.clear()).contains("audience"));
        assert!(refused(|c| c.revoked_refresh_token_retention = Duration::days(29)).contains("revoked refresh token"));
        assert!(refused(|c| c.expired_retention = Duration::seconds(-1)).contains("run out"));
        assert!(refused(|c| c.audit_retention = Duration::hours(1)).contains("audit"));
        assert!(refused(|c| c.client_address_header = Some("x forwarded".to_owned())).contains("header"));
    }
}
