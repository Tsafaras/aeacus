//! The service's settings, checked before anything is served.

use chrono::Duration;
use url::Url;

use crate::core::redirect::Pattern;

/// Which of the two ways to sign in by e-mail is on. One is, never both: a client asks for "an
/// e-mail", and the server sends the kind this says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailSignIn {
    /// A link to open, whose code the app trades for a session (PKCE).
    Link,
    /// A short code to type into the app, and no link.
    Code,
}

/// What the service is set up with. There is no setting for sign-up, passwords, anonymous users or
/// confirming addresses unproven: the service has none of them.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Where clients find the server: its tokens' `iss` and the start of the links it e-mails.
    pub issuer: String,
    /// Where a link lands when it names no allowed page.
    pub site_url: String,
    /// The other pages a link may land at.
    pub redirect_allow_list: Vec<Pattern>,
    /// The `aud` of logins and of their tokens.
    pub audience: String,
    /// The `role` a new login gets.
    pub default_role: String,
    /// The `role` claims that make a token an admin's.
    pub admin_roles: Vec<String>,
    pub access_token_lifetime: Duration,
    /// How long an e-mailed link is good for.
    pub link_lifetime: Duration,
    /// How long a link's code is good for, from when the link was opened.
    pub code_lifetime: Duration,
    /// How a login signs in by e-mail.
    pub email_sign_in: EmailSignIn,
    /// How long an e-mailed code is good for.
    pub email_code_lifetime: Duration,
    /// How many tries an e-mailed code allows: after that many, right or wrong, it is dead.
    pub email_code_attempts: u32,
    /// The wait between two e-mails to one address.
    pub email_interval: Duration,
    /// How long a used refresh token still renews (two requests racing).
    pub refresh_reuse_interval: Duration,
    /// E-mails in an hour, all addresses together: a burst of this many, refilled one an hour.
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

const DAY: i64 = 86_400;

impl AuthConfig {
    /// The defaults, for an issuer and a site.
    pub fn new(issuer: &str, site_url: &str) -> Self {
        Self {
            issuer: issuer.trim_end_matches('/').to_owned(),
            site_url: site_url.to_owned(),
            redirect_allow_list: Vec::new(),
            audience: "authenticated".to_owned(),
            default_role: "authenticated".to_owned(),
            admin_roles: vec!["service_role".to_owned()],
            access_token_lifetime: Duration::seconds(3600),
            link_lifetime: Duration::seconds(900),
            code_lifetime: Duration::seconds(300),
            email_sign_in: EmailSignIn::Link,
            email_code_lifetime: Duration::seconds(600),
            email_code_attempts: 5,
            email_interval: Duration::seconds(60),
            refresh_reuse_interval: Duration::seconds(10),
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
        if self.audience.is_empty() || self.default_role.is_empty() {
            return Err("the audience and the default role must be set".to_owned());
        }
        if self
            .admin_roles
            .iter()
            .any(|role| role.is_empty() || *role == self.default_role)
        {
            return Err("an admin role must be set and must not be the role logins get".to_owned());
        }
        let within = |name: &str, value: Duration, least: i64, most: i64| {
            if (least..=most).contains(&value.num_seconds()) {
                Ok(())
            } else {
                Err(format!("the {name} must be between {least} and {most} seconds"))
            }
        };
        within("access token lifetime", self.access_token_lifetime, 30, DAY)?;
        within("link lifetime", self.link_lifetime, 60, DAY)?;
        within("code lifetime", self.code_lifetime, 30, 3600)?;
        // A code of six digits is guessed one time in a million a try: few tries, and not for long.
        within("e-mailed code's lifetime", self.email_code_lifetime, 60, 3600)?;
        if !(1..=10).contains(&self.email_code_attempts) {
            return Err("the tries an e-mailed code allows must be between 1 and 10".to_owned());
        }
        within("wait between two e-mails to an address", self.email_interval, 1, DAY)?;
        within("refresh token reuse interval", self.refresh_reuse_interval, 0, 60)?;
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
        let good = AuthConfig::new("https://auth.example/auth/v1/", "http://localhost:8080");
        assert_eq!(good.issuer, "https://auth.example/auth/v1");
        assert_eq!(good.validate(), Ok(()));
        let refused = |change: fn(&mut AuthConfig)| {
            let mut config = AuthConfig::new("https://auth.example/auth/v1", "http://localhost:8080");
            change(&mut config);
            config.validate().unwrap_err()
        };
        assert!(refused(|c| c.issuer = "auth.example".to_owned()).contains("issuer"));
        assert!(refused(|c| c.issuer = "http://auth.example/auth/v1".to_owned()).contains("https"));
        assert_eq!(
            AuthConfig::new("http://127.0.0.1:9999", "http://localhost:8080").validate(),
            Ok(())
        );
        assert!(refused(|c| c.site_url = "javascript:alert(1)".to_owned()).contains("site URL"));
        assert!(refused(|c| c.issuer.push_str("?x=1")).contains("query"));
        assert!(refused(|c| c.admin_roles = vec!["authenticated".to_owned()]).contains("admin role"));
        assert!(refused(|c| c.access_token_lifetime = Duration::days(30)).contains("access token"));
        assert!(refused(|c| c.link_lifetime = Duration::seconds(0)).contains("link lifetime"));
        assert!(refused(|c| c.email_interval = Duration::seconds(0)).contains("e-mails"));
        assert!(refused(|c| c.refresh_reuse_interval = Duration::hours(1)).contains("reuse"));
        assert!(refused(|c| c.audience.clear()).contains("audience"));
        assert!(refused(|c| c.email_code_lifetime = Duration::days(1)).contains("e-mailed code"));
        assert!(refused(|c| c.email_code_attempts = 0).contains("tries"));
        assert!(refused(|c| c.email_code_attempts = 1000).contains("tries"));
        assert!(refused(|c| c.revoked_refresh_token_retention = Duration::days(29)).contains("revoked refresh token"));
        assert!(refused(|c| c.expired_retention = Duration::seconds(-1)).contains("run out"));
        assert!(refused(|c| c.audit_retention = Duration::hours(1)).contains("audit"));
        assert!(refused(|c| c.client_address_header = Some("x forwarded".to_owned())).contains("header"));
    }
}
