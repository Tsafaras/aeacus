//! The service's settings, checked before anything is served.

use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize};
use url::Url;

use crate::core::redirect::Pattern;
use crate::store::Outlived;

/// Who may sign up: whose address is given a user, where none has it, when an e-mail is asked for it or a
/// provider vouches for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignUp {
    /// Anyone.
    Public,
    /// Whoever the host says is invited ([`crate::core::ports::Invitations`]).
    Invitation,
    /// Nobody: only an admin makes users.
    Off,
}

/// What the service is set up with: what every way to sign in shares. Each method has its own settings
/// (`methods::*`), checked when it is made. There is no setting for passwords, anonymous users or
/// confirming addresses unproven: the service has none of them.
///
/// It can be read from a host's own configuration with serde, whatever the format: a field's name is
/// its name here, a length of time is whole seconds, and every field has the default of
/// [`AuthConfig::new`]. A field it does not have is an error. What is read is checked as what is built
/// in code is, by [`AuthConfig::validate`] when the service is made: `issuer`, `site_url` and
/// `audience` have no default, and one left out is refused there.
#[derive(Debug, Clone, Deserialize)]
#[serde(default = "AuthConfig::unnamed", deny_unknown_fields)]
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
    /// is, since the API takes no client registration. None: the site URL ([`AuthConfig::client_id`]).
    pub client_id: Option<String>,
    /// Who may sign up, with an address no user has: asking for an e-mail makes an unconfirmed user, which
    /// the e-mailed proof confirms, and a provider's verified address a confirmed one. Anyone, by default.
    pub sign_up: SignUp,
    /// How long an access token is good for.
    #[serde(deserialize_with = "seconds")]
    pub access_token_lifetime: Duration,
    /// How long a session may go unrenewed (RFC 9700 section 4.14.2: refresh tokens "SHOULD expire if
    /// the client has been inactive for some time"). A renewal is the only use of a session the
    /// server sees, so it is longer than an access token lasts.
    #[serde(deserialize_with = "seconds")]
    pub session_inactivity: Duration,
    /// How long a session may live at all, from the sign-in that made it, which nothing resets,
    /// neither a renewal nor a proof made again. None, the default: as long as it is renewed. No
    /// standard asks for it; OWASP ASVS 5.0, 7.3.2, does, and a host that follows it names one.
    #[serde(deserialize_with = "seconds_or_none")]
    pub session_lifetime: Option<Duration>,
    /// The most sessions a user may have at once. None, the default: any number. With one, a sign-in
    /// past it is never refused: the sessions last used longest ago are ended to make room.
    pub max_sessions: Option<u32>,
    /// The most `user_metadata` a user may have, whoever writes it, in bytes of compact JSON: 2048 by
    /// default. It is a claim of every access token of the user's, unless the host's hook leaves it out:
    /// at the default, a token of some 3,500 characters, where a browser takes 4,096 bytes for a cookie
    /// (RFC 6265 section 6.1). `app_metadata`, which only the host writes, has no limit.
    pub max_user_metadata: u32,
    /// The wait between two e-mails to one address, whichever method sends them.
    #[serde(deserialize_with = "seconds")]
    pub email_interval: Duration,
    /// How long a used refresh token still renews, for clients that send one twice at once. None by
    /// default, as RFC 9700 section 4.14.2 has none: a token is good once. With one, a thief who sends
    /// a stolen token within it of its owner's renewal holds a live token of its own, unfound; the
    /// crate's cookies need none (`cookies::SessionCookies` renews once for requests at once).
    #[serde(deserialize_with = "seconds")]
    pub refresh_reuse_interval: Duration,
    /// How recent a proof made while signed in must be for its user to add or remove a way in
    /// ([`crate::core::service::Core::require_fresh_proof`]). Neither the sign-in that opened the
    /// session nor a renewal is one.
    #[serde(deserialize_with = "seconds")]
    pub fresh_proof: Duration,
    /// How long the ticket a first step leaves is good for the second.
    #[serde(deserialize_with = "seconds")]
    pub second_step_lifetime: Duration,
    /// E-mails in any hour, all addresses together, counted by each instance from its start.
    pub emails_per_hour: u32,
    /// How long a revoked refresh token is kept, and so how long its reuse is still detected.
    #[serde(deserialize_with = "seconds")]
    pub revoked_refresh_token_retention: Duration,
    /// How long a link, a code or a flow that has run out is kept before it is deleted.
    #[serde(deserialize_with = "seconds")]
    pub expired_retention: Duration,
    /// The longest an audit entry is kept.
    #[serde(deserialize_with = "seconds")]
    pub audit_retention: Duration,
    /// The request header whose value is the client's address, for the audit log: one that the proxy in
    /// front of the server sets itself. None, and no address is recorded.
    pub client_address_header: Option<String>,
    /// Whether a session keeps a name for what it is on, a browser and a system read from the
    /// `User-Agent` of its sign-in and of its latest renewal ([`crate::core::audit::Device`]), for its
    /// user to tell its sessions apart. Off by default: nothing is kept.
    pub session_device_name: bool,
    /// Whether a session keeps the client's address, whole, of its sign-in and then of its latest
    /// renewal, from [`AuthConfig::client_address_header`], which must be named. Off by default: an
    /// address is personal data, and the host says what it keeps.
    pub session_address: bool,
    /// Whether a user is e-mailed when a proof of its succeeds after tries that failed at the same
    /// e-mailed code ([`crate::core::service::Core::notify_attempt`]); a second step's wrong try is
    /// told when it is made ([`AuthConfig::notify_second_step_failed`]), and not again. On by
    /// default, and after any one failed try: OWASP ASVS 5.0, 6.3.5, says "several" and names no number,
    /// so the figure is the crate's own.
    pub notify_after_failed_tries: bool,
    /// How long after its last sign-in a user's next one is told to it by e-mail. Ninety days by
    /// default, the crate's own figure: OWASP ASVS 5.0, 6.3.5, says "a long period of inactivity" and
    /// names no length. None: never told.
    #[serde(deserialize_with = "seconds_or_none")]
    pub notify_after_away: Option<Duration>,
    /// Whether a user who passed a first step is e-mailed when its second fails: at the first wrong
    /// code since a right one or a quiet spell, so once at most in each. On by default.
    pub notify_second_step_failed: bool,
    /// Whether a user is e-mailed of a sign-in from a device none of its other sessions is on: the
    /// name [`AuthConfig::session_device_name`] keeps, so nothing is told while that is off, nor to a
    /// user with no other session that has one. On by default.
    pub notify_new_device: bool,
    /// Whether a user is e-mailed of a sign-in from an address none of its other sessions was last used
    /// from; [`AuthConfig::session_address`] must be on. Off by default: an address is no location, and
    /// a phone's changes often.
    pub notify_new_address: bool,
}

pub(crate) const DAY: u64 = 86_400;

/// A length of time held to its range, or why not: for a setting of the core's or of a method's.
pub(crate) fn within(name: &str, value: Duration, least: u64, most: u64) -> Result<(), String> {
    if (least..=most).contains(&value.as_secs()) {
        Ok(())
    } else {
        Err(format!("the {name} must be between {least} and {most} seconds"))
    }
}

/// A length of time as a host's configuration has it: whole seconds, as `GET /settings` shows them.
pub(crate) fn seconds<'de, D: Deserializer<'de>>(from: D) -> Result<Duration, D::Error> {
    u64::deserialize(from).map(Duration::from_secs)
}

fn seconds_or_none<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Duration>, D::Error> {
    Ok(Option::<u64>::deserialize(from)?.map(Duration::from_secs))
}

impl AuthConfig {
    /// What a host's configuration is read over: the defaults, the three it must name still empty.
    fn unnamed() -> Self {
        Self::new("", "", "")
    }

    /// The defaults, for an issuer, a site and an audience. The audience has no default: only the host
    /// knows what its services call themselves, and a wrong one makes the check of `aud` worthless.
    pub fn new(issuer: &str, site_url: &str, audience: &str) -> Self {
        Self {
            issuer: issuer.trim_end_matches('/').to_owned(),
            site_url: site_url.to_owned(),
            redirect_allow_list: Vec::new(),
            audience: audience.to_owned(),
            client_id: None,
            sign_up: SignUp::Public,
            access_token_lifetime: Duration::from_secs(3600),
            // "The expiration time is at the discretion of the authorization server" (RFC 9700 section
            // 4.14.2): a week, the figure of OAuth 2.1's own example (draft 17, section 1.3.2).
            session_inactivity: Duration::from_secs(7 * DAY),
            session_lifetime: None,
            max_sessions: None,
            max_user_metadata: 2048,
            email_interval: Duration::from_secs(60),
            refresh_reuse_interval: Duration::ZERO,
            fresh_proof: Duration::from_secs(300),
            second_step_lifetime: Duration::from_secs(300),
            emails_per_hour: 30,
            revoked_refresh_token_retention: Duration::from_secs(365 * DAY),
            expired_retention: Duration::from_secs(DAY),
            audit_retention: Duration::from_secs(90 * DAY),
            client_address_header: None,
            session_device_name: false,
            session_address: false,
            notify_after_failed_tries: true,
            notify_after_away: Some(Duration::from_secs(90 * DAY)),
            notify_second_step_failed: true,
            notify_new_device: true,
            notify_new_address: false,
        }
    }

    /// The tokens' `client_id`: the one named, or the site URL.
    pub fn client_id(&self) -> &str {
        self.client_id.as_deref().unwrap_or(&self.site_url)
    }

    /// The limits of a session's age at `now`, as the times a store compares with.
    pub fn outlived(&self, now: Timestamp) -> Outlived {
        Outlived {
            // With no lifetime, the epoch: no session was made before it.
            made_before: self
                .session_lifetime
                .map_or(Timestamp::UNIX_EPOCH, |lifetime| now - lifetime),
            used_before: now - self.session_inactivity,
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
        // Its paths are joined to it with a `/`, and `iss` is compared to the byte.
        if self.issuer.ends_with('/') {
            return Err("the issuer must not end with /".to_owned());
        }
        if self.audience.is_empty() || self.client_id().is_empty() {
            return Err("the audience and the client id must be set".to_owned());
        }
        within("access token lifetime", self.access_token_lifetime, 30, DAY)?;
        within(
            "time a session may go unrenewed",
            self.session_inactivity,
            300,
            365 * DAY,
        )?;
        // A client renews when its access token runs out: a shorter limit would end every session.
        if self.session_inactivity <= self.access_token_lifetime {
            return Err("the time a session may go unrenewed must be longer than the access token lifetime".to_owned());
        }
        if let Some(lifetime) = self.session_lifetime {
            within(
                "session lifetime",
                lifetime,
                self.session_inactivity.as_secs(),
                3650 * DAY,
            )?;
        }
        if self.max_sessions == Some(0) {
            return Err("the most sessions a user may have must be at least one".to_owned());
        }
        // With no room for `{}`, an admin could make no user.
        if self.max_user_metadata < 2 {
            return Err("the most metadata a user may have must be at least 2 bytes".to_owned());
        }
        within("wait between two e-mails to an address", self.email_interval, 1, DAY)?;
        within("refresh token reuse interval", self.refresh_reuse_interval, 0, 60)?;
        // Minutes: long enough to sign in again and act, short enough that a session left open is not a proof.
        within("time a proof stays fresh", self.fresh_proof, 60, 900)?;
        // Long enough to open an authenticator app and type, and no longer: it stands for a first step.
        within(
            "time a second step's ticket is good for",
            self.second_step_lifetime,
            60,
            600,
        )?;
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
        // Only the header the host trusts says an address: without one there is none to keep.
        if self.session_address && self.client_address_header.is_none() {
            return Err("a session's address is kept only with a client address header".to_owned());
        }
        if self.notify_new_address && !self.session_address {
            return Err("a sign-in from a new address is told only where a session's address is kept".to_owned());
        }
        if let Some(away) = self.notify_after_away {
            within("time away a sign-in is told after", away, DAY, 3650 * DAY)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/config.rs"]
mod tests;
