//! Signing in by a link e-mailed to the user's address (a magic link): the link carries a one-time
//! token; opened, it lands on the app with a code (PKCE) the app trades for a session, or, for a link
//! asked for without PKCE (an admin's), with the session itself.
//!
//! Its routes: `POST /magic-link` (a link to sign in with), `POST /magic-link/resend` (the
//! confirmation's link again), `GET /magic-link/open` (the link opened), `POST /magic-link/session` (its
//! code traded), `POST /magic-link/verify` (an admin's link's token, for a session) and
//! `POST /admin/magic-links` (a link made for an admin, e-mailed to nobody).

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::{Proof, SignInMethod, fits, recipient};
use crate::core::audit::{Origin, Trail, Who};
use crate::core::config::{AuthConfig, DAY, within};
use crate::core::error::{AuthError, StoreError};
use crate::core::expiry::in_batches;
use crate::core::input::{self, secret_text, text};
use crate::core::model::{Session, User};
use crate::core::ports::{Email, Mailer};
use crate::core::redirect::{action_link, landing};
use crate::core::secret::{Secret, random_hex, sha256_hex};
use crate::core::service::Core;
use crate::core::template::EmailTemplate;
use crate::store::NewSession;

#[cfg(feature = "axum")]
mod http;
pub mod store;

use store::{AfterLink, MagicLinkStore, NewFlow, Redeemed};

/// The method's name: in a session's steps, the audit log and `GET /settings`.
pub const NAME: &str = "magic_link";
/// The variables its e-mails' templates may use.
pub const VARIABLES: &[&str] = &["link", "email", "site_url", "redirect_to", "lifetime_minutes"];
/// What marks a link's token as one whose opening gives a code, not a session.
pub const PKCE_PREFIX: &str = "pkce_";

/// How long a link is good for, and its code once the link is opened.
#[derive(Debug, Clone, Copy)]
pub struct MagicLinkSettings {
    pub lifetime: Duration,
    /// From when the link was opened; ten minutes at most.
    pub code_lifetime: Duration,
}

impl MagicLinkSettings {
    /// Refuses settings that can't work, saying which.
    pub fn validate(&self) -> Result<(), String> {
        within("link lifetime", self.lifetime, 60, DAY)?;
        // RFC 6749 section 4.1.2: an authorization code is good for ten minutes at most.
        within("link code lifetime", self.code_lifetime, 30, 600)
    }
}

impl Default for MagicLinkSettings {
    fn default() -> Self {
        Self {
            lifetime: Duration::seconds(900),
            code_lifetime: Duration::seconds(300),
        }
    }
}

/// Links: their store, the mailer, the templates of the e-mail that signs in and of the one that
/// confirms an address, and the settings.
pub struct MagicLink {
    store: Arc<dyn MagicLinkStore>,
    mailer: Arc<dyn Mailer>,
    sign_in: EmailTemplate,
    confirmation: EmailTemplate,
    settings: MagicLinkSettings,
}

/// `POST /magic-link` and `POST /magic-link/resend`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct LinkRequest {
    pub email: Option<String>,
    pub code_challenge: Option<Secret<String>>,
    /// `S256`, the only one.
    pub code_challenge_method: Option<String>,
    /// Where the link lands, if it is allowed; else the page the request came from, else the site.
    pub redirect_to: Option<String>,
}

/// `POST /magic-link/session`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SessionRequest {
    /// The code the opened link landed with.
    pub code: Option<Secret<String>>,
    pub code_verifier: Option<Secret<String>>,
    /// The role the session is for.
    pub account_role: Option<String>,
}

/// `POST /magic-link/verify`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct VerifyLinkRequest {
    pub token: Option<Secret<String>>,
    /// The link is a confirmation's: it confirms the address too.
    pub confirmation: Option<bool>,
    /// The role the session is for.
    pub account_role: Option<String>,
}

/// `POST /admin/magic-links`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct GenerateRequest {
    pub email: Option<String>,
    pub redirect_to: Option<String>,
}

/// A link made for an admin, and sent to nobody, with the user it is for.
#[derive(Debug, Clone)]
pub struct GeneratedLink {
    pub user: User,
    pub link: Secret<String>,
    pub token: Secret<String>,
    pub redirect_to: String,
}

impl GeneratedLink {
    /// The answer. Writes the link's secrets out.
    pub fn to_json(&self) -> Value {
        json!({
            "user": self.user,
            "link": self.link.expose(),
            "token": self.token.expose(),
            "redirect_to": self.redirect_to,
        })
    }
}

/// What an opened link gives: a code for the app to trade (a PKCE link), or the session itself.
enum Opened {
    Session(Box<Session>),
    Code(Secret<String>),
}

/// A link's token: 224 bits from the operating system's generator, in hex. Whoever posts it is given
/// a session, so it is nothing a client could work out from the address.
fn new_token() -> Result<Secret<String>, AuthError> {
    random_hex::<28>().ok_or_else(|| AuthError::internal("Error generating a link"))
}

/// Every refusal of a link's token, whatever the cause: the audit log says which.
fn link_invalid() -> AuthError {
    AuthError::new(401, "link_invalid", "The link is wrong, used or has run out")
}

/// Every refusal of a link's code but its time and its verifier.
fn link_code_invalid() -> AuthError {
    AuthError::new(401, "link_code_invalid", "The link's code is not one, or is used")
}

impl MagicLink {
    /// The method, with its store, the mailer, the templates of its two e-mails (made with
    /// [`VARIABLES`]) and its settings, which are refused if they aren't safe.
    pub fn new(
        store: Arc<dyn MagicLinkStore>,
        mailer: Arc<dyn Mailer>,
        sign_in: EmailTemplate,
        confirmation: EmailTemplate,
        settings: MagicLinkSettings,
    ) -> Result<Self, String> {
        settings.validate()?;
        fits(&sign_in, VARIABLES)?;
        fits(&confirmation, VARIABLES)?;
        Ok(Self {
            store,
            mailer,
            sign_in,
            confirmation,
            settings,
        })
    }

    /// `POST /magic-link`: e-mails a user's confirmed address a link, once the request is answered. A
    /// malformed request is refused; any other gets the one answer.
    #[tracing::instrument(skip_all)]
    pub fn request(
        self: &Arc<Self>,
        core: &Arc<Core>,
        origin: Origin,
        request: LinkRequest,
        referer: Option<&str>,
    ) -> Result<Value, AuthError> {
        self.ask(core, origin, request, referer, false)
    }

    /// `POST /magic-link/resend`: the confirmation's link again, to a user whose address is not confirmed
    /// yet, once the request is answered, as `POST /magic-link` is.
    #[tracing::instrument(skip_all)]
    pub fn resend(
        self: &Arc<Self>,
        core: &Arc<Core>,
        origin: Origin,
        request: LinkRequest,
        referer: Option<&str>,
    ) -> Result<Value, AuthError> {
        self.ask(core, origin, request, referer, true)
    }

    /// Answers a well-formed request for an e-mail, and leaves the rest to the background: finding the
    /// user, the limits, the e-mail and the audit entry, which records what truly happened. The answer is
    /// made before the address is looked at, so it is the same, and as quick, for every address.
    fn ask(
        self: &Arc<Self>,
        core: &Arc<Core>,
        origin: Origin,
        request: LinkRequest,
        referer: Option<&str>,
        confirmation: bool,
    ) -> Result<Value, AuthError> {
        let challenge = input::pkce(request.code_challenge, request.code_challenge_method)?;
        let email = input::email(&text(request.email))?;
        let page = core.landing_page(request.redirect_to.as_deref(), referer);
        let mut trail = Trail::default().with("method", NAME);
        if confirmation {
            trail.set("sent", "confirmation");
        }
        let (method, work_core) = (self.clone(), core.clone());
        core.after_answer(async move {
            let asked = method
                .send(&work_core, &email, challenge, page, confirmation, &mut trail)
                .await;
            let (done, refused) = ("sign_in_requested", "sign_in_request_refused");
            work_core.outcome(origin, done, refused, trail, &asked).await;
        });
        Ok(self.settings(&core.config))
    }

    /// E-mails a link: the trail is told who asked and why nothing was sent; an error is the store's.
    async fn send(
        &self,
        core: &Core,
        email: &str,
        challenge: Option<Secret<String>>,
        page: String,
        confirmation: bool,
        trail: &mut Trail,
    ) -> Result<(), AuthError> {
        let Some(to) = recipient(core, email, confirmation, trail).await? else {
            return Ok(());
        };
        let flow = challenge.map(|code_challenge| NewFlow {
            id: Uuid::new_v4(),
            code_challenge,
        });
        let token = new_token()?;
        let token = if flow.is_some() {
            Secret::new(format!("{PKCE_PREFIX}{}", token.expose()))
        } else {
            token
        };
        self.store
            .save_link_token(&to.user, confirmation, &sha256_hex(&token), flow, to.now)
            .await
            .map_err(|error| AuthError::from_store(error, "Error sending magic link email"))?;
        let link = action_link(&core.config.issuer, token.expose(), confirmation, &page);
        let template = if confirmation {
            &self.confirmation
        } else {
            &self.sign_in
        };
        let minutes = self.settings.lifetime.num_minutes().to_string();
        let html = template.render(&[
            ("link", &link),
            ("email", &to.user.email),
            ("site_url", &core.config.site_url),
            ("redirect_to", &page),
            ("lifetime_minutes", &minutes),
        ]);
        let email = Email {
            to: to.user.email.clone(),
            subject: template.subject().to_owned(),
            html: Secret::new(html),
        };
        if let Err(error) = self.mailer.send(email).await {
            tracing::error!(user_id = %to.user.id, error, "sending a link failed");
            return trail.refuse("send_failed", Ok(()));
        }
        tracing::info!(user_id = %to.user.id, "link sent");
        Ok(())
    }

    /// `GET /magic-link/open`: a link opened in a browser. Answers where to send the browser: the landing
    /// page with a code (PKCE), with the session in the fragment (no PKCE), or with why not. The location
    /// is a secret either way. A link names no role: the app names it as it trades the code, or as it
    /// first renews the session.
    #[tracing::instrument(skip_all)]
    pub async fn open(
        &self,
        core: &Core,
        origin: Origin,
        token: Option<Secret<String>>,
        confirmation: bool,
        redirect_to: Option<&str>,
        referer: Option<&str>,
    ) -> Result<Secret<String>, AuthError> {
        let token = token.filter(|token| !token.expose().is_empty());
        let token = token.ok_or_else(|| AuthError::validation("A token is required"))?;
        let page = core.landing_page(redirect_to, referer);
        let pkce = token.expose().starts_with(PKCE_PREFIX);
        let mut trail = Trail::default();
        let opened = if pkce {
            let issued = self.issue_code(core, confirmation, &token, &mut trail).await;
            trail.set("method", NAME);
            core.outcome(origin, "link_opened", "sign_in_refused", trail, &issued)
                .await;
            issued.map(Opened::Code)
        } else {
            let proof = self.check_token(core, confirmation, &token, &mut trail).await;
            let session = core.sign_in(origin, self, proof, None, trail).await;
            session.map(|session| Opened::Session(Box::new(session)))
        };
        let location = match opened {
            Ok(Opened::Code(code)) => landing(&page, &[("code", code.expose())], &[]),
            Ok(Opened::Session(session)) => landing(
                &page,
                &[],
                &[
                    ("access_token", session.access_token.expose()),
                    ("expires_at", &session.expires_at.to_string()),
                    ("expires_in", &session.expires_in.to_string()),
                    ("refresh_token", session.refresh_token.expose()),
                    ("token_type", "bearer"),
                ],
            ),
            Err(refusal) => {
                tracing::info!(status = refusal.status, code = refusal.code, "link refused");
                let said = [
                    ("error", refusal.code.unwrap_or_default()),
                    ("error_description", refusal.message.as_str()),
                ];
                // The app that asked with PKCE reads its query; a page given a session reads the fragment.
                let query: &[(&str, &str)] = if pkce { &said } else { &[] };
                landing(&page, query, &said)
            }
        };
        Ok(Secret::new(location))
    }

    /// A PKCE link opened: checked, then its token used up as its flow's code is issued.
    async fn issue_code(
        &self,
        core: &Core,
        confirmation: bool,
        token: &Secret<String>,
        trail: &mut Trail,
    ) -> Result<Secret<String>, AuthError> {
        let checked = self.check_token(core, confirmation, token, trail).await?;
        core.refuse_banned(&checked.user, trail)?;
        // RFC 6749 section 10.10: 256 random bits, far past the 2^-128 guess bound. Made now, as the link
        // is opened, so the store never holds it, only its hash.
        let code = random_hex::<32>().ok_or_else(|| AuthError::internal("Error generating a link's code"))?;
        let (then, now) = (AfterLink::AuthCode(sha256_hex(&code)), core.clock.now());
        let redeemed = self
            .store
            .redeem_link_token(confirmation, &checked.token_hash, checked.confirms, then, now)
            .await;
        let redeemed = redeemed.map_err(|error| AuthError::from_store(error, "Database error updating user"))?;
        match redeemed {
            Some(Redeemed::AuthCode) => Ok(code),
            Some(Redeemed::NoFlow) => Err(trail.refuse(
                "no_flow",
                AuthError::bad_request("link_without_flow", "No sign-in is waiting for this link"),
            )),
            // Another request used it up between the check and here.
            _ => Err(trail.refuse("unknown_or_used", link_invalid())),
        }
    }

    /// `POST /magic-link/session`: a link's code and the verifier of its challenge, for a session.
    #[tracing::instrument(skip_all)]
    pub async fn trade(&self, core: &Core, origin: Origin, request: SessionRequest) -> Result<Session, AuthError> {
        let mut trail = Trail::default();
        let (code, verifier) = (secret_text(request.code), secret_text(request.code_verifier));
        let (proof, account_role) = if code.expose().is_empty() || verifier.expose().is_empty() {
            (Err(AuthError::validation("code and code_verifier are required")), None)
        } else {
            match input::role(request.account_role) {
                Ok(role) => (self.check_code(core, code, &verifier, &mut trail).await, role),
                Err(refused) => (Err(refused), None),
            }
        };
        core.sign_in(origin, self, proof, account_role, trail).await
    }

    /// Checks a link's code against its flow and the verifier, without using it up.
    async fn check_code(
        &self,
        core: &Core,
        code: Secret<String>,
        verifier: &Secret<String>,
        trail: &mut Trail,
    ) -> Result<TradeProof, AuthError> {
        let now = core.clock.now();
        let failed = |doing| move |error| AuthError::from_store(error, doing);
        let code_hash = sha256_hex(&code);
        let flow = self
            .store
            .flow_by_auth_code_hash(&code_hash)
            .await
            .map_err(failed("Database error finding flow state"))?;
        let flow = flow.ok_or_else(|| trail.refuse("no_flow", link_code_invalid()))?;
        trail.who = Who::User(flow.user_id);
        // A code is good from when its link was opened, and never before.
        let Some(issued_at) = flow.code_issued_at else {
            return Err(trail.refuse("link_not_opened", link_code_invalid()));
        };
        if now > issued_at + self.settings.code_lifetime {
            return Err(trail.refuse(
                "flow_expired",
                AuthError::new(401, "link_code_expired", "The link's code has run out"),
            ));
        }
        let user = core
            .store
            .user_by_id(flow.user_id)
            .await
            .map_err(failed("Database error finding user"))?;
        let user = user.ok_or_else(link_code_invalid)?;
        let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose().as_bytes()));
        if !bool::from(digest.as_bytes().ct_eq(flow.code_challenge.expose().as_bytes())) {
            return Err(trail.refuse(
                "wrong_verifier",
                AuthError::new(
                    401,
                    "verifier_mismatch",
                    "The code verifier does not match the challenge",
                ),
            ));
        }
        Ok(TradeProof {
            store: self.store.clone(),
            user,
            code_hash,
        })
    }

    /// `POST /magic-link/verify`: a session for a link's token: an admin's link's, never a PKCE link's.
    /// Once.
    #[tracing::instrument(skip_all)]
    pub async fn verify(&self, core: &Core, origin: Origin, request: VerifyLinkRequest) -> Result<Session, AuthError> {
        let mut trail = Trail::default();
        let token = request.token.filter(|token| !token.expose().is_empty());
        let (proof, account_role) = match (token, input::role(request.account_role)) {
            (None, _) => (Err(AuthError::validation("A token is required")), None),
            (_, Err(refused)) => (Err(refused), None),
            (Some(token), Ok(role)) => {
                let confirmation = request.confirmation.unwrap_or(false);
                (self.check_posted(core, confirmation, &token, &mut trail).await, role)
            }
        };
        core.sign_in(origin, self, proof, account_role, trail).await
    }

    async fn check_posted(
        &self,
        core: &Core,
        confirmation: bool,
        token: &Secret<String>,
        trail: &mut Trail,
    ) -> Result<LinkProof, AuthError> {
        // The token of a PKCE link gives a code to the browser that opens it, and a session only to the
        // app that holds the verifier: never a session to whoever posts it here.
        if token.expose().starts_with(PKCE_PREFIX) {
            return Err(trail.refuse("link_token_posted", link_invalid()));
        }
        self.check_token(core, confirmation, token, trail).await
    }

    /// Checks a link's token without using it up. Only links' tokens are looked in: a code's hash is
    /// none, and is not found.
    async fn check_token(
        &self,
        core: &Core,
        confirmation: bool,
        token: &Secret<String>,
        trail: &mut Trail,
    ) -> Result<LinkProof, AuthError> {
        let now = core.clock.now();
        let token_hash = sha256_hex(token);
        let found = self
            .store
            .link_token(confirmation, &token_hash)
            .await
            .map_err(|error| AuthError::from_store(error, "Database error finding user from email link"))?
            .ok_or_else(|| trail.refuse("unknown_or_used", link_invalid()))?;
        trail.who = Who::User(found.user.id);
        if now > found.saved_at + self.settings.lifetime {
            return Err(trail.refuse("expired", link_invalid()));
        }
        let confirms = confirmation || !found.user.is_confirmed();
        Ok(LinkProof {
            store: self.store.clone(),
            user: found.user,
            confirmation,
            token_hash,
            confirms,
        })
    }

    /// `POST /admin/magic-links`: a sign-in link for a user, saved like an e-mailed one, and answered
    /// instead of sent. The caller is the route's to authorize.
    #[tracing::instrument(skip_all)]
    pub async fn generate(
        &self,
        core: &Core,
        origin: Origin,
        request: GenerateRequest,
    ) -> Result<GeneratedLink, AuthError> {
        let email = input::email(&text(request.email))?;
        let failed = "Database error finding user";
        let no_user = || AuthError::not_found("user_not_found", "No user has this address");
        let found = core
            .store
            .user_by_email(&email)
            .await
            .map_err(|error| AuthError::from_store(error, failed))?;
        let user = found.ok_or_else(no_user)?;
        let redirect_to = core.landing_page(request.redirect_to.as_deref(), None);
        let token = new_token()?;
        self.store
            .save_link_token(&user, false, &sha256_hex(&token), None, core.clock.now())
            .await
            .map_err(|error| AuthError::from_store(error, "Database error updating user for recovery"))?;
        let link = action_link(&core.config.issuer, token.expose(), false, &redirect_to);
        let user = core
            .store
            .user_by_id(user.id)
            .await
            .map_err(|error| AuthError::from_store(error, failed))?
            .ok_or_else(no_user)?;
        tracing::info!(user_id = %user.id, "link generated");
        core.record(origin, "link_generated", Trail::of(user.id).with("by", "admin"))
            .await;
        Ok(GeneratedLink {
            user,
            link: Secret::new(link),
            token,
            redirect_to,
        })
    }
}

/// A link's token that holds, not yet used up.
struct LinkProof {
    store: Arc<dyn MagicLinkStore>,
    user: User,
    confirmation: bool,
    /// The token's hash as the store keeps it.
    token_hash: Secret<String>,
    confirms: bool,
}

#[async_trait]
impl Proof for LinkProof {
    fn user(&self) -> &User {
        &self.user
    }

    fn confirms(&self) -> bool {
        self.confirms
    }

    async fn redeem(&self, session: NewSession, now: DateTime<Utc>) -> Result<Option<User>, StoreError> {
        let then = AfterLink::Session(session);
        let redeemed = self
            .store
            .redeem_link_token(self.confirmation, &self.token_hash, self.confirms, then, now)
            .await?;
        Ok(match redeemed {
            Some(Redeemed::Session(user)) => Some(*user),
            _ => None,
        })
    }

    fn used_up(&self) -> AuthError {
        link_invalid()
    }
}

/// A link's code with its verifier, not yet used up.
struct TradeProof {
    store: Arc<dyn MagicLinkStore>,
    user: User,
    code_hash: Secret<String>,
}

#[async_trait]
impl Proof for TradeProof {
    fn user(&self) -> &User {
        &self.user
    }

    async fn redeem(&self, session: NewSession, now: DateTime<Utc>) -> Result<Option<User>, StoreError> {
        self.store.redeem_auth_code(&self.code_hash, session, now).await
    }

    fn used_up(&self) -> AuthError {
        link_code_invalid()
    }
}

#[async_trait]
impl SignInMethod for MagicLink {
    fn name(&self) -> &'static str {
        NAME
    }

    /// `otp`: no value of RFC 8176's registry names a secret e-mailed and opened. The link's token is
    /// a secret good once, like a code; only it is carried in a URL, not typed (README, departures).
    fn amr(&self) -> &'static str {
        "otp"
    }

    /// How long a link is good for, and the wait before another to the same address.
    fn settings(&self, config: &AuthConfig) -> Value {
        json!({"lifetime": self.settings.lifetime.num_seconds(), "interval": config.email_interval.num_seconds()})
    }

    /// A link's token and the flow of a link never opened go `kept` after the link ran out; a flow
    /// whose code was never traded, `kept` after the code ran out. A used one went as it was used.
    async fn delete_expired(&self, now: DateTime<Utc>, kept: Duration) -> Result<u64, StoreError> {
        let link_ran_out = now - self.settings.lifetime - kept;
        let code_ran_out = now - self.settings.code_lifetime - kept;
        let store = &self.store;
        // The tokens first, so that no flow deleted has a token left to let go of it.
        let links = in_batches(|limit| store.delete_expired_links(link_ran_out, limit)).await?;
        Ok(links + in_batches(|limit| store.delete_expired_flows(link_ran_out, code_ran_out, limit)).await?)
    }

    #[cfg(feature = "axum")]
    fn routes(self: Arc<Self>, core: Arc<Core>) -> Vec<(&'static str, axum::routing::MethodRouter)> {
        http::routes(self, core)
    }
}

#[cfg(test)]
mod tests {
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
            lifetime: Duration::seconds(0),
            ..good
        };
        assert!(check(short).unwrap_err().contains("link lifetime"));
        let long = MagicLinkSettings {
            code_lifetime: Duration::hours(2),
            ..good
        };
        assert!(check(long).unwrap_err().contains("code lifetime"));
        let limit = |seconds| MagicLinkSettings {
            code_lifetime: Duration::seconds(seconds),
            ..good
        };
        assert_eq!(check(limit(600)), Ok(()));
        assert!(check(limit(601)).is_err());
        let template = EmailTemplate::new("Sign in", "{{ code }}", &["code"]).unwrap();
        assert!(fits(&template, VARIABLES).unwrap_err().contains("{{ code }}"));
    }
}
