//! Signing in by a link e-mailed to the user's address (a magic link): the link carries a one-time
//! token; opened, it lands on the app with a code the app trades for a session with its PKCE verifier.
//! No link lands with tokens in its URL (RFC 9700 section 2.1.2). An admin's link has no PKCE: its
//! token is posted for a session, never opened.
//!
//! Its routes: `POST /magic-link` (a link to sign in with), `POST /magic-link/resend` (the
//! confirmation's link again), `GET /magic-link/open` (the link opened), `POST /magic-link/session` (its
//! code traded), `POST /magic-link/verify` (an admin's link's token, for a session) and
//! `POST /admin/magic-links` (a link made for an admin, e-mailed to nobody). Made by
//! [`MagicLink::admin_links`], it e-mails nothing and has the last two alone.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::{CODE_REUSED, NotUsed, Proof, Recipient, SignInMethod, again, caller, fits, recipient, session_of};
use crate::core::audit::{Origin, Trail, Who};
use crate::core::config::{AuthConfig, seconds, within};
use crate::core::error::{AuthError, StoreError};
use crate::core::expiry::in_batches;
use crate::core::input::{self, secret_text, text};
use crate::core::model::{EMAIL, SignedIn, User};
use crate::core::ports::{Email, Mailer};
use crate::core::redirect::{action_link, landing};
use crate::core::secret::{Secret, random_hex, sha256_hex};
use crate::core::service::Core;
use crate::core::template::EmailTemplate;
use crate::store::Grant;

#[cfg(feature = "axum")]
mod http;
pub mod store;

use store::{AfterLink, CodeOutcome, MagicLinkStore, NewFlow, Redeemed};

/// The method's name: in a session's steps, the audit log and `GET /settings`.
pub const NAME: &str = "magic_link";
/// The variables its e-mails' templates may use.
pub const VARIABLES: &[&str] = &["link", "email", "site_url", "redirect_to", "lifetime_minutes"];
/// What marks a link's token as one whose opening gives a code, not a session.
pub const PKCE_PREFIX: &str = "pkce_";

/// How long a link is good for, and its code once the link is opened.
///
/// Read from a host's configuration as [`crate::AuthConfig`] is: every field has its default.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MagicLinkSettings {
    /// From when the link was e-mailed; ten minutes at most.
    #[serde(deserialize_with = "seconds")]
    pub lifetime: Duration,
    /// From when the link was opened; ten minutes at most.
    #[serde(deserialize_with = "seconds")]
    pub code_lifetime: Duration,
}

impl MagicLinkSettings {
    /// Refuses settings that can't work, saying which.
    pub fn validate(&self) -> Result<(), String> {
        // OWASP ASVS 5.0 requirement 6.5.5: "Out of band requests must have a maximum lifetime of
        // 10 minutes".
        within("link lifetime", self.lifetime, 60, 600)?;
        // RFC 6749 section 4.1.2: an authorization code is good for ten minutes at most.
        within("link code lifetime", self.code_lifetime, 30, 600)
    }
}

impl Default for MagicLinkSettings {
    fn default() -> Self {
        Self {
            lifetime: Duration::from_secs(600),
            code_lifetime: Duration::from_secs(300),
        }
    }
}

/// Links: their store, their e-mails (none when only an admin makes links) and the settings.
pub struct MagicLink {
    store: Arc<dyn MagicLinkStore>,
    emails: Option<Emails>,
    settings: MagicLinkSettings,
}

/// The mailer, and the templates of the e-mail that signs in and of the one that confirms an address.
struct Emails {
    mailer: Arc<dyn Mailer>,
    sign_in: EmailTemplate,
    confirmation: EmailTemplate,
}

/// `POST /magic-link` and `POST /magic-link/resend`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct LinkRequest {
    /// The address to send the link to.
    pub email: Option<String>,
    /// The app's PKCE challenge, for a link that lands with a code.
    pub code_challenge: Option<Secret<String>>,
    /// `S256`, the only one.
    pub code_challenge_method: Option<String>,
    /// Where the link lands, if it is allowed; else the page the request came from, else the site.
    pub redirect_to: Option<String>,
}

/// A request for a link, checked: the address, the PKCE challenge, and where the link lands.
struct Asked {
    email: String,
    challenge: Secret<String>,
    page: String,
}

/// `POST /magic-link/session`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SessionRequest {
    /// The code the opened link landed with.
    pub code: Option<Secret<String>>,
    /// The PKCE verifier whose challenge the link was asked with (RFC 7636 section 4.5).
    pub code_verifier: Option<Secret<String>>,
    /// The role the session is for.
    pub account_role: Option<String>,
}

/// `POST /magic-link/verify`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct VerifyLinkRequest {
    /// The link's token.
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
    /// The address of the user the link is for.
    pub email: Option<String>,
    /// Where the link lands, if it is allowed.
    pub redirect_to: Option<String>,
}

/// A link's token made for an admin, and sent to nobody, with the user it is for. It is posted to
/// `POST /magic-link/verify`: opened, it has no PKCE flow and gives nothing.
#[derive(Debug, Clone)]
pub struct GeneratedLink {
    /// The user the link is for.
    pub user: User,
    /// The link's token, shown once: the store keeps its hash.
    pub token: Secret<String>,
    /// Where the link lands.
    pub redirect_to: String,
}

impl GeneratedLink {
    /// The answer, its user as of `now`. Writes the token out.
    pub fn to_json(&self, now: Timestamp) -> Value {
        json!({
            "user": self.user.to_json(now),
            "token": self.token.expose(),
            "redirect_to": self.redirect_to,
        })
    }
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

/// Every refusal of a link's code and its verifier, whatever the cause: the audit log says which. RFC
/// 6749 section 5.2's `invalid_grant`, with its status, 400, which RFC 7636 section 4.6 names for a
/// verifier that does not match.
fn invalid_grant() -> AuthError {
    AuthError::bad_request("invalid_grant", "The code is wrong, used or has run out")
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
        fits(&sign_in, VARIABLES, &["link"])?;
        fits(&confirmation, VARIABLES, &["link"])?;
        let emails = Some(Emails {
            mailer,
            sign_in,
            confirmation,
        });
        Ok(Self {
            store,
            emails,
            settings,
        })
    }

    /// Links an admin makes alone: no e-mail, so no mailer or templates. It has `POST /admin/magic-links`
    /// and `POST /magic-link/verify` only, and `GET /settings` does not list it: a host that signs users
    /// in by code alone keeps an admin's way to a session.
    pub fn admin_links(store: Arc<dyn MagicLinkStore>, settings: MagicLinkSettings) -> Result<Self, String> {
        settings.validate()?;
        Ok(Self {
            store,
            emails: None,
            settings,
        })
    }

    /// Whether users ask for links themselves.
    pub fn is_public(&self) -> bool {
        self.emails.is_some()
    }

    /// `POST /magic-link`: e-mails a link to a user's confirmed address, or one signing up, once the request is answered. A
    /// malformed request is refused; any other gets the one answer.
    #[tracing::instrument(skip_all)]
    pub fn request(
        self: &Arc<Self>,
        core: &Arc<Core>,
        origin: Origin,
        request: LinkRequest,
        referer: Option<&str>,
    ) -> Result<Value, AuthError> {
        let asked = self.asked(core, request, referer)?;
        Ok(self.ask(core, origin, asked, false))
    }

    /// `POST /magic-link` with a bearer: when it is the token of a user signed in and the address its
    /// own, a link to prove the user again ([`Core::sign_in`]), sent at once, without the address's
    /// interval, and answered once sent; past the hour's allowance, a 429 that says how long to wait.
    /// Any other bearer is no bearer: the request is [`MagicLink::request`].
    #[tracing::instrument(skip_all)]
    pub async fn request_again(
        self: &Arc<Self>,
        core: &Arc<Core>,
        origin: Origin,
        request: LinkRequest,
        referer: Option<&str>,
        bearer: &Secret<String>,
    ) -> Result<Value, AuthError> {
        let asked = self.asked(core, request, referer)?;
        let Some(caller) = caller(core, bearer, &asked.email).await? else {
            return Ok(self.ask(core, origin, asked, false));
        };
        let mut trail = Trail::of(caller.0.id).with("method", NAME).with("again", true);
        let sent = match again(core, caller, &mut trail) {
            Ok(to) => self.send(core, to, asked, false, &mut trail).await,
            Err(refused) => Err(refused),
        };
        let (done, refused) = ("sign_in_requested", "sign_in_request_refused");
        core.outcome(origin, done, refused, trail, &sent).await;
        sent.map(|()| self.settings(&core.config))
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
        let asked = self.asked(core, request, referer)?;
        Ok(self.ask(core, origin, asked, true))
    }

    /// A request for a link checked: refused when it is malformed, or when users ask for none here.
    fn asked(&self, core: &Core, request: LinkRequest, referer: Option<&str>) -> Result<Asked, AuthError> {
        if !self.is_public() {
            return Err(AuthError::not_found("not_public", "Links are not asked for here"));
        }
        Ok(Asked {
            email: input::email(&text(request.email))?,
            challenge: input::pkce(request.code_challenge, request.code_challenge_method)?,
            page: core.landing_page(request.redirect_to.as_deref(), referer),
        })
    }

    /// Answers a well-formed request for an e-mail, and leaves the rest to the background: finding the
    /// user, the limits, the e-mail and the audit entry, which records what truly happened. The answer is
    /// made before the address is looked at, so it is the same, and as quick, for every address.
    fn ask(self: &Arc<Self>, core: &Arc<Core>, origin: Origin, asked: Asked, confirmation: bool) -> Value {
        let mut trail = Trail::default().with("method", NAME);
        if confirmation {
            trail.set("sent", "confirmation");
        }
        let (method, work_core) = (self.clone(), core.clone());
        core.after_answer(async move {
            let sent = match recipient(&work_core, origin, &asked.email, confirmation, &mut trail).await {
                Ok(Some(to)) => method.send(&work_core, to, asked, confirmation, &mut trail).await,
                Ok(None) => Ok(()),
                Err(failed) => Err(failed),
            };
            let (done, refused) = ("sign_in_requested", "sign_in_request_refused");
            work_core.outcome(origin, done, refused, trail, &sent).await;
        });
        self.settings(&core.config)
    }

    /// E-mails a link to its recipient: the trail is told why it was not sent; an error is the store's.
    async fn send(
        &self,
        core: &Core,
        to: Recipient,
        asked: Asked,
        confirmation: bool,
        trail: &mut Trail,
    ) -> Result<(), AuthError> {
        // Refused by `asked` before this.
        let Some(emails) = &self.emails else {
            return Ok(());
        };
        let Asked { challenge, page, .. } = asked;
        let flow = Some(NewFlow {
            id: Uuid::new_v4(),
            code_challenge: challenge,
        });
        let token = Secret::new(format!("{PKCE_PREFIX}{}", new_token()?.expose()));
        self.store
            .save_link_token(
                &to.user,
                confirmation,
                &sha256_hex(&token),
                flow,
                to.again,
                to.now,
                None,
            )
            .await
            .map_err(|error| AuthError::from_store(error, "Error sending magic link email"))?;
        let link = action_link(&core.config.issuer, token.expose(), confirmation, &page);
        let template = if confirmation {
            &emails.confirmation
        } else {
            &emails.sign_in
        };
        let minutes = (self.settings.lifetime.as_secs() / 60).to_string();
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
        if let Err(error) = emails.mailer.send(email).await {
            tracing::error!(user_id = %to.user.id, error, "sending a link failed");
            return trail.refuse("send_failed", Ok(()));
        }
        tracing::info!(user_id = %to.user.id, "link sent");
        Ok(())
    }

    /// `GET /magic-link/open`: a link opened in a browser. Answers where to send the browser: the landing
    /// page with a code, or with why not. The location is a secret either way. A link names no role: the
    /// app names it as it trades the code, or as it first renews the session. A link without a PKCE flow
    /// (an admin's) is refused here, and not used up: its token is for `POST /magic-link/verify`.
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
        let mut trail = Trail::default().with("method", NAME);
        let issued = self.issue_code(core, origin, confirmation, &token, &mut trail).await;
        core.refused(origin, "sign_in_refused", trail, &issued).await;
        let location = match issued {
            Ok(code) => landing(&page, &[("code", code.expose())]),
            Err(refusal) => {
                tracing::info!(status = refusal.status, code = refusal.code, "link refused");
                // RFC 6749 section 4.1.2.1: `error` is one of its values, in the query; the crate's own
                // code goes beside it.
                let error = match refusal.code {
                    Some("temporarily_unavailable") => "temporarily_unavailable",
                    _ if refusal.is_failure() => "server_error",
                    Some("invalid_request") => "invalid_request",
                    _ => "access_denied",
                };
                let code = refusal.code.unwrap_or_default();
                let said = [
                    ("error", error),
                    ("error_description", refusal.message.as_str()),
                    ("error_code", code),
                ];
                landing(&page, &said)
            }
        };
        Ok(Secret::new(location))
    }

    /// A PKCE link opened: checked, then its token used up as its flow's code is issued.
    async fn issue_code(
        &self,
        core: &Core,
        origin: Origin,
        confirmation: bool,
        token: &Secret<String>,
        trail: &mut Trail,
    ) -> Result<Secret<String>, AuthError> {
        let checked = self.check_token(core, confirmation, token, trail).await?;
        core.refuse_banned(&checked.user, trail)?;
        // RFC 6749 section 10.10: 256 random bits, far past the 2^-128 guess bound. Made now, as the link
        // is opened, so the store never holds it, only its hash.
        let code = random_hex::<32>().ok_or_else(|| AuthError::internal("Error generating a link's code"))?;
        let entry = core.entry(origin, "link_opened", trail.clone());
        let (then, now) = (AfterLink::AuthCode(sha256_hex(&code), entry), core.clock.now());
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
            Some(Redeemed::WayInRemoved) => Err(trail.refuse(NotUsed::WayInRemoved.reason(), link_invalid())),
            // Another request used it up between the check and here.
            _ => Err(trail.refuse("unknown_or_used", link_invalid())),
        }
    }

    /// `POST /magic-link/session`: a link's code and the verifier of its challenge, for a session. A link
    /// asked for to prove the user again is opened in a browser, which carries no bearer: its code is
    /// traded here only with the bearer of the session that asked for it, since here the proof counts.
    #[tracing::instrument(skip_all)]
    pub async fn trade(
        &self,
        core: &Core,
        origin: Origin,
        request: SessionRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<SignedIn, AuthError> {
        let mut trail = Trail::default();
        let (code, verifier) = (secret_text(request.code), secret_text(request.code_verifier));
        let (proof, account_role) = if code.expose().is_empty() || verifier.expose().is_empty() {
            (Err(AuthError::validation("code and code_verifier are required")), None)
        } else {
            match input::role(request.account_role) {
                Ok(role) => {
                    let proof = match session_of(core, bearer).await {
                        Ok(session) => self.check_code(core, code, &verifier, session, &mut trail).await,
                        Err(failed) => Err(failed),
                    };
                    (proof, role)
                }
                Err(refused) => (Err(refused), None),
            }
        };
        core.sign_in(origin, self, proof, account_role, bearer, trail).await
    }

    /// Checks a link's code against its flow and the verifier. The store decides the try first, under
    /// the flow's lock: a wrong verifier uses the code up, and a code used before ends the session it
    /// made. A good code is used up only as the session is made. Every refusal is the same.
    async fn check_code(
        &self,
        core: &Core,
        code: Secret<String>,
        verifier: &Secret<String>,
        session: Option<Uuid>,
        trail: &mut Trail,
    ) -> Result<TradeProof, AuthError> {
        let now = core.clock.now();
        let code_hash = sha256_hex(&code);
        // RFC 7636 section 4.6: BASE64URL-ENCODE(SHA256(ASCII(code_verifier))) == code_challenge.
        let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose().as_bytes()));
        let verifies = |challenge: Secret<String>| bool::from(digest.as_bytes().ct_eq(challenge.expose().as_bytes()));
        let tried = self
            .store
            .try_auth_code(&code_hash, &verifies, now)
            .await
            .map_err(|error| AuthError::from_store(error, "Database error finding flow state"))?;
        let tried = tried.ok_or_else(|| trail.refuse("no_flow", invalid_grant()))?;
        trail.who = Who::User(tried.user.id);
        let refused = match (tried.outcome, tried.code_issued_at) {
            (CodeOutcome::UsedBefore, _) => CODE_REUSED,
            (CodeOutcome::WrongVerifier, _) => "wrong_verifier",
            // A code is good from when its link was opened, and never before.
            (CodeOutcome::Verified, None) => "link_not_opened",
            (CodeOutcome::Verified, Some(issued_at)) if issued_at < now - self.settings.code_lifetime => "flow_expired",
            // Asked for to prove the user again: by that session alone. The code is not used up.
            (CodeOutcome::Verified, Some(_)) if tried.asked_by.is_some_and(|asked| session != Some(asked)) => {
                "other_session"
            }
            (CodeOutcome::Verified, Some(_)) => {
                return Ok(TradeProof {
                    store: self.store.clone(),
                    user: tried.user,
                    code_hash,
                    not_used: OnceLock::new(),
                });
            }
        };
        Err(trail.refuse(refused, invalid_grant()))
    }

    /// `POST /magic-link/verify`: a session for a link's token: an admin's link's, never a PKCE link's.
    /// Once.
    #[tracing::instrument(skip_all)]
    pub async fn verify(
        &self,
        core: &Core,
        origin: Origin,
        request: VerifyLinkRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<SignedIn, AuthError> {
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
        core.sign_in(origin, self, proof, account_role, bearer, trail).await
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
        if found.saved_at < now - self.settings.lifetime {
            return Err(trail.refuse("expired", link_invalid()));
        }
        let confirms = confirmation || !found.user.is_confirmed();
        Ok(LinkProof {
            store: self.store.clone(),
            user: found.user,
            confirmation,
            token_hash,
            confirms,
            not_used: OnceLock::new(),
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
            .user_by_identity(EMAIL, &email)
            .await
            .map_err(|error| AuthError::from_store(error, failed))?;
        let user = found.ok_or_else(no_user)?;
        let redirect_to = core.landing_page(request.redirect_to.as_deref(), None);
        let (token, now) = (new_token()?, core.clock.now());
        let entry = core.entry(origin, "link_generated", Trail::of(user.id).with("by", "admin"));
        self.store
            .save_link_token(&user, false, &sha256_hex(&token), None, None, now, Some(entry))
            .await
            .map_err(|error| AuthError::from_store(error, "Database error updating user for recovery"))?;
        let user = core
            .store
            .user_by_id(user.id)
            .await
            .map_err(|error| AuthError::from_store(error, failed))?
            .ok_or_else(no_user)?;
        tracing::info!(user_id = %user.id, "link generated");
        Ok(GeneratedLink {
            user,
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
    /// Why the store made nothing, once it said.
    not_used: OnceLock<NotUsed>,
}

#[async_trait]
impl Proof for LinkProof {
    fn user(&self) -> &User {
        &self.user
    }

    fn confirms(&self) -> bool {
        self.confirms
    }

    async fn redeem(&self, grant: Grant, now: Timestamp) -> Result<Option<User>, StoreError> {
        let then = AfterLink::Session(grant);
        let redeemed = self
            .store
            .redeem_link_token(self.confirmation, &self.token_hash, self.confirms, then, now)
            .await?;
        Ok(match redeemed {
            Some(Redeemed::Session(user)) => Some(*user),
            Some(Redeemed::WayInRemoved) => {
                let _ = self.not_used.set(NotUsed::WayInRemoved);
                None
            }
            _ => None,
        })
    }

    fn used_up(&self) -> AuthError {
        link_invalid()
    }

    fn not_used(&self) -> NotUsed {
        self.not_used.get().copied().unwrap_or(NotUsed::Gone)
    }
}

/// A link's code with its verifier, not yet used up.
struct TradeProof {
    store: Arc<dyn MagicLinkStore>,
    user: User,
    code_hash: Secret<String>,
    /// Why the store made nothing, once it said.
    not_used: OnceLock<NotUsed>,
}

#[async_trait]
impl Proof for TradeProof {
    fn user(&self) -> &User {
        &self.user
    }

    async fn redeem(&self, grant: Grant, now: Timestamp) -> Result<Option<User>, StoreError> {
        let redeemed = self.store.redeem_auth_code(&self.code_hash, grant, now).await?;
        Ok(redeemed.map_err(|why| self.not_used.set(why)).ok())
    }

    fn used_up(&self) -> AuthError {
        invalid_grant()
    }

    fn not_used(&self) -> NotUsed {
        self.not_used.get().copied().unwrap_or(NotUsed::Gone)
    }
}

#[async_trait]
impl SignInMethod for MagicLink {
    fn name(&self) -> &'static str {
        NAME
    }

    fn title_of(&self, _: &str) -> &str {
        "E-mailed link"
    }

    /// `otp`: no value of RFC 8176's registry names a secret e-mailed and opened. The link's token is
    /// a secret good once, like a code; only it is carried in a URL, not typed (the book, deviations).
    fn amr(&self) -> &'static str {
        "otp"
    }

    /// How long a link is good for, and the wait before another to the same address. Nothing when
    /// users can't ask for one.
    fn settings(&self, config: &AuthConfig) -> Value {
        if !self.is_public() {
            return Value::Null;
        }
        json!({"lifetime": self.settings.lifetime.as_secs(), "interval": config.email_interval.as_secs()})
    }

    /// A link's token and the flow of a link never opened go `kept` after the link ran out; a flow
    /// whose code was issued, traded or not, `kept` after the code ran out: a used code is remembered
    /// until then, so its second use is told apart (RFC 6749 section 4.1.2). A used token went as it
    /// was used.
    async fn delete_expired(&self, now: Timestamp, kept: Duration) -> Result<u64, StoreError> {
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
#[path = "../tests/magic_link.rs"]
mod tests;
