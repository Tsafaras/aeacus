//! The service: every use case of the API, framework-free, over the ports it is given.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use rand::RngExt;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tracing::Instrument;
use uuid::Uuid;

use crate::audit::{AuditEntry, Origin, Trail, Who};
use crate::config::{AuthConfig, EmailSignIn};
use crate::error::{AuthError, StoreError};
use crate::expiry::{self, Deleted};
use crate::methods::email_code::{CODE_PREFIX, EmailCode};
use crate::methods::magic_link::{GeneratedLink, MagicLink, PKCE_PREFIX};
use crate::methods::{Proof, SignInMethod, StartRequest};
use crate::model::{AmrEntry, Json, Session, User};
use crate::ports::{
    AfterLink, Background, ClaimsHook, Clock, Expired, HookInput, Keys, Mailer, NewSession, NewUser, Redeemed,
    Rotation, SignOutScope, Store, UserChange,
};
use crate::rate::EmailLimiter;
use crate::redirect::{is_allowed, landing};
use crate::secret::Secret;

/// What the service and its sign-in methods work with.
pub struct Core {
    pub config: AuthConfig,
    pub store: Arc<dyn Store>,
    pub mailer: Arc<dyn Mailer>,
    pub clock: Arc<dyn Clock>,
    pub keys: Arc<dyn Keys>,
    pub hook: Arc<dyn ClaimsHook>,
    pub email_limiter: EmailLimiter,
}

impl Core {
    /// Writes an entry of the audit log. If it can't be written, that is logged and the request's answer
    /// stands: what the entry is about has happened.
    pub async fn record(&self, origin: Origin, action: &'static str, trail: Trail) {
        let entry = AuditEntry {
            at: self.clock.now(),
            action,
            who: trail.who,
            reason: trail.reason,
            details: trail.details,
            address: origin.address,
        };
        if let Err(error) = self.store.record_audit(entry).await {
            tracing::error!(%error, action, "an audit entry could not be written");
        }
    }

    /// The entry of a use case that ended: `done`, or `refused` with the reason. The reason is the
    /// trail's, else the error code answered. A malformed request attempted nothing and leaves no entry.
    pub async fn outcome<T>(
        &self,
        origin: Origin,
        done: &'static str,
        refused: &'static str,
        mut trail: Trail,
        result: &Result<T, AuthError>,
    ) {
        let action = match result {
            Ok(_) if trail.reason.is_none() => done,
            Ok(_) => refused,
            Err(error) if trail.reason.is_none() && error.code == Some("validation_failed") => return,
            Err(error) => {
                trail.reason = trail.reason.or(error.code).or(Some("refused"));
                refused
            }
        };
        self.record(origin, action, trail).await;
    }
}

pub struct AuthService {
    core: Arc<Core>,
    methods: Vec<Arc<dyn SignInMethod>>,
    background: Arc<dyn Background>,
}

/// The caller of a route that needs a session: the login and the session its token names.
#[derive(Debug, Clone)]
pub struct Authenticated {
    pub user: User,
    pub session_id: Uuid,
}

// --- what clients send. A field that is absent or `null` is not set. ----------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct LinkRequest {
    pub email: Option<String>,
    pub phone: Option<String>,
    pub code_challenge: Option<Secret<String>>,
    pub code_challenge_method: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct ResendRequest {
    pub r#type: Option<String>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub code_challenge: Option<Secret<String>>,
    pub code_challenge_method: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct VerifyRequest {
    pub r#type: Option<String>,
    pub token: Option<Secret<String>>,
    pub token_hash: Option<Secret<String>>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub redirect_to: Option<String>,
    /// The role the session is for.
    pub account_role: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CodeRequest {
    pub auth_code: Option<Secret<String>>,
    pub code_verifier: Option<Secret<String>>,
    /// The role the session is for.
    pub account_role: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RefreshRequest {
    pub refresh_token: Option<Secret<String>>,
    /// The role the session is for from now on: unset, the one it holds.
    pub account_role: Option<String>,
}

/// A password is read only to be thrown away: no login has one.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PasswordRequest {
    pub email: Option<String>,
    pub phone: Option<String>,
    pub password: Option<Secret<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct UpdateUserRequest {
    pub data: Option<Json>,
    pub email: Option<String>,
    pub phone: Option<String>,
    pub password: Option<Secret<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct AdminUserRequest {
    pub email: Option<String>,
    pub phone: Option<String>,
    /// Taken and thrown away: no login has a password.
    pub password: Option<Secret<String>>,
    pub email_confirm: Option<bool>,
    pub user_metadata: Option<Json>,
    pub app_metadata: Option<Json>,
    pub role: Option<String>,
    pub ban_duration: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct GenerateLinkRequest {
    pub r#type: Option<String>,
    pub email: Option<String>,
    pub redirect_to: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct DeleteUserRequest {
    pub should_soft_delete: Option<bool>,
}

/// An admin's link with the login it is for.
#[derive(Debug, Clone)]
pub struct GeneratedLinkResponse {
    pub user: User,
    pub link: GeneratedLink,
}

impl GeneratedLinkResponse {
    /// The answer: the login's fields with the link's beside them. Writes the link's secrets out.
    pub fn to_json(&self) -> Value {
        let mut body = serde_json::to_value(&self.user).unwrap_or_default();
        if let Value::Object(fields) = &mut body {
            fields.insert("action_link".to_owned(), self.link.action_link.expose().as_str().into());
            fields.insert("email_otp".to_owned(), self.link.email_otp.expose().as_str().into());
            fields.insert(
                "hashed_token".to_owned(),
                self.link.hashed_token.expose().as_str().into(),
            );
            fields.insert("verification_type".to_owned(), "magiclink".into());
            fields.insert("redirect_to".to_owned(), self.link.redirect_to.as_str().into());
        }
        body
    }
}

const NO_BEARER: &str = "This endpoint requires a valid Bearer token";
const BAD_JWT: &str = "invalid JWT: unable to parse or verify signature";
const BANNED: &str = "User is banned";
const NO_FLOW: &str = "invalid flow state, no valid flow state found";
const EXPIRED_LINK: &str = "Email link is invalid or has expired";
const INVALID_LOGIN: &str = "Invalid login credentials";
const EMAIL_TAKEN: &str = "A user with this email address has already been registered";
const REFRESH_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
const REFRESH_LENGTH: usize = 12;

fn text(value: Option<String>) -> String {
    value.unwrap_or_default()
}

fn secret_text(value: Option<Secret<String>>) -> Secret<String> {
    value.unwrap_or_else(|| Secret::new(String::new()))
}

/// The check of an address, and its lower case.
fn validate_email(email: &str) -> Result<String, AuthError> {
    if email.is_empty() {
        return Err(AuthError::validation("An email address is required"));
    }
    if email.len() > 255 {
        return Err(AuthError::validation("An email address is too long"));
    }
    let well_formed = email.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty()
            && !domain.is_empty()
            && !domain.contains('@')
            && !email
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | ',' | ';'))
    });
    if !well_formed {
        return Err(AuthError::validation(
            "Unable to validate email address: invalid format",
        ));
    }
    Ok(email.to_lowercase())
}

/// The role a client names for its session: a short plain word, or none. Which roles there are, and
/// whether the login may have this one, is the claims hook's to say.
fn named_role(role: Option<String>) -> Result<Option<String>, AuthError> {
    let Some(role) = role.filter(|role| !role.is_empty()) else {
        return Ok(None);
    };
    let plain = role.len() <= 64
        && role
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if plain {
        Ok(Some(role))
    } else {
        Err(AuthError::validation("account_role is not a role's name"))
    }
}

/// The PKCE parameters of a request: a challenge, with S256 as its method, or neither.
fn validate_pkce(
    challenge: Option<Secret<String>>,
    method: Option<String>,
) -> Result<Option<Secret<String>>, AuthError> {
    let (challenge, method) = (
        challenge.filter(|c| !c.expose().is_empty()),
        method.filter(|m| !m.is_empty()),
    );
    match (challenge, method) {
        (None, None) => Ok(None),
        (Some(challenge), Some(method)) => {
            let value = challenge.expose();
            if !(43..=128).contains(&value.len()) {
                return Err(AuthError::validation(
                    "code challenge has to be between 43 and 128 characters",
                ));
            }
            if !value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '-'))
            {
                return Err(AuthError::validation(
                    "code challenge can only contain alphanumeric characters, hyphens, periods, underscores and tildes",
                ));
            }
            // S256 alone: with `plain` the challenge in the request is the verifier.
            if !method.eq_ignore_ascii_case("s256") {
                return Err(AuthError::validation(format!(
                    "unsupported code_challenge method {method:?}"
                )));
            }
            Ok(Some(challenge))
        }
        _ => Err(AuthError::validation(
            "PKCE flow requires code_challenge_method and code_challenge",
        )),
    }
}

/// A duration as Go writes one (`1h`, `90m`, `1h30m`, `2.5s`), which is how a ban's length is given.
fn parse_go_duration(text: &str) -> Option<Duration> {
    let mut rest = text;
    let mut total = 0.0;
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let number: f64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let unit = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let seconds = match &rest[..unit] {
            "h" => 3600.0,
            "m" => 60.0,
            "s" => 1.0,
            "ms" => 0.001,
            _ => return None,
        };
        total += number * seconds;
        rest = &rest[unit..];
    }
    Duration::try_milliseconds((total * 1000.0) as i64)
}

fn new_refresh_token() -> Secret<String> {
    let mut rng = rand::rng();
    let token = (0..REFRESH_LENGTH).map(|_| char::from(REFRESH_ALPHABET[rng.random_range(0..REFRESH_ALPHABET.len())]));
    Secret::new(token.collect())
}

/// The name for how a session opened by a PKCE link of this type was authenticated.
fn flow_method(verification_type: &str) -> String {
    if verification_type.ends_with("signup") {
        "email/signup".to_owned()
    } else {
        verification_type.to_owned()
    }
}

/// The trail of what an admin did to a login.
fn by_admin(login: Uuid) -> Trail {
    Trail::of(login).with("by", "admin")
}

fn store_failed(doing: &'static str) -> impl FnOnce(StoreError) -> AuthError {
    move |error| AuthError::from_store(error, doing)
}

enum Opened {
    Session(Box<Session>),
    Code(Secret<String>),
}

impl AuthService {
    /// The service over its ports, with the way to sign in by e-mail that the configuration names: a
    /// link, or a code. An admin's link is verified by its token either way. Refuses a configuration that
    /// isn't safe. `background` runs what a request for an e-mail leaves to do once it is answered.
    pub fn new(
        config: AuthConfig,
        store: Arc<dyn Store>,
        mailer: Arc<dyn Mailer>,
        clock: Arc<dyn Clock>,
        keys: Arc<dyn Keys>,
        hook: Arc<dyn ClaimsHook>,
        background: Arc<dyn Background>,
    ) -> Result<Self, String> {
        config.validate()?;
        let email_limiter = EmailLimiter::new(config.emails_per_hour);
        let core = Core {
            config,
            store,
            mailer,
            clock,
            keys,
            hook,
            email_limiter,
        };
        let methods: Vec<Arc<dyn SignInMethod>> = match core.config.email_sign_in {
            EmailSignIn::Link => vec![Arc::new(MagicLink { emails: true })],
            EmailSignIn::Code => vec![Arc::new(EmailCode), Arc::new(MagicLink { emails: false })],
        };
        Ok(Self {
            core: Arc::new(core),
            methods,
            background,
        })
    }

    pub fn config(&self) -> &AuthConfig {
        &self.core.config
    }

    /// Answers a well-formed request for an e-mail, and leaves the rest to the background: finding the
    /// login, the limits, the e-mail and the audit entry, which records what truly happened. The answer
    /// is made before the address is looked at, so it is the same, and as quick, for every address:
    /// whether an e-mail was sent is told by the e-mail alone. It says what the settings say of any
    /// e-mail: how long it is good for, the tries a code allows, the wait before another.
    fn answer_then_send(&self, origin: Origin, start: StartRequest, mut trail: Trail) -> Result<Value, AuthError> {
        let method = self.methods.iter().find(|method| method.sends_email());
        let method = method
            .ok_or_else(|| AuthError::unprocessable("email_provider_disabled", "Email sign-in is not enabled"))?
            .clone();
        let core = self.core.clone();
        let work = async move {
            let asked = method.start(&core, start, &mut trail).await;
            let (done, refused) = ("sign_in_requested", "sign_in_request_refused");
            core.outcome(origin, done, refused, trail, &asked).await;
        };
        self.background.run(Box::pin(work.in_current_span()));
        let config = &self.core.config;
        let interval = config.email_interval.num_seconds();
        Ok(match config.email_sign_in {
            EmailSignIn::Code => json!({
                "lifetime": config.email_code_lifetime.num_seconds(),
                "max_attempts": config.email_code_attempts,
                "interval": interval,
            }),
            EmailSignIn::Link => json!({"lifetime": config.link_lifetime.num_seconds(), "interval": interval}),
        })
    }

    /// Where a link lands: the page asked for if it is allowed, else the page the request came from if
    /// that is, else the site.
    fn landing_page(&self, redirect_to: Option<&str>, referer: Option<&str>) -> String {
        let config = &self.core.config;
        [redirect_to, referer]
            .into_iter()
            .flatten()
            .find(|page| is_allowed(&config.site_url, &config.redirect_allow_list, page))
            .unwrap_or(&config.site_url)
            .to_owned()
    }

    // --- signing in -------------------------------------------------------------------------------

    /// `POST /otp`: e-mails a login's confirmed address what it signs in with, a link or a code, once
    /// the request is answered. A malformed request is refused; any other gets the one answer.
    #[tracing::instrument(skip_all)]
    pub fn request_link(
        &self,
        origin: Origin,
        request: LinkRequest,
        redirect_to: Option<&str>,
        referer: Option<&str>,
    ) -> Result<Value, AuthError> {
        let (email, phone) = (text(request.email), text(request.phone));
        if !email.is_empty() && !phone.is_empty() {
            return Err(AuthError::validation(
                "Only an email address or phone number should be provided",
            ));
        }
        let code_challenge = validate_pkce(request.code_challenge, request.code_challenge_method)?;
        if email.is_empty() {
            return Err(if phone.is_empty() {
                AuthError::validation("One of email or phone must be set")
            } else {
                AuthError::bad_request("phone_provider_disabled", "Unsupported phone provider")
            });
        }
        let start = StartRequest {
            email: validate_email(&email)?,
            code_challenge,
            redirect_to: self.landing_page(redirect_to, referer),
            verification_type: "magiclink",
        };
        self.answer_then_send(origin, start, Trail::default())
    }

    /// `POST /resend`: the confirmation e-mail again, to a login whose address is not confirmed yet,
    /// once the request is answered, as `POST /otp` is.
    #[tracing::instrument(skip_all)]
    pub fn resend(
        &self,
        origin: Origin,
        request: ResendRequest,
        redirect_to: Option<&str>,
        referer: Option<&str>,
    ) -> Result<Value, AuthError> {
        if text(request.r#type) != "signup" {
            return Err(AuthError::validation("Missing one of these types: signup"));
        }
        let code_challenge = validate_pkce(request.code_challenge, request.code_challenge_method)?;
        let email = text(request.email);
        if email.is_empty() {
            return Err(AuthError::validation("Type provided requires an email address"));
        }
        if !text(request.phone).is_empty() {
            return Err(AuthError::validation(
                "Only an email address or phone number should be provided.",
            ));
        }
        let start = StartRequest {
            email: validate_email(&email)?,
            code_challenge,
            redirect_to: self.landing_page(redirect_to, referer),
            verification_type: "signup",
        };
        self.answer_then_send(origin, start, Trail::default().with("sent", "confirmation"))
    }

    /// `POST /verify`: a session for a link's token hash (`type`, `token_hash`), or for the code of an
    /// e-mail with the address it went to (`type: email`, `email`, `token`). Once.
    #[tracing::instrument(skip_all)]
    pub async fn verify(&self, origin: Origin, request: VerifyRequest) -> Result<Session, AuthError> {
        let mut trail = Trail::default();
        let verified = self.verify_proof(request, &mut trail).await;
        self.core
            .outcome(origin, "signed_in", "sign_in_refused", trail, &verified)
            .await;
        verified
    }

    async fn verify_proof(&self, request: VerifyRequest, trail: &mut Trail) -> Result<Session, AuthError> {
        let verification_type = text(request.r#type);
        if verification_type.is_empty() {
            return Err(AuthError::validation("Verify requires a verification type"));
        }
        let account_role = named_role(request.account_role)?;
        let set = |value: &Option<String>| value.as_deref().is_some_and(|value| !value.is_empty());
        let neither = || AuthError::validation("Verify requires either a token or a token hash");
        let code = request.token.filter(|code| !code.expose().is_empty());
        let token_hash = request.token_hash.filter(|hash| !hash.expose().is_empty());
        let proof = match (code, token_hash) {
            (Some(_), Some(_)) | (None, None) => return Err(neither()),
            // A code typed, with the address it was e-mailed to.
            (Some(code), None) => {
                if set(&request.phone) {
                    return Err(AuthError::validation(
                        "Only an email address or phone number should be provided on verify",
                    ));
                }
                let email = validate_email(&text(request.email))?;
                if self.core.config.email_sign_in != EmailSignIn::Code {
                    return Err(trail.refuse(
                        "codes_off",
                        AuthError::unprocessable("otp_disabled", "Sign-in by e-mailed code is not enabled"),
                    ));
                }
                Proof::Code {
                    verification_type,
                    email,
                    code,
                }
            }
            // A link's token: nothing else goes with it, but the role its session is for.
            (None, Some(token_hash)) => {
                if set(&request.email) || set(&request.phone) || set(&request.redirect_to) {
                    return Err(AuthError::validation("Only the token_hash and type should be provided"));
                }
                // The token of a PKCE link gives a code to the browser that opens it, and a session only to
                // the app that holds the verifier: never a session to whoever posts it here. Nor is a
                // code's hash a link's token: a code is tried a few times, a hash could be tried for ever.
                let token = token_hash.expose();
                if token.starts_with(PKCE_PREFIX) || token.starts_with(CODE_PREFIX) {
                    return Err(trail.refuse("link_token_posted", AuthError::forbidden("otp_expired", EXPIRED_LINK)));
                }
                Proof::LinkToken {
                    verification_type,
                    token_hash,
                }
            }
        };
        match self.open(proof, false, account_role, trail).await? {
            Opened::Session(session) => Ok(*session),
            Opened::Code(_) => Err(AuthError::internal(
                "Unexpected failure, please check server logs for more information",
            )),
        }
    }

    /// `GET /verify`: a link opened in a browser. Answers where to send the browser: the landing page
    /// with a code (PKCE), with the session in the fragment (no PKCE), or with why not. The location is
    /// a secret either way. Where sign-in is by e-mailed code, no link is opened: every one lands refused.
    /// A link names no role: the app names it as it trades the code, or as it first renews the session.
    #[tracing::instrument(skip_all)]
    pub async fn open_link(
        &self,
        origin: Origin,
        verification_type: Option<&str>,
        token: Option<Secret<String>>,
        redirect_to: Option<&str>,
        referer: Option<&str>,
    ) -> Result<Secret<String>, AuthError> {
        let verification_type = verification_type.filter(|t| !t.is_empty());
        let verification_type =
            verification_type.ok_or_else(|| AuthError::validation("Verify requires a verification type"))?;
        let token = token.filter(|token| !token.expose().is_empty());
        let token = token.ok_or_else(|| AuthError::validation("Verify requires a token or a token hash"))?;
        let page = self.landing_page(redirect_to, referer);
        let pkce = token.expose().starts_with(PKCE_PREFIX);
        let mut trail = Trail::default();
        let proof = Proof::LinkToken {
            verification_type: verification_type.to_owned(),
            token_hash: token,
        };
        let opened = if self.core.config.email_sign_in == EmailSignIn::Link {
            self.open(proof, pkce, None, &mut trail).await
        } else {
            Err(trail.refuse(
                "links_off",
                AuthError::forbidden("otp_disabled", "Sign-in by e-mailed link is not enabled"),
            ))
        };
        let done = if pkce { "link_opened" } else { "signed_in" };
        self.core.outcome(origin, done, "sign_in_refused", trail, &opened).await;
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
                    ("type", verification_type),
                ],
            ),
            Err(refusal) => {
                tracing::info!(status = refusal.status, code = refusal.code, "link refused");
                let mut said = vec![
                    ("error_code", refusal.code.unwrap_or_default()),
                    ("error_description", &refusal.message),
                ];
                // OAuth's names for the statuses that have one.
                match refusal.status {
                    400 => said.push(("error", "invalid_request")),
                    401 => said.push(("error", "unauthorized_client")),
                    403 => said.push(("error", "access_denied")),
                    500 => said.push(("error", "server_error")),
                    503 => said.push(("error", "temporarily_unavailable")),
                    _ => {}
                }
                let query = if pkce { said.clone() } else { Vec::new() };
                landing(&page, &query, &said)
            }
        };
        Ok(Secret::new(location))
    }

    /// Checks a proof (a link's token, an e-mail's code), then uses its one-time token up as it makes
    /// what it is for: a code for the app to trade (`as_code`, a PKCE link), or the session itself.
    async fn open(
        &self,
        proof: Proof,
        as_code: bool,
        account_role: Option<String>,
        trail: &mut Trail,
    ) -> Result<Opened, AuthError> {
        let method = self.methods.iter().find(|method| method.handles(&proof));
        let method = method.ok_or_else(|| AuthError::validation("Invalid email verification type"))?;
        let checked = method.check(&self.core, &proof, trail).await?;
        let now = self.core.clock.now();
        // Another request used it up between the check and here.
        let expired =
            |trail: &mut Trail| trail.refuse("unknown_or_used", AuthError::forbidden("otp_expired", EXPIRED_LINK));
        let store = &self.core.store;
        if as_code {
            let (Proof::LinkToken { verification_type, .. } | Proof::Code { verification_type, .. }) = &proof;
            let then = AfterLink::AuthCode {
                authentication_method: flow_method(verification_type),
            };
            let redeemed = store
                .redeem_link_token(checked.kind, &checked.token, checked.confirms, then, now)
                .await;
            return match redeemed.map_err(store_failed("Database error updating user"))? {
                Some(Redeemed::AuthCode(code)) => Ok(Opened::Code(code)),
                Some(Redeemed::NoFlow) => Err(trail.refuse(
                    "no_flow",
                    AuthError::bad_request(
                        "flow_state_not_found",
                        "No associated flow state found. 422: No valid flow state found for user.",
                    ),
                )),
                _ => Err(expired(trail)),
            };
        }
        let mut user = checked.user;
        if checked.confirms {
            // As the token will find it once the link is used up.
            user.email_confirmed_at = Some(now);
            user.user_metadata.insert("email_verified".to_owned(), true.into());
        }
        if let Some(role) = &account_role {
            trail.set("account_role", role.as_str());
        }
        let (access_token, expires_at, session) = self.prepare_session(&user, "otp", account_role, now).await?;
        trail.set("session_id", session.id.to_string());
        trail.set("method", "otp");
        let refresh_token = session.refresh_token.clone();
        let then = AfterLink::Session(session);
        let redeemed = store
            .redeem_link_token(checked.kind, &checked.token, checked.confirms, then, now)
            .await;
        match redeemed.map_err(store_failed("Database error granting user"))? {
            Some(Redeemed::Session(user)) => {
                tracing::info!(user_id = %user.id, method = "otp", "signed in");
                Ok(Opened::Session(Box::new(self.session(
                    access_token,
                    expires_at,
                    refresh_token,
                    *user,
                    now,
                ))))
            }
            _ => Err(expired(trail)),
        }
    }

    /// `POST /token?grant_type=pkce`: a link's code and the verifier of its challenge, for a session.
    #[tracing::instrument(skip_all)]
    pub async fn exchange_code(&self, origin: Origin, request: CodeRequest) -> Result<Session, AuthError> {
        let mut trail = Trail::default();
        let traded = self.trade_code(request, &mut trail).await;
        self.core
            .outcome(origin, "signed_in", "sign_in_refused", trail, &traded)
            .await;
        traded
    }

    async fn trade_code(&self, request: CodeRequest, trail: &mut Trail) -> Result<Session, AuthError> {
        let (code, verifier) = (secret_text(request.auth_code), secret_text(request.code_verifier));
        if code.expose().is_empty() || verifier.expose().is_empty() {
            return Err(AuthError::validation(
                "invalid request: both auth code and code verifier should be non-empty",
            ));
        }
        let account_role = named_role(request.account_role)?;
        let now = self.core.clock.now();
        let store = &self.core.store;
        let no_flow = || AuthError::not_found("flow_state_not_found", NO_FLOW);
        let flow = store
            .flow_by_auth_code(&code)
            .await
            .map_err(store_failed("Database error finding flow state"))?;
        let flow = flow.ok_or_else(|| trail.refuse("no_flow", no_flow()))?;
        if let Some(user_id) = flow.user_id {
            trail.who = Who::Login(user_id);
        }
        // A code is good from when its link was opened, and never before.
        let (Some(user_id), Some(challenge), Some(issued_at)) =
            (flow.user_id, &flow.code_challenge, flow.auth_code_issued_at)
        else {
            return Err(trail.refuse("link_not_opened", no_flow()));
        };
        if now > issued_at + self.core.config.code_lifetime {
            return Err(trail.refuse(
                "flow_expired",
                AuthError::unprocessable("flow_state_expired", "invalid flow state, flow state has expired"),
            ));
        }
        let user = store
            .user_by_id(user_id)
            .await
            .map_err(store_failed("Database error finding user"))?;
        let user = user.ok_or_else(no_flow)?;
        let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose().as_bytes()));
        if !bool::from(digest.as_bytes().ct_eq(challenge.expose().as_bytes())) {
            return Err(trail.refuse(
                "wrong_verifier",
                AuthError::bad_request(
                    "bad_code_verifier",
                    "code challenge does not match previously saved code verifier",
                ),
            ));
        }
        if user.is_banned(now) {
            return Err(trail.refuse("banned", AuthError::forbidden("user_banned", BANNED)));
        }
        if let Some(role) = &account_role {
            trail.set("account_role", role.as_str());
        }
        let prepared = self.prepare_session(&user, &flow.authentication_method, account_role, now);
        let (access_token, expires_at, session) = prepared.await?;
        trail.set("session_id", session.id.to_string());
        trail.set("method", flow.authentication_method.as_str());
        let refresh_token = session.refresh_token.clone();
        let redeemed = store.redeem_auth_code(&code, session, now).await;
        let user = redeemed
            .map_err(store_failed("Database error granting user"))?
            .ok_or_else(no_flow)?;
        tracing::info!(user_id = %user.id, method = %flow.authentication_method, "signed in");
        Ok(self.session(access_token, expires_at, refresh_token, user, now))
    }

    /// `POST /token?grant_type=refresh_token`: a session renewed, its refresh token replaced.
    #[tracing::instrument(skip_all)]
    pub async fn refresh(&self, origin: Origin, request: RefreshRequest) -> Result<Session, AuthError> {
        let mut trail = Trail::default();
        let renewed = self.renew(request, &mut trail).await;
        let reused = matches!(&renewed, Err(error) if error.code == Some("refresh_token_already_used"));
        let refused = if reused {
            "refresh_token_reuse_detected"
        } else {
            "token_refresh_refused"
        };
        self.core
            .outcome(origin, "token_refreshed", refused, trail, &renewed)
            .await;
        renewed
    }

    async fn renew(&self, request: RefreshRequest, trail: &mut Trail) -> Result<Session, AuthError> {
        let token = secret_text(request.refresh_token);
        let shaped = token.expose().len() == REFRESH_LENGTH
            && token
                .expose()
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if !shaped {
            return Err(AuthError::validation("Refresh token is not valid"));
        }
        let named = named_role(request.account_role)?;
        let now = self.core.clock.now();
        let store = &self.core.store;
        let not_found = || {
            AuthError::bad_request(
                "refresh_token_not_found",
                "Invalid Refresh Token: Refresh Token Not Found",
            )
        };
        let no_session =
            || AuthError::bad_request("session_not_found", "Invalid Refresh Token: No Valid Session Found");
        let failed = "Database error finding refresh token";
        let owner = store
            .refresh_token_owner(&token)
            .await
            .map_err(store_failed(failed))?
            .ok_or_else(not_found)?;
        trail.who = Who::Login(owner.user.id);
        if owner.user.is_banned(now) {
            return Err(trail.refuse(
                "banned",
                AuthError::bad_request("user_banned", "Invalid Refresh Token: User Banned"),
            ));
        }
        let session_id = owner.session_id.ok_or_else(no_session)?;
        trail.set("session_id", session_id.to_string());
        let amr = store
            .session_amr(session_id)
            .await
            .map_err(store_failed(failed))?
            .ok_or_else(no_session)?;
        // The role named now, which the session takes with the swap, else the one it holds.
        let account_role = named.as_deref().or(owner.account_role.as_deref());
        if let Some(role) = &named {
            trail.set("account_role", role.as_str());
        }
        // Signed before the swap: a hook's refusal leaves the refresh token, and the session's role, as they were.
        let minted = self.mint(&owner.user, session_id, &amr, "token_refresh", account_role, now);
        let (access_token, expires_at) = minted.await?;
        let rotation = store
            .rotate_refresh_token(
                &token,
                &new_refresh_token(),
                named.as_deref(),
                self.core.config.refresh_reuse_interval,
                now,
            )
            .await
            .map_err(store_failed("Database error rotating refresh token"))?;
        match rotation {
            Rotation::Issued(refresh_token) => {
                Ok(self.session(access_token, expires_at, refresh_token, owner.user, now))
            }
            Rotation::AlreadyUsed => {
                tracing::warn!(user_id = %owner.user.id, %session_id, "refresh token reused: the session's are revoked");
                Err(AuthError::bad_request(
                    "refresh_token_already_used",
                    "Invalid Refresh Token: Already Used",
                ))
            }
            Rotation::NotFound => Err(not_found()),
        }
    }

    /// `POST /token?grant_type=password`: never a token, and one refusal whatever address it names: the
    /// hook is not asked, since its answer about a login would say the address has one.
    #[tracing::instrument(skip_all)]
    pub async fn password_grant(&self, origin: Origin, request: PasswordRequest) -> Result<Session, AuthError> {
        let mut trail = Trail::default().with("method", "password");
        let refused = self.refuse_password(request, &mut trail).await;
        self.core
            .outcome(origin, "signed_in", "sign_in_refused", trail, &refused)
            .await;
        refused
    }

    async fn refuse_password(&self, request: PasswordRequest, trail: &mut Trail) -> Result<Session, AuthError> {
        let (email, phone) = (text(request.email), text(request.phone));
        if !email.is_empty() && !phone.is_empty() {
            return Err(AuthError::validation(
                "Only an email address or phone number should be provided on login.",
            ));
        }
        if email.is_empty() {
            return Err(AuthError::validation("missing email or phone"));
        }
        let invalid = || AuthError::bad_request("invalid_credentials", INVALID_LOGIN);
        // Whatever follows, a password was tried: no login has one.
        trail.reason = Some("password");
        let found = self
            .core
            .store
            .user_by_email(&email.to_lowercase(), &self.core.config.audience)
            .await;
        let found = found.map_err(store_failed("Database error querying schema"))?;
        trail.who = match (&found, validate_email(&email)) {
            (Some(user), _) => Who::Login(user.id),
            (None, Ok(address)) => Who::Address(address),
            (None, Err(_)) => Who::Unknown,
        };
        Err(invalid())
    }

    // --- tokens -----------------------------------------------------------------------------------

    /// A session to be: its ids and refresh token chosen, its access token signed.
    async fn prepare_session(
        &self,
        user: &User,
        method: &str,
        account_role: Option<String>,
        now: DateTime<Utc>,
    ) -> Result<(Secret<String>, i64, NewSession), AuthError> {
        let session = NewSession {
            id: Uuid::new_v4(),
            user_id: user.id,
            refresh_token: new_refresh_token(),
            method: method.to_owned(),
            account_role,
        };
        let amr = [AmrEntry {
            method: method.to_owned(),
            timestamp: now.timestamp(),
        }];
        let minted = self.mint(user, session.id, &amr, method, session.account_role.as_deref(), now);
        let (access_token, expires_at) = minted.await?;
        Ok((access_token, expires_at, session))
    }

    fn session(
        &self,
        access_token: Secret<String>,
        expires_at: i64,
        refresh_token: Secret<String>,
        user: User,
        now: DateTime<Utc>,
    ) -> Session {
        Session {
            access_token,
            expires_in: expires_at - now.timestamp(),
            expires_at,
            refresh_token,
            user,
        }
    }

    /// The claims of an access token, after the hook has had its say. The hook may add claims and change
    /// the login's own; it may not change whose token it is, who issued it, for which session or for how long.
    async fn customized_claims(
        &self,
        user: &User,
        session_id: Uuid,
        amr: &[AmrEntry],
        method: &str,
        account_role: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(Json, i64), AuthError> {
        let expires_at = (now + self.core.config.access_token_lifetime).timestamp();
        let claims = json!({
            "aal": "aal1",
            "amr": amr,
            "app_metadata": user.app_metadata,
            "aud": user.aud,
            "email": user.email,
            "exp": expires_at,
            "iat": now.timestamp(),
            "is_anonymous": user.is_anonymous,
            "iss": self.core.config.issuer,
            "phone": user.phone,
            "role": user.role,
            "session_id": session_id,
            "sub": user.id,
            "user_metadata": user.user_metadata,
        });
        let Value::Object(claims) = claims else {
            return Err(AuthError::internal("error generating jwt token"));
        };
        let input = HookInput {
            user_id: user.id,
            claims: claims.clone(),
            authentication_method: method.to_owned(),
            account_role: account_role.map(str::to_owned),
            at: now,
        };
        let customized = self.core.hook.customize(input).await?;
        let kept = |name: &str| customized.get(name) == claims.get(name);
        let present = |name: &str| customized.contains_key(name);
        if !["sub", "iss", "exp", "iat", "session_id"].into_iter().all(kept)
            || !["aud", "email", "phone", "role", "aal", "is_anonymous"]
                .into_iter()
                .all(present)
        {
            tracing::error!(user_id = %user.id, "the claims hook removed or changed a claim it must keep");
            return Err(AuthError::internal(
                "output claims do not conform to the expected schema",
            ));
        }
        Ok((customized, expires_at))
    }

    async fn mint(
        &self,
        user: &User,
        session_id: Uuid,
        amr: &[AmrEntry],
        method: &str,
        account_role: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(Secret<String>, i64), AuthError> {
        let customized = self.customized_claims(user, session_id, amr, method, account_role, now);
        let (claims, expires_at) = customized.await?;
        Ok((self.core.keys.sign(&claims)?, expires_at))
    }

    /// A bearer's claims, if its signature holds and it hasn't expired.
    fn bearer_claims(&self, bearer: Option<&Secret<String>>) -> Result<crate::ports::VerifiedToken, AuthError> {
        let bearer = bearer.ok_or_else(|| AuthError::new(401, "no_authorization", NO_BEARER))?;
        let bad = |why: &str| AuthError::forbidden("bad_jwt", format!("{BAD_JWT}, {why}"));
        let verified = self.core.keys.verify(bearer).map_err(|why| bad(&why))?;
        let expired = verified
            .claims
            .get("exp")
            .and_then(Value::as_f64)
            .is_some_and(|exp| self.core.clock.now().timestamp() as f64 > exp);
        if expired {
            return Err(bad("token has invalid claims: token is expired"));
        }
        Ok(verified)
    }

    /// Who a route's caller is: the login and session of a token this server signed, both still there.
    #[tracing::instrument(skip_all)]
    pub async fn authenticate(&self, bearer: Option<&Secret<String>>) -> Result<Authenticated, AuthError> {
        let verified = self.bearer_claims(bearer)?;
        if verified.symmetric {
            // A login's token is signed asymmetrically, always: the shared secret makes admins only.
            return Err(AuthError::forbidden(
                "bad_jwt",
                format!("{BAD_JWT}, signing method HS256 is invalid"),
            ));
        }
        let claim = |name: &str| verified.claims.get(name).and_then(Value::as_str).unwrap_or_default();
        if !verified.claims.contains_key("exp") {
            return Err(AuthError::forbidden("bad_jwt", "invalid claim: missing exp claim"));
        }
        if claim("sub").is_empty() {
            return Err(AuthError::forbidden("bad_jwt", "invalid claim: missing sub claim"));
        }
        let user_id: Uuid = claim("sub")
            .parse()
            .map_err(|_| AuthError::bad_request("bad_jwt", "invalid claim: sub claim must be a UUID"))?;
        let session_id: Uuid = claim("session_id")
            .parse()
            .map_err(|_| AuthError::forbidden("bad_jwt", "invalid claim: session_id claim must be a UUID"))?;
        let store = &self.core.store;
        let user = store
            .user_by_id(user_id)
            .await
            .map_err(store_failed("Database error loading user"))?;
        let user =
            user.ok_or_else(|| AuthError::forbidden("user_not_found", "User from sub claim in JWT does not exist"))?;
        let session = store
            .session_amr(session_id)
            .await
            .map_err(store_failed("Database error loading session"))?;
        if session.is_none() {
            return Err(AuthError::forbidden(
                "session_not_found",
                "Session from session_id claim in JWT does not exist",
            ));
        }
        if user.is_banned(self.core.clock.now()) {
            return Err(AuthError::forbidden("user_banned", BANNED));
        }
        Ok(Authenticated { user, session_id })
    }

    /// Whether a bearer is an admin's: a token whose `role` is an admin role, signed with a key of ours.
    /// A caller who is not one leaves an audit entry, with the login if the bearer was a login's token.
    pub async fn authorize_admin(&self, origin: Origin, bearer: Option<&Secret<String>>) -> Result<(), AuthError> {
        let mut trail = Trail::default();
        let allowed = self.bearer_claims(bearer).and_then(|verified| {
            let claim = |name: &str| verified.claims.get(name).and_then(Value::as_str).unwrap_or_default();
            if self.core.config.admin_roles.iter().any(|admin| admin == claim("role")) {
                return Ok(());
            }
            if let Ok(login) = claim("sub").parse() {
                trail.who = Who::Login(login);
            }
            Err(AuthError::forbidden("not_admin", "User not allowed"))
        });
        if let Err(error) = &allowed {
            trail.reason = error.code;
            self.core.record(origin, "admin_refused", trail).await;
        }
        allowed
    }

    // --- a login's own calls ------------------------------------------------------------------------

    /// `PUT /user`: saves user metadata over the keys held. Nothing else of a login is the client's to change.
    #[tracing::instrument(skip_all, fields(user_id = %caller.user.id))]
    pub async fn update_user(
        &self,
        origin: Origin,
        caller: &Authenticated,
        request: UpdateUserRequest,
    ) -> Result<User, AuthError> {
        let set = |value: &Option<String>| value.as_deref().is_some_and(|value| !value.is_empty());
        if set(&request.email) || set(&request.phone) || request.password.is_some() {
            return Err(AuthError::validation("Only user metadata (data) can be updated"));
        }
        let Some(data) = request.data else {
            return Ok(caller.user.clone());
        };
        // The names of the keys, never their values: a name is the login's own business.
        let keys: Vec<Value> = data.keys().map(|key| key.as_str().into()).collect();
        let change = UserChange {
            user_metadata: Some(data),
            ..UserChange::default()
        };
        let updated = self
            .core
            .store
            .update_user(caller.user.id, change, self.core.clock.now())
            .await;
        let user = updated
            .map_err(store_failed("Error updating user"))?
            .ok_or_else(|| AuthError::forbidden("user_not_found", "User from sub claim in JWT does not exist"))?;
        let trail = Trail::of(user.id).with("keys", keys);
        self.core.record(origin, "user_metadata_changed", trail).await;
        Ok(user)
    }

    /// `POST /logout`: ends the caller's session, all the login's (the default), or all its others.
    #[tracing::instrument(skip_all, fields(user_id = %caller.user.id))]
    pub async fn sign_out(&self, origin: Origin, caller: &Authenticated, scope: Option<&str>) -> Result<(), AuthError> {
        let (scope, named) = match scope.unwrap_or_default() {
            "" | "global" => (SignOutScope::Global, "global"),
            "local" => (SignOutScope::Local, "local"),
            "others" => (SignOutScope::Others, "others"),
            other => return Err(AuthError::validation(format!("Unsupported logout scope {other:?}"))),
        };
        let signed_out = self.core.store.sign_out(caller.user.id, caller.session_id, scope).await;
        signed_out.map_err(store_failed("Error logging out user"))?;
        let trail = Trail::of(caller.user.id)
            .with("session_id", caller.session_id.to_string())
            .with("scope", named);
        self.core.record(origin, "signed_out", trail).await;
        Ok(())
    }

    // --- what a host calls on a schedule ---------------------------------------------------------------

    /// Deletes what has run out by the clock's time ([`expiry::rules`]), a batch at a time, each its own
    /// short step. The library starts no task: a host calls this on a schedule, saying how long it will be
    /// until its next call (`next_run_in`), which the audit log's retention is held to.
    #[tracing::instrument(skip_all)]
    pub async fn delete_expired(&self, next_run_in: Duration) -> Result<Deleted, StoreError> {
        let mut deleted = Deleted::default();
        for rule in expiry::rules(&self.core.config, self.core.clock.now(), next_run_in) {
            let count = match rule {
                Expired::RevokedRefreshTokens { .. } => &mut deleted.refresh_tokens,
                Expired::SessionsWithoutRefreshToken => &mut deleted.sessions,
                Expired::Flows { .. } => &mut deleted.flows,
                Expired::LinkTokens { .. } => &mut deleted.link_tokens,
                Expired::AuditEntries { .. } => &mut deleted.audit_entries,
            };
            loop {
                let batch = self.core.store.delete_expired(rule, expiry::BATCH).await?;
                *count += batch;
                if batch < u64::from(expiry::BATCH) {
                    break;
                }
            }
        }
        Ok(deleted)
    }

    // --- what anyone may read -------------------------------------------------------------------------

    pub fn jwks(&self) -> Value {
        self.core.keys.jwks()
    }

    /// `GET /settings`: e-mail alone, no sign-up, no address confirmed unproven.
    pub fn settings(&self) -> Value {
        const OTHERS: [&str; 25] = [
            "anonymous_users",
            "apple",
            "azure",
            "bitbucket",
            "discord",
            "facebook",
            "snapchat",
            "figma",
            "fly",
            "github",
            "gitlab",
            "google",
            "keycloak",
            "kakao",
            "linkedin",
            "linkedin_oidc",
            "notion",
            "spotify",
            "slack",
            "slack_oidc",
            "workos",
            "twitch",
            "twitter",
            "phone",
            "zoom",
        ];
        let mut external: Json = OTHERS.into_iter().map(|name| (name.to_owned(), false.into())).collect();
        external.insert("email".to_owned(), true.into());
        json!({
            "external": external,
            "disable_signup": true,
            "mailer_autoconfirm": false,
            "phone_autoconfirm": false,
            "sms_provider": "",
            "saml_enabled": false,
            "saml_private_key_next_configured": false,
            "passkeys_enabled": false,
        })
    }

    pub fn health(&self) -> Value {
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "name": env!("CARGO_PKG_NAME"),
            "description": env!("CARGO_PKG_DESCRIPTION"),
        })
    }

    // --- the admin's calls ----------------------------------------------------------------------------

    fn ban(&self, duration: Option<&str>) -> Result<Option<Option<DateTime<Utc>>>, AuthError> {
        match duration.filter(|duration| !duration.is_empty()) {
            None => Ok(None),
            Some("none") => Ok(Some(None)),
            Some(duration) => match parse_go_duration(duration) {
                Some(length) if length.is_zero() => Ok(Some(None)),
                Some(length) => Ok(Some(Some(self.core.clock.now() + length))),
                None => Err(AuthError::validation(format!(
                    "invalid format for ban duration: {duration:?}"
                ))),
            },
        }
    }

    /// `POST /admin/users`: a login for an address, confirmed if the admin says so.
    #[tracing::instrument(skip_all)]
    pub async fn admin_create_user(&self, origin: Origin, request: AdminUserRequest) -> Result<User, AuthError> {
        let email = text(request.email);
        if email.is_empty() {
            return Err(if text(request.phone).is_empty() {
                AuthError::validation("Cannot create a user without either an email or phone")
            } else {
                AuthError::bad_request("phone_provider_disabled", "Unsupported phone provider")
            });
        }
        let config = &self.core.config;
        let mut app_metadata = request.app_metadata.unwrap_or_default();
        app_metadata.insert("provider".to_owned(), "email".into());
        app_metadata.insert("providers".to_owned(), json!(["email"]));
        let new = NewUser {
            id: Uuid::new_v4(),
            aud: config.audience.clone(),
            role: request
                .role
                .filter(|role| !role.trim().is_empty())
                .unwrap_or_else(|| config.default_role.clone()),
            email: validate_email(&email)?,
            confirmed: request.email_confirm.unwrap_or(false),
            user_metadata: request.user_metadata.unwrap_or_default(),
            app_metadata,
            banned_until: self.ban(request.ban_duration.as_deref())?.flatten(),
        };
        let created = self.core.store.create_user(new, self.core.clock.now()).await;
        let mut user = created
            .map_err(store_failed("Database error creating new user"))?
            .ok_or_else(|| AuthError::unprocessable("email_exists", EMAIL_TAKEN))?;
        tracing::info!(user_id = %user.id, "login created");
        self.core.record(origin, "login_created", by_admin(user.id)).await;
        user.confirmed_at = None; // The answer is the login as written, before the database derived this.
        Ok(user)
    }

    fn user_id(id: &str) -> Result<Uuid, AuthError> {
        id.parse()
            .map_err(|_| AuthError::not_found("validation_failed", "user_id must be an UUID"))
    }

    fn no_user() -> AuthError {
        AuthError::not_found("user_not_found", "User not found")
    }

    /// `GET /admin/users/{id}`.
    pub async fn admin_get_user(&self, id: &str) -> Result<User, AuthError> {
        let found = self.core.store.user_by_id(Self::user_id(id)?).await;
        found
            .map_err(store_failed("Database error loading user"))?
            .ok_or_else(Self::no_user)
    }

    /// `PUT /admin/users/{id}`: metadata saved over the keys held, a ban set or lifted, an address confirmed.
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_update_user(
        &self,
        origin: Origin,
        id: &str,
        request: AdminUserRequest,
    ) -> Result<User, AuthError> {
        let id = Self::user_id(id)?;
        let set = |value: &Option<String>| value.as_deref().is_some_and(|value| !value.is_empty());
        if set(&request.email) || set(&request.phone) {
            return Err(AuthError::validation("A login's email or phone cannot be changed"));
        }
        let change = UserChange {
            user_metadata: request.user_metadata,
            app_metadata: request.app_metadata,
            role: request.role.filter(|role| !role.trim().is_empty()),
            confirm: request.email_confirm.unwrap_or(false),
            banned_until: self.ban(request.ban_duration.as_deref())?,
        };
        // What was changed, by name: never the values.
        let changed: Vec<Value> = [
            ("user_metadata", change.user_metadata.is_some()),
            ("app_metadata", change.app_metadata.is_some()),
            ("role", change.role.is_some()),
            ("confirmed", change.confirm),
            ("banned", matches!(change.banned_until, Some(Some(_)))),
            ("ban_lifted", matches!(change.banned_until, Some(None))),
        ]
        .into_iter()
        .filter(|(_, changed)| *changed)
        .map(|(name, _)| name.into())
        .collect();
        let updated = self.core.store.update_user(id, change, self.core.clock.now()).await;
        let user = updated
            .map_err(store_failed("Error updating user"))?
            .ok_or_else(Self::no_user)?;
        let trail = by_admin(id).with("changed", changed);
        self.core.record(origin, "login_changed", trail).await;
        Ok(user)
    }

    /// `DELETE /admin/users/{id}`: the login and everything of it, unless the database holds on to it.
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_delete_user(
        &self,
        origin: Origin,
        id: &str,
        request: DeleteUserRequest,
    ) -> Result<(), AuthError> {
        let id = Self::user_id(id)?;
        if request.should_soft_delete.unwrap_or(false) {
            return Err(AuthError::validation("Soft deletion is not supported"));
        }
        let deleted = self
            .core
            .store
            .delete_user(id)
            .await
            .map_err(store_failed("Database error deleting user"))?;
        if !deleted {
            return Err(Self::no_user());
        }
        self.core.record(origin, "login_deleted", by_admin(id)).await;
        Ok(())
    }

    /// `GET /admin/users`: a page of logins, newest first.
    pub async fn admin_list_users(&self, page: Option<&str>, per_page: Option<&str>) -> Result<Value, AuthError> {
        let number = |value: Option<&str>, default: u64| match value.filter(|value| !value.is_empty()) {
            None => Ok(default),
            Some(value) => value
                .parse::<u64>()
                .map_err(|_| AuthError::validation(format!("Bad Pagination Parameters: {value:?}"))),
        };
        let (page, per_page) = (number(page, 1)?.max(1), number(per_page, 50)?.min(1000));
        let aud = &self.core.config.audience;
        let users = self.core.store.list_users(aud, page, per_page).await;
        Ok(json!({ "users": users.map_err(store_failed("Database error finding users"))?, "aud": aud }))
    }

    /// `POST /admin/generate_link`: a sign-in link for a login, e-mailed to nobody.
    #[tracing::instrument(skip_all)]
    pub async fn admin_generate_link(
        &self,
        origin: Origin,
        request: GenerateLinkRequest,
    ) -> Result<GeneratedLinkResponse, AuthError> {
        let link_type = text(request.r#type);
        if link_type != "magiclink" {
            return Err(AuthError::validation(format!(
                "Invalid email action link type requested: {link_type}"
            )));
        }
        let email = validate_email(&text(request.email))?;
        let store = &self.core.store;
        let failed = "Database error finding user";
        let no_user = || AuthError::not_found("user_not_found", "User with this email not found");
        let found = store
            .user_by_email(&email, &self.core.config.audience)
            .await
            .map_err(store_failed(failed))?;
        let user = found.ok_or_else(no_user)?;
        let page = self.landing_page(request.redirect_to.as_deref(), None);
        let link = MagicLink { emails: false }.generate(&self.core, &user, page).await?;
        let user = store
            .user_by_id(user.id)
            .await
            .map_err(store_failed(failed))?
            .ok_or_else(no_user)?;
        tracing::info!(user_id = %user.id, "link generated");
        self.core.record(origin, "link_generated", by_admin(user.id)).await;
        Ok(GeneratedLinkResponse { user, link })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_checked_and_lowered() {
        assert_eq!(validate_email("Maria@Example.TEST").unwrap(), "maria@example.test");
        for bad in [
            "",
            "no-at",
            "@example.test",
            "a@",
            "a b@example.test",
            "a@b@c",
            "a@example.test\r\nBcc: x@y.z",
        ] {
            assert!(validate_email(bad).is_err(), "{bad:?}");
        }
        assert!(validate_email(&format!("{}@example.test", "a".repeat(250))).is_err());
    }

    #[test]
    fn a_ban_s_length_is_a_go_duration() {
        assert_eq!(parse_go_duration("1h"), Some(Duration::hours(1)));
        assert_eq!(parse_go_duration("1h30m"), Some(Duration::minutes(90)));
        assert_eq!(parse_go_duration("2.5s"), Some(Duration::milliseconds(2500)));
        assert_eq!(parse_go_duration("0s"), Some(Duration::zero()));
        for bad in ["", "1", "h", "1d", "forever", "1h-"] {
            assert_eq!(parse_go_duration(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn pkce_is_a_challenge_with_s256_or_nothing() {
        let challenge = || Some(Secret::new("c".repeat(43)));
        assert!(validate_pkce(None, None).unwrap().is_none());
        assert!(validate_pkce(challenge(), Some("S256".to_owned())).unwrap().is_some());
        assert!(validate_pkce(challenge(), None).is_err());
        assert!(validate_pkce(None, Some("s256".to_owned())).is_err());
        assert!(validate_pkce(challenge(), Some("plain".to_owned())).is_err());
        assert!(validate_pkce(Some(Secret::new("short".to_owned())), Some("s256".to_owned())).is_err());
        assert!(validate_pkce(Some(Secret::new("!".repeat(43))), Some("s256".to_owned())).is_err());
    }

    #[test]
    fn refresh_tokens_have_their_shape() {
        let token = new_refresh_token();
        assert_eq!(token.expose().len(), 12);
        assert!(
            token
                .expose()
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        );
        assert_ne!(token, new_refresh_token());
    }
}
