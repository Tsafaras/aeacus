//! Signing in by a code e-mailed to the user's address and typed into the app: six digits, and no
//! link. Its routes: `POST /email-code` (a code to sign in with), `POST /email-code/resend` (the
//! confirmation's code again) and `POST /email-code/verify` (the code typed, for a session).
//!
//! A code belongs to the request that asked for it. Whoever asks is given a random `request`, tries the
//! code with it, and sends it when asking again. So nobody who only knows an address can spend the tries of
//! its code, nor end it by asking for another. OWASP ASVS 5.0 requirement 6.6.2: out-of-band codes "are
//! bound to the original authentication request for which they were generated and are not usable for a
//! previous or subsequent one".
//!
//! What keeps six digits safe:
//! - the code comes from the operating system's generator, each of the million codes as likely as any;
//! - it is tried only with its `request`, 256 random bits that the e-mail does not hold;
//! - only the hashes of both are stored, in a table of its own;
//! - it is good once, and for a set time;
//! - it allows a set number of tries, counted by the store before the code is even compared, so that
//!   tries made at once are each counted; after them it is dead, and the right code is refused too;
//! - the comparison takes the same time whatever the code;
//! - every refusal reads the same, and is made by the same statements of the store, so that a guess learns
//!   nothing: not whether the address has a user, nor whether a code is waiting, nor how close it was.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use jiff::Timestamp;
use rand::TryRng;
use rand::rngs::SysRng;
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::{NotUsed, Proof, Recipient, SignInMethod, again, caller, fits, recipient, session_of};
use crate::core::audit::{Origin, Trail, Who};
use crate::core::config::{AuthConfig, seconds, within};
use crate::core::error::{AuthError, StoreError};
use crate::core::expiry::in_batches;
use crate::core::input::{self, secret_text, text};
use crate::core::model::{SignedIn, User};
use crate::core::ports::{Email, Mailer};
use crate::core::secret::{Secret, random_hex, sha256_hex};
use crate::core::service::Core;
use crate::core::template::EmailTemplate;
use crate::store::Grant;

#[cfg(feature = "axum")]
mod http;
pub mod store;

use store::{EmailCodeStore, Tried};

/// The method's name: in a session's steps, the audit log and `GET /settings`.
pub const NAME: &str = "email_code";
/// The variables its e-mail's template may use.
pub const VARIABLES: &[&str] = &["code", "email", "site_url", "lifetime_minutes"];
/// How many digits a code has.
pub const CODE_DIGITS: u32 = 6;

/// How long a code is good for, and the tries it allows.
///
/// Read from a host's configuration as [`crate::AuthConfig`] is: every field has its default.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EmailCodeSettings {
    /// How long a code is good for.
    #[serde(deserialize_with = "seconds")]
    pub lifetime: Duration,
    /// After this many tries, right or wrong, the code is dead; and after as many at codes asked for
    /// while signed in, whichever codes, every such code is refused until `again_quiet` passes.
    pub attempts: u32,
    /// How long no try at a code asked for while signed in must be made before such codes are tried
    /// again, once the user's tries are spent. Those codes are sent without the address's interval,
    /// so this, not the interval, is what holds their guessing.
    #[serde(deserialize_with = "seconds")]
    pub again_quiet: Duration,
}

impl EmailCodeSettings {
    /// Refuses settings that aren't safe, saying which.
    pub fn validate(&self) -> Result<(), String> {
        // A code of six digits is guessed one time in a million a try: few tries, and not for long.
        // OWASP ASVS 5.0 requirement 6.5.5: "Out of band requests must have a maximum lifetime of
        // 10 minutes".
        within("e-mailed code's lifetime", self.lifetime, 60, 600)?;
        if !(1..=10).contains(&self.attempts) {
            return Err("the tries an e-mailed code allows must be between 1 and 10".to_owned());
        }
        // A minute at least, the address's interval by default, so proving oneself again is guessed no
        // faster than asking anonymously; an hour at most, which already keeps a user from its changes.
        within(
            "quiet spell after the tries at codes to prove oneself again",
            self.again_quiet,
            60,
            3600,
        )
    }
}

impl Default for EmailCodeSettings {
    fn default() -> Self {
        Self {
            lifetime: Duration::from_secs(600),
            attempts: 5,
            again_quiet: Duration::from_secs(300),
        }
    }
}

/// Codes: their store, the mailer, the e-mail's template (a sign-in's and a confirmation's alike) and
/// the settings.
pub struct EmailCode {
    store: Arc<dyn EmailCodeStore>,
    mailer: Arc<dyn Mailer>,
    template: EmailTemplate,
    settings: EmailCodeSettings,
}

/// `POST /email-code` and `POST /email-code/resend`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CodeRequest {
    /// The address to send the code to.
    pub email: Option<String>,
    /// The `request` of an earlier answer, to ask again: the new code takes the place of that request's.
    /// Without one, a new request.
    pub request: Option<Secret<String>>,
}

/// `POST /email-code/verify`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct VerifyCodeRequest {
    /// The `request` the code was asked for by, from that answer.
    pub request: Option<Secret<String>>,
    /// The code typed.
    pub code: Option<Secret<String>>,
    /// The role the session is for.
    pub account_role: Option<String>,
}

/// A code from random 32-bit numbers: each code as likely as any other. A number at or over the largest
/// multiple of the count of codes is thrown away, since keeping it would make the low codes likelier.
fn code_from<E>(mut next: impl FnMut() -> Result<u32, E>) -> Result<Secret<String>, E> {
    let codes = 10u32.pow(CODE_DIGITS);
    let fair = u32::MAX - u32::MAX % codes;
    loop {
        let number = next()?;
        if number < fair {
            let width = CODE_DIGITS as usize;
            return Ok(Secret::new(format!("{:0width$}", number % codes)));
        }
    }
}

/// A new code, from the operating system's generator.
pub fn new_code() -> Result<Secret<String>, AuthError> {
    code_from(|| SysRng.try_next_u32()).map_err(|_| AuthError::internal("Error generating a code"))
}

/// The address a code is asked for, and the request: the one sent, or a new one. What was sent is refused
/// by its shape alone, before the store is asked.
fn asked(request: CodeRequest) -> Result<(String, Secret<String>), AuthError> {
    let email = input::email(&text(request.email))?;
    let sent = secret_text(request.request);
    if !sent.expose().is_empty() {
        return Ok((email, well_formed(sent)?));
    }
    let new = random_hex::<32>().ok_or_else(|| AuthError::internal("Error generating a request"))?;
    Ok((email, new))
}

/// A `request` of the form this method gives out, and no other: one made up by hand could be guessed.
fn well_formed(request: Secret<String>) -> Result<Secret<String>, AuthError> {
    let hex = |byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    if request.expose().len() == 64 && request.expose().bytes().all(hex) {
        Ok(request)
    } else {
        Err(AuthError::validation("request is not one that asked for a code"))
    }
}

/// What is stored of a code: SHA-256 of its request and the code, in hex. The request is not stored, so
/// whoever reads the table cannot find the code by hashing all million.
fn stored(request: &Secret<String>, code: &Secret<String>) -> Secret<String> {
    sha256_hex(&Secret::new(format!("{}{}", request.expose(), code.expose())))
}

fn refused() -> AuthError {
    AuthError::new(401, "code_invalid", "The code is wrong or has run out")
}

impl EmailCode {
    /// The method, with its store, the mailer, the template of its e-mail (made with [`VARIABLES`]) and
    /// its settings, which are refused if they aren't safe.
    pub fn new(
        store: Arc<dyn EmailCodeStore>,
        mailer: Arc<dyn Mailer>,
        template: EmailTemplate,
        settings: EmailCodeSettings,
    ) -> Result<Self, String> {
        settings.validate()?;
        fits(&template, VARIABLES, &["code"])?;
        Ok(Self {
            store,
            mailer,
            template,
            settings,
        })
    }

    /// `POST /email-code`: e-mails a code to a user's confirmed address, or one signing up, once the
    /// request is answered. A malformed request is refused; any other gets the one answer, with the
    /// `request` to try the code with.
    #[tracing::instrument(skip_all)]
    pub fn request(
        self: &Arc<Self>,
        core: &Arc<Core>,
        origin: Origin,
        request: CodeRequest,
    ) -> Result<Value, AuthError> {
        let (email, request) = asked(request)?;
        Ok(self.ask(core, origin, email, request, false))
    }

    /// `POST /email-code` with a bearer: when it is the token of a user signed in and the address its
    /// own, a code to prove the user again ([`Core::sign_in`]), sent at once, without the address's
    /// interval, and answered once sent; past the hour's allowance, a 429 that says how long to wait.
    /// Any other bearer is no bearer: the request is [`EmailCode::request`].
    #[tracing::instrument(skip_all)]
    pub async fn request_again(
        self: &Arc<Self>,
        core: &Arc<Core>,
        origin: Origin,
        request: CodeRequest,
        bearer: &Secret<String>,
    ) -> Result<Value, AuthError> {
        let (email, request) = asked(request)?;
        let Some(caller) = caller(core, bearer, &email).await? else {
            return Ok(self.ask(core, origin, email, request, false));
        };
        let mut trail = Trail::of(caller.0.id).with("method", NAME).with("again", true);
        let sent = match again(core, caller, &mut trail) {
            Ok(to) => self.send(core, to, &request, &mut trail).await,
            Err(refused) => Err(refused),
        };
        let (done, refused) = ("sign_in_requested", "sign_in_request_refused");
        core.outcome(origin, done, refused, trail, &sent).await;
        sent.map(|()| self.answer(&core.config, &request))
    }

    /// `POST /email-code/resend`: the confirmation's code again, to a user whose address is not confirmed
    /// yet, once the request is answered, as `POST /email-code` is.
    #[tracing::instrument(skip_all)]
    pub fn resend(
        self: &Arc<Self>,
        core: &Arc<Core>,
        origin: Origin,
        request: CodeRequest,
    ) -> Result<Value, AuthError> {
        let (email, request) = asked(request)?;
        Ok(self.ask(core, origin, email, request, true))
    }

    /// Answers a well-formed request for an e-mail, and leaves the rest to the background: finding the
    /// user, the limits, the e-mail and the audit entry, which records what truly happened. The answer is
    /// made before the address is looked at, so it is the same, and as quick, for every address.
    fn ask(
        self: &Arc<Self>,
        core: &Arc<Core>,
        origin: Origin,
        email: String,
        request: Secret<String>,
        confirmation: bool,
    ) -> Value {
        let answer = self.answer(&core.config, &request);
        let mut trail = Trail::default().with("method", NAME);
        if confirmation {
            trail.set("sent", "confirmation");
        }
        let (method, work_core) = (self.clone(), core.clone());
        core.after_answer(async move {
            let asked = match recipient(&work_core, origin, &email, confirmation, &mut trail).await {
                Ok(Some(to)) => method.send(&work_core, to, &request, &mut trail).await,
                Ok(None) => Ok(()),
                Err(failed) => Err(failed),
            };
            let (done, refused) = ("sign_in_requested", "sign_in_request_refused");
            work_core.outcome(origin, done, refused, trail, &asked).await;
        });
        answer
    }

    /// The answer to whoever asks for a code, the same for every address: the code's terms, and the
    /// `request` to try it with.
    fn answer(&self, config: &AuthConfig, request: &Secret<String>) -> Value {
        let mut answer = self.settings(config);
        answer["request"] = json!(request.expose());
        answer
    }

    /// E-mails a code to its recipient: the trail is told why it was not sent; an error is the store's.
    async fn send(
        &self,
        core: &Core,
        to: Recipient,
        request: &Secret<String>,
        trail: &mut Trail,
    ) -> Result<(), AuthError> {
        let code = new_code()?;
        // The request's code before, if any, is replaced: one code to a request.
        self.store
            .save_code(
                &sha256_hex(request),
                &to.user,
                &stored(request, &code),
                to.again,
                to.now,
            )
            .await
            .map_err(|error| AuthError::from_store(error, "Error sending email code"))?;
        let minutes = (self.settings.lifetime.as_secs() / 60).to_string();
        let html = self.template.render(&[
            ("code", code.expose()),
            ("email", &to.user.email),
            ("site_url", &core.config.site_url),
            ("lifetime_minutes", &minutes),
        ]);
        let email = Email {
            to: to.user.email.clone(),
            subject: self.template.subject().to_owned(),
            html: Secret::new(html),
        };
        if let Err(error) = self.mailer.send(email).await {
            tracing::error!(user_id = %to.user.id, error, "sending a code failed");
            return trail.refuse("send_failed", Ok(()));
        }
        tracing::info!(user_id = %to.user.id, "code sent");
        Ok(())
    }

    /// `POST /email-code/verify`: a session for the code of an e-mail, with the `request` that asked for
    /// it. Once. With `bearer`, the token of a user signed in, the code proves the user again
    /// ([`Core::sign_in`]). A code asked for to prove the user again is tried only with the bearer of the
    /// session that asked for it.
    #[tracing::instrument(skip_all)]
    pub async fn verify(
        &self,
        core: &Core,
        origin: Origin,
        request: VerifyCodeRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<SignedIn, AuthError> {
        let mut trail = Trail::default();
        let (proof, account_role) = match input::role(request.account_role) {
            Ok(role) => {
                let code = request.code.filter(|code| !code.expose().is_empty());
                let proof = match code {
                    // Nothing typed is not a try.
                    None => Err(AuthError::validation("A code is required")),
                    Some(code) => match well_formed(secret_text(request.request)) {
                        Ok(request) => match session_of(core, bearer).await {
                            Ok(session) => self.check(core, &request, &code, session, &mut trail).await,
                            Err(failed) => Err(failed),
                        },
                        Err(refused) => Err(refused),
                    },
                };
                (proof, role)
            }
            Err(refused) => (Err(refused), None),
        };
        core.sign_in(origin, self, proof, account_role, bearer, trail).await
    }

    /// Checks a code without using it up: [`Core::sign_in`] does that as the session is made.
    async fn check(
        &self,
        core: &Core,
        request: &Secret<String>,
        code: &Secret<String>,
        session: Option<Uuid>,
        trail: &mut Trail,
    ) -> Result<CodeProof, AuthError> {
        let now = core.clock.now();
        let failed = |error| AuthError::from_store(error, "Database error verifying code");
        // The try is counted first, whatever the code: no more than the allowed number are ever compared.
        // Only the session that asked for a code to prove the user again reaches it, so no one else spends
        // the user's tries.
        let request_hash = sha256_hex(request);
        let quiet_before = now - self.settings.again_quiet;
        let tried = self.store.code_attempt(&request_hash, session, now, quiet_before);
        let (user_id, attempt, cause) = match tried.await.map_err(failed)? {
            Tried::Code(attempt) => (Some(attempt.user_id), Some(attempt), "no_code"),
            // A code to prove the user again waits for another session's bearer, which this try lacks.
            Tried::OtherSession(user_id) => (Some(user_id), None, "other_session"),
            Tried::NoCode => (None, None, "no_code"),
        };
        trail.who = user_id.map_or(Who::Unknown, Who::User);
        // A request with no code runs the same statement, for an id no user has; and the code is hashed
        // and compared whatever the cause of a refusal (with no code waiting, against its own hash). So no
        // refusal is made with less work, and its time does not tell whether a code was e-mailed.
        let user = core.store.user_by_id(user_id.unwrap_or(Uuid::nil())).await;
        let user = user.map_err(failed)?;
        let given = stored(request, code);
        let expected = attempt.as_ref().map_or(&given, |attempt| &attempt.code_hash);
        let right = bool::from(given.expose().as_bytes().ct_eq(expected.expose().as_bytes()));
        // A user deleted since the try took its codes with it.
        let (Some(attempt), Some(user)) = (attempt, user) else {
            return Err(trail.refuse(cause, refused()));
        };
        if attempt.attempts > self.settings.attempts {
            return Err(trail.refuse("too_many_attempts", refused()));
        }
        // A code to prove the user again had no interval before it: the user's tries at such codes hold
        // its guessing, whichever code they were at, until a quiet spell.
        if attempt
            .again_attempts
            .is_some_and(|tries| tries > self.settings.attempts)
        {
            return Err(trail.refuse("too_many_attempts_again", refused()));
        }
        if attempt.saved_at < now - self.settings.lifetime {
            return Err(trail.refuse("expired", refused()));
        }
        if !right {
            return Err(trail.refuse("wrong_code", refused()));
        }
        // Only to whoever holds the right code is a ban told: the core checks it next.
        let confirms = !user.is_confirmed();
        Ok(CodeProof {
            store: self.store.clone(),
            user,
            request_hash,
            code_hash: attempt.code_hash,
            failed: attempt.attempts.saturating_sub(1),
            confirms,
            not_used: OnceLock::new(),
        })
    }
}

/// A right code, not yet used up.
struct CodeProof {
    store: Arc<dyn EmailCodeStore>,
    user: User,
    /// The hashes of the code and of its request, as the store keeps them.
    request_hash: Secret<String>,
    code_hash: Secret<String>,
    /// The tries at this code before the right one.
    failed: u32,
    confirms: bool,
    /// Why the store made nothing, once it said.
    not_used: OnceLock<NotUsed>,
}

#[async_trait]
impl Proof for CodeProof {
    fn user(&self) -> &User {
        &self.user
    }

    fn confirms(&self) -> bool {
        self.confirms
    }

    fn failed_tries(&self) -> u32 {
        self.failed
    }

    async fn redeem(&self, grant: Grant, now: Timestamp) -> Result<Option<User>, StoreError> {
        let redeemed = self
            .store
            .redeem_code(&self.request_hash, &self.code_hash, self.confirms, grant, now)
            .await?;
        Ok(redeemed.map_err(|why| self.not_used.set(why)).ok())
    }

    fn used_up(&self) -> AuthError {
        refused()
    }

    fn not_used(&self) -> NotUsed {
        self.not_used.get().copied().unwrap_or(NotUsed::Gone)
    }
}

#[async_trait]
impl SignInMethod for EmailCode {
    fn name(&self) -> &'static str {
        NAME
    }

    fn title_of(&self, _: &str) -> &str {
        "E-mailed code"
    }

    /// `otp`: a code used once is a one-time password as RFC 4949 defines it ("each password is used
    /// only once as authentication information"), which RFC 8176 section 2 names `otp`.
    fn amr(&self) -> &'static str {
        "otp"
    }

    /// How long a code is good for, the tries it allows, and the wait before another to the same address:
    /// the terms whoever asks for one is answered, the same for every address.
    fn settings(&self, config: &AuthConfig) -> Value {
        json!({
            "lifetime": self.settings.lifetime.as_secs(),
            "max_attempts": self.settings.attempts,
            "interval": config.email_interval.as_secs(),
        })
    }

    /// A code goes `kept` after it ran out; a used one went as it was used.
    async fn delete_expired(&self, now: Timestamp, kept: Duration) -> Result<u64, StoreError> {
        let saved_before = now - self.settings.lifetime - kept;
        // A user's tries at codes to prove it again count from one after a quiet spell anyway.
        let tried_before = now - self.settings.again_quiet - kept;
        in_batches(|limit| self.store.delete_expired_codes(saved_before, tried_before, limit)).await
    }

    #[cfg(feature = "axum")]
    fn routes(self: Arc<Self>, core: Arc<Core>) -> Vec<(&'static str, axum::routing::MethodRouter)> {
        http::routes(self, core)
    }
}

#[cfg(test)]
#[path = "../tests/email_code.rs"]
mod tests;
