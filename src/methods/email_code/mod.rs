//! Signing in by a code e-mailed to the user's address and typed into the app: six digits, and no
//! link. Its routes: `POST /email-code` (a code to sign in with), `POST /email-code/resend` (the
//! confirmation's code again) and `POST /email-code/verify` (the code typed, for a session).
//!
//! What keeps six digits safe:
//! - the code comes from the operating system's generator, each of the million codes as likely as any;
//! - only its hash is stored, in a table of its own (and a new code replaces the one before);
//! - it is good once, and for a set time;
//! - it allows a set number of tries, counted by the store before the code is even compared, so that
//!   tries made at once are each counted; after them it is dead, and the right code is refused too;
//! - the comparison takes the same time whatever the code;
//! - every refusal reads the same, so that a guess learns nothing: not whether the address has a user,
//!   nor whether a code is waiting, nor how close it was.

use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use rand::TryRng;
use rand::rngs::SysRng;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha224};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::{NotUsed, Proof, SignInMethod, fits, recipient};
use crate::core::audit::{Origin, Trail, Who};
use crate::core::config::{AuthConfig, within};
use crate::core::error::{AuthError, StoreError};
use crate::core::expiry::in_batches;
use crate::core::input::{self, text};
use crate::core::model::{EMAIL, Session, User};
use crate::core::ports::{Email, Mailer};
use crate::core::secret::Secret;
use crate::core::service::Core;
use crate::core::template::EmailTemplate;
use crate::store::NewSession;

#[cfg(feature = "axum")]
mod http;
pub mod store;

use store::EmailCodeStore;

/// The method's name: in a session's steps, the audit log and `GET /settings`.
pub const NAME: &str = "email_code";
/// The variables its e-mail's template may use.
pub const VARIABLES: &[&str] = &["code", "email", "site_url", "lifetime_minutes"];
pub const CODE_DIGITS: u32 = 6;

/// How long a code is good for, and the tries it allows.
#[derive(Debug, Clone, Copy)]
pub struct EmailCodeSettings {
    pub lifetime: Duration,
    /// After this many tries, right or wrong, the code is dead.
    pub attempts: u32,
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
        Ok(())
    }
}

impl Default for EmailCodeSettings {
    fn default() -> Self {
        Self {
            lifetime: Duration::seconds(600),
            attempts: 5,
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
    pub email: Option<String>,
}

/// `POST /email-code/verify`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct VerifyCodeRequest {
    pub email: Option<String>,
    pub code: Option<Secret<String>>,
    /// The code is a confirmation's (`POST /email-code/resend`): it confirms the address too.
    pub confirmation: Option<bool>,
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

/// What is stored of a code: SHA-224 of the address and the code, in hex.
fn stored(email: &str, code: &Secret<String>) -> Secret<String> {
    let digest = Sha224::digest(format!("{email}{}", code.expose()));
    Secret::new(digest.iter().map(|byte| format!("{byte:02x}")).collect())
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
        fits(&template, VARIABLES)?;
        Ok(Self {
            store,
            mailer,
            template,
            settings,
        })
    }

    /// `POST /email-code`: e-mails a code to a user's confirmed address, or one signing up, once the request is answered. A
    /// malformed request is refused; any other gets the one answer.
    #[tracing::instrument(skip_all)]
    pub fn request(
        self: &Arc<Self>,
        core: &Arc<Core>,
        origin: Origin,
        request: CodeRequest,
    ) -> Result<Value, AuthError> {
        self.ask(core, origin, request, false)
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
        self.ask(core, origin, request, true)
    }

    /// Answers a well-formed request for an e-mail, and leaves the rest to the background: finding the
    /// user, the limits, the e-mail and the audit entry, which records what truly happened. The answer is
    /// made before the address is looked at, so it is the same, and as quick, for every address.
    fn ask(
        self: &Arc<Self>,
        core: &Arc<Core>,
        origin: Origin,
        request: CodeRequest,
        confirmation: bool,
    ) -> Result<Value, AuthError> {
        let email = input::email(&text(request.email))?;
        let mut trail = Trail::default().with("method", NAME);
        if confirmation {
            trail.set("sent", "confirmation");
        }
        let (method, work_core) = (self.clone(), core.clone());
        core.after_answer(async move {
            let asked = method.send(&work_core, origin, &email, confirmation, &mut trail).await;
            let (done, refused) = ("sign_in_requested", "sign_in_request_refused");
            work_core.outcome(origin, done, refused, trail, &asked).await;
        });
        Ok(self.settings(&core.config))
    }

    /// E-mails a code: the trail is told who asked and why nothing was sent; an error is the store's.
    async fn send(
        &self,
        core: &Core,
        origin: Origin,
        email: &str,
        confirmation: bool,
        trail: &mut Trail,
    ) -> Result<(), AuthError> {
        let Some(to) = recipient(core, origin, email, confirmation, trail).await? else {
            return Ok(());
        };
        let code = new_code()?;
        // The code before, if any, is replaced: one code to a user.
        self.store
            .save_code(&to.user, confirmation, &stored(&to.user.email, &code), to.now)
            .await
            .map_err(|error| AuthError::from_store(error, "Error sending email code"))?;
        let minutes = self.settings.lifetime.num_minutes().to_string();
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

    /// `POST /email-code/verify`: a session for the code of an e-mail, with the address it went to. Once.
    #[tracing::instrument(skip_all)]
    pub async fn verify(&self, core: &Core, origin: Origin, request: VerifyCodeRequest) -> Result<Session, AuthError> {
        let mut trail = Trail::default();
        let (proof, account_role) = match input::role(request.account_role) {
            Ok(role) => {
                let confirmation = request.confirmation.unwrap_or(false);
                let code = request.code.filter(|code| !code.expose().is_empty());
                let proof = match code {
                    // Nothing typed is not a try.
                    None => Err(AuthError::validation("A code is required")),
                    Some(code) => match input::email(&text(request.email)) {
                        Ok(email) => self.check(core, &email, &code, confirmation, &mut trail).await,
                        Err(refused) => Err(refused),
                    },
                };
                (proof, role)
            }
            Err(refused) => (Err(refused), None),
        };
        core.sign_in(origin, self, proof, account_role, trail).await
    }

    /// Checks a code without using it up: [`Core::sign_in`] does that as the session is made.
    async fn check(
        &self,
        core: &Core,
        email: &str,
        code: &Secret<String>,
        confirmation: bool,
        trail: &mut Trail,
    ) -> Result<CodeProof, AuthError> {
        let now = core.clock.now();
        let failed = |error| AuthError::from_store(error, "Database error verifying code");
        let found = core.store.user_by_identity(EMAIL, email).await.map_err(failed)?;
        trail.who = match &found {
            Some(user) => Who::User(user.id),
            None => Who::Address(email.to_owned()),
        };
        // The try is counted first, whatever the code: no more than the allowed number are ever compared.
        // An address without a user runs the same statement, for an id no user has.
        let user_id = found.as_ref().map_or(Uuid::nil(), |user| user.id);
        let attempt = self.store.code_attempt(user_id, confirmation).await.map_err(failed)?;
        // The code is hashed and compared whatever the cause of a refusal (with no code waiting, against
        // its own hash), so no address without a user or a code is refused with less work.
        let given = stored(found.as_ref().map_or(email, |user| user.email.as_str()), code);
        let expected = attempt.as_ref().map_or(&given, |attempt| &attempt.code_hash);
        let right = bool::from(given.expose().as_bytes().ct_eq(expected.expose().as_bytes()));
        let Some(user) = found else {
            return Err(trail.refuse("no_user", refused()));
        };
        let Some(attempt) = attempt else {
            return Err(trail.refuse("no_code", refused()));
        };
        if attempt.attempts > self.settings.attempts {
            return Err(trail.refuse("too_many_attempts", refused()));
        }
        if now > attempt.saved_at + self.settings.lifetime {
            return Err(trail.refuse("expired", refused()));
        }
        if !right {
            return Err(trail.refuse("wrong_code", refused()));
        }
        // Only to whoever holds the right code is a ban told: the core checks it next.
        let confirms = confirmation || !user.is_confirmed();
        Ok(CodeProof {
            store: self.store.clone(),
            user,
            confirmation,
            code_hash: attempt.code_hash,
            confirms,
            not_used: OnceLock::new(),
        })
    }
}

/// A right code, not yet used up.
struct CodeProof {
    store: Arc<dyn EmailCodeStore>,
    user: User,
    confirmation: bool,
    /// The code's hash as the store keeps it.
    code_hash: Secret<String>,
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

    async fn redeem(&self, session: NewSession, now: DateTime<Utc>) -> Result<Option<User>, StoreError> {
        let redeemed = self
            .store
            .redeem_code(self.confirmation, &self.code_hash, self.confirms, session, now)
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

    /// `otp`: a code used once is a one-time password as RFC 4949 defines it ("each password is used
    /// only once as authentication information"), which RFC 8176 section 2 names `otp`.
    fn amr(&self) -> &'static str {
        "otp"
    }

    /// How long a code is good for, the tries it allows, and the wait before another to the same address:
    /// the answer to whoever asks for one, the same for every address.
    fn settings(&self, config: &AuthConfig) -> Value {
        json!({
            "lifetime": self.settings.lifetime.num_seconds(),
            "max_attempts": self.settings.attempts,
            "interval": config.email_interval.num_seconds(),
        })
    }

    /// A code goes `kept` after it ran out; a used one went as it was used.
    async fn delete_expired(&self, now: DateTime<Utc>, kept: Duration) -> Result<u64, StoreError> {
        let saved_before = now - self.settings.lifetime - kept;
        in_batches(|limit| self.store.delete_expired_codes(saved_before, limit)).await
    }

    #[cfg(feature = "axum")]
    fn routes(self: Arc<Self>, core: Arc<Core>) -> Vec<(&'static str, axum::routing::MethodRouter)> {
        http::routes(self, core)
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;

    #[test]
    fn a_code_is_six_digits_and_only_its_hash_is_kept() {
        let code = new_code().unwrap();
        assert_eq!(code.expose().len(), 6);
        assert!(code.expose().chars().all(|c| c.is_ascii_digit()));
        // SHA-224("a@b.c" + "123456"), as `sha224sum` gives it.
        let hashed = stored("a@b.c", &Secret::new("123456".to_owned()));
        assert_eq!(
            hashed.expose(),
            "19fc8045654795b943ae7db4b637d9ee44d1dc98644c90a3fb01fa3f"
        );
    }

    #[test]
    fn a_number_that_would_favour_the_low_codes_is_thrown_away() {
        let from = |numbers: &[u32]| {
            let mut numbers = numbers.iter().copied();
            let code = code_from(|| Ok::<_, Infallible>(numbers.next().unwrap())).unwrap();
            (code.expose().clone(), numbers.count())
        };
        assert_eq!(from(&[0]), ("000000".to_owned(), 0));
        assert_eq!(from(&[123, 9]), ("000123".to_owned(), 1));
        assert_eq!(from(&[1_000_000]), ("000000".to_owned(), 0));
        // 4_294_000_000 is the largest multiple of a million a u32 holds: the 967_296 numbers from it up
        // are thrown away, or the codes 000000 to 967295 would each be likelier than the rest.
        assert_eq!(from(&[4_293_999_999]), ("999999".to_owned(), 0));
        assert_eq!(from(&[4_294_000_000, u32::MAX, 42]), ("000042".to_owned(), 0));
        // The generator failing is an error, never a code.
        assert_eq!(code_from(|| Err::<u32, _>("no entropy")).err(), Some("no entropy"));
    }

    #[test]
    fn unsafe_settings_are_refused() {
        let good = EmailCodeSettings::default();
        assert_eq!(good.validate(), Ok(()));
        let long = EmailCodeSettings {
            lifetime: Duration::days(1),
            ..good
        };
        assert!(long.validate().unwrap_err().contains("e-mailed code"));
        let lifetime = |seconds| EmailCodeSettings {
            lifetime: Duration::seconds(seconds),
            ..good
        };
        assert_eq!(lifetime(600).validate(), Ok(()));
        assert!(lifetime(601).validate().is_err());
        for attempts in [0, 1000] {
            let settings = EmailCodeSettings { attempts, ..good };
            assert!(settings.validate().unwrap_err().contains("tries"));
        }
        // A template made for another e-mail.
        let template = EmailTemplate::new("Your code", "{{ link }}", &["link"]).unwrap();
        assert!(fits(&template, VARIABLES).unwrap_err().contains("{{ link }}"));
    }

    /// Codes from the operating system's generator: every digit in every place about a tenth of the time.
    #[test]
    fn codes_are_spread_evenly_over_their_digits() {
        const CODES: usize = 60_000;
        let mut seen = [[0usize; 10]; 6];
        let mut distinct = std::collections::HashSet::new();
        for _ in 0..CODES {
            let code = new_code().unwrap();
            for (place, digit) in code.expose().bytes().enumerate() {
                seen[place][usize::from(digit - b'0')] += 1;
            }
            distinct.insert(code.expose().clone());
        }
        // Expected 6000 each, with a standard deviation of 73: 600 off is not chance.
        for (place, digits) in seen.iter().enumerate() {
            for (digit, count) in digits.iter().enumerate() {
                assert!((5400..=6600).contains(count), "digit {digit} in place {place}: {count}");
            }
        }
        // 60 000 draws from a million codes repeat about 1 750 times; a generator stuck on few codes would
        // repeat far more.
        assert!(distinct.len() > 57_000, "{}", distinct.len());
    }
}
