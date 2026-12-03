//! Signing in by a code e-mailed to the login's address and typed into the app: six digits, and no
//! link.
//!
//! What keeps six digits safe:
//! - the code comes from the operating system's generator, each of the million codes as likely as any;
//! - only its hash is stored, as the login's one-time token (so a new code replaces the one before);
//! - it is good once, and for a set time;
//! - it allows a set number of tries, counted by the store before the code is even compared, so that
//!   tries made at once are each counted; after them it is dead, and the right code is refused too;
//! - the comparison takes the same time whatever the code;
//! - every refusal reads the same, so that a guess learns nothing: not whether the address has a login,
//!   nor whether a code is waiting, nor how close it was.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rand::TryRng;
use rand::rngs::SysRng;
use serde_json::{Value, json};
use sha2::{Digest, Sha224};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::{Checked, LinkKind, Proof, SignInMethod, StartRequest, recipient};
use crate::core::audit::{Trail, Who};
use crate::core::config::AuthConfig;
use crate::core::error::{AuthError, StoreError};
use crate::core::model::User;
use crate::core::ports::{EmailKind, SignInEmail};
use crate::core::secret::Secret;
use crate::core::service::Core;
use crate::store::NewSession;

pub mod store;

use store::EmailCodeStore;

pub const CODE_DIGITS: u32 = 6;
/// What marks a login's one-time token as a code's hash: one a link's token is never taken for.
pub const CODE_PREFIX: &str = "code_";
const REFUSED: &str = "Token has expired or is invalid";

/// Codes: e-mailed, and accepted, only when this is the way to sign in by e-mail (`enabled`).
#[derive(Clone)]
pub struct EmailCode {
    pub enabled: bool,
    pub store: Arc<dyn EmailCodeStore>,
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

/// What is stored of a code: SHA-224 of the address and the code, in hex, marked as a code's.
fn stored(email: &str, code: &Secret<String>) -> Secret<String> {
    let digest = Sha224::digest(format!("{email}{}", code.expose()));
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    Secret::new(format!("{CODE_PREFIX}{hex}"))
}

fn refused() -> AuthError {
    AuthError::forbidden("otp_expired", REFUSED)
}

#[async_trait]
impl SignInMethod for EmailCode {
    fn sends_email(&self) -> bool {
        self.enabled
    }

    /// How long a code is good for, the tries it allows, and the wait before another to the same address.
    fn email_terms(&self, config: &AuthConfig) -> Value {
        json!({
            "lifetime": config.email_code_lifetime.num_seconds(),
            "max_attempts": config.email_code_attempts,
            "interval": config.email_interval.num_seconds(),
        })
    }

    fn handles(&self, proof: &Proof) -> bool {
        matches!(proof, Proof::Code { .. })
    }

    /// E-mails a code. A PKCE challenge, which a client made for links may send, is not used: the code
    /// is typed into the app that asked for it, and there is no browser to hand anything over from.
    #[tracing::instrument(name = "email_code.start", skip_all, fields(verification_type = request.verification_type))]
    async fn start(&self, core: &Core, request: StartRequest, trail: &mut Trail) -> Result<(), AuthError> {
        trail.set("method", "email_code");
        let Some(to) = recipient(core, &request, trail).await? else {
            return Ok(());
        };
        let code = new_code()?;
        // The code before, if any, is replaced: one code to a login.
        self.store
            .save_code(&to.user, to.kind, &stored(&to.user.email, &code), to.now)
            .await
            .map_err(|error| AuthError::from_store(error, "Error sending email code"))?;
        let email = SignInEmail {
            kind: EmailKind::Code,
            to: to.user.email.clone(),
            link: Secret::new(String::new()),
            otp: code,
            token_hash: Secret::new(String::new()),
            site_url: core.config.site_url.clone(),
            redirect_to: String::new(),
            lifetime: core.config.email_code_lifetime,
        };
        if let Err(error) = core.mailer.send(email).await {
            tracing::error!(user_id = %to.user.id, error, "sending a code failed");
            return trail.refuse("send_failed", Ok(()));
        }
        tracing::info!(user_id = %to.user.id, "code sent");
        Ok(())
    }

    async fn check(&self, core: &Core, proof: &Proof, trail: &mut Trail) -> Result<Checked, AuthError> {
        if !self.enabled {
            return Err(trail.refuse(
                "codes_off",
                AuthError::unprocessable("otp_disabled", "Sign-in by e-mailed code is not enabled"),
            ));
        }
        let Proof::Code {
            verification_type,
            email,
            code,
        } = proof
        else {
            return Err(AuthError::validation("Verify requires a token"));
        };
        let kind = match verification_type.as_str() {
            "email" | "magiclink" => LinkKind::Recovery,
            "signup" => LinkKind::Confirmation,
            _ => return Err(AuthError::validation("Invalid email verification type")),
        };
        let now = core.clock.now();
        let failed = |error| AuthError::from_store(error, "Database error verifying code");
        let found = core
            .store
            .user_by_email(email, &core.config.audience)
            .await
            .map_err(failed)?;
        trail.who = match &found {
            Some(user) => Who::Login(user.id),
            None => Who::Address(email.clone()),
        };
        // The try is counted first, whatever the code: no more than the allowed number are ever compared.
        // An address without a login runs the same statement, for an id no login has.
        let login = found.as_ref().map_or(Uuid::nil(), |user| user.id);
        let attempt = self.store.code_attempt(login, kind, now).await.map_err(failed)?;
        let Some(user) = found else {
            return Err(trail.refuse("no_login", refused()));
        };
        let Some(attempt) = attempt else {
            return Err(trail.refuse("no_code", refused()));
        };
        if attempt.attempts > core.config.email_code_attempts {
            return Err(trail.refuse("too_many_attempts", refused()));
        }
        let sent_at = match kind {
            LinkKind::Recovery => user.recovery_sent_at,
            LinkKind::Confirmation => user.confirmation_sent_at,
        };
        if sent_at.is_none_or(|sent| now > sent + core.config.email_code_lifetime) {
            return Err(trail.refuse("expired", refused()));
        }
        let given = stored(&user.email, code);
        let right = given.expose().as_bytes().ct_eq(attempt.token_hash.expose().as_bytes());
        if !bool::from(right) {
            return Err(trail.refuse("wrong_code", refused()));
        }
        // Only to whoever holds the right code is a ban told.
        if user.is_banned(now) {
            return Err(trail.refuse("banned", AuthError::forbidden("user_banned", "User is banned")));
        }
        let confirms = kind == LinkKind::Confirmation || !user.is_confirmed();
        Ok(Checked {
            user,
            kind,
            token: attempt.token_hash,
            confirms,
        })
    }

    async fn redeem(
        &self,
        checked: &Checked,
        session: NewSession,
        now: DateTime<Utc>,
    ) -> Result<Option<User>, StoreError> {
        let Checked {
            kind, token, confirms, ..
        } = checked;
        self.store.redeem_code(*kind, token, *confirms, session, now).await
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;

    #[test]
    fn a_code_is_six_digits_and_its_hash_is_marked_as_a_code_s() {
        let code = new_code().unwrap();
        assert_eq!(code.expose().len(), 6);
        assert!(code.expose().chars().all(|c| c.is_ascii_digit()));
        // SHA-224("a@b.c" + "123456"), as `sha224sum` gives it.
        let hashed = stored("a@b.c", &Secret::new("123456".to_owned()));
        assert_eq!(
            hashed.expose(),
            "code_19fc8045654795b943ae7db4b637d9ee44d1dc98644c90a3fb01fa3f"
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
