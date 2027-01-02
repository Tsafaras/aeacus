//! A second step: a code from an authenticator app, asked after any first step of a user who turned
//! it on, never a way in by itself. The codes are RFC 6238's as the apps make them: HMAC-SHA-1, six
//! digits, thirty seconds. Its routes: `GET /totp` (whether the caller has it, and its recovery codes
//! left), `POST /totp/enroll` (a secret, shown once), `POST /totp/verify` (a code, for the session, or to
//! turn the secret on), `POST /totp/recovery-codes` (ten new ones), `POST /totp/disable` and
//! `DELETE /admin/users/{id}/totp`.
//!
//! What keeps six digits safe:
//! - the secret is 160 random bits (RFC 4226 section 4, R6), stored encrypted under a key the host
//!   gives (RFC 6238 section 5.1), with the key's id, and a [`Secret`] in memory;
//! - a try needs the ticket of a first step, or a session;
//! - tries are counted by the store before the code is compared, for the user, whatever ticket or
//!   session they come with (RFC 4226 section 7.3); after the last, every code is refused, the right one
//!   too, until no try was made for as long as a ticket lasts;
//! - a code is accepted once: the store keeps the time step of the last one accepted, and refuses that
//!   step and any before it (RFC 6238 section 5.2);
//! - a code of the step before or after the server's is accepted, no more (sections 5.2 and 6);
//! - the comparison takes the same time whatever the code, and is made whatever the cause;
//! - every refusal reads the same.
//!
//! With the secret come ten recovery codes, shown once and stored as hashes; each works once, in place
//! of a code.
//!
//! The key can change ([`TotpKeys`]): the newest seals new secrets, and a secret under an older one is
//! sealed again under the newest when a code from it is next accepted, in the statement that uses the
//! code up (OWASP ASVS 5.0 requirement 11.2.2: "possible to replace keys ... and re-encrypt data").

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use jiff::Timestamp;
use rand::TryRng;
use rand::rngs::SysRng;
use serde::Deserialize;
use serde_json::{Value, json};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::{Asked, Proof, SecondStep, SignInMethod};
use crate::core::audit::{Origin, Trail, Who};
use crate::core::config::AuthConfig;
use crate::core::error::{AuthError, StoreError};
use crate::core::expiry::in_batches;
use crate::core::model::{Factor, SignedIn, Ticket, User};
use crate::core::secret::{Secret, sha256_hex};
use crate::core::service::{Authenticated, Change, Core, Suspicion};
use crate::store::Grant;

#[cfg(feature = "axum")]
mod http;
pub mod store;

use store::{Attempt, Code, Confirm, Sealed, TotpStore, Use};

/// Its name: in a session's steps, the audit log and `GET /settings`.
pub const NAME: &str = "totp";
/// What the authenticator apps make: RFC 4226 section 5.3's six digits, the least it allows.
pub const DIGITS: u32 = 6;
/// The time step X of RFC 6238 section 4.1, in seconds: its default, and the apps'.
pub const PERIOD: i64 = 30;
/// RFC 4226 section 4, R6: "RECOMMENDs a shared secret length of 160 bits", which is also the length of
/// the HMAC's output (RFC 6238 section 5.1).
const SECRET_BYTES: usize = 20;
/// How many recovery codes come with a secret.
pub const RECOVERY_CODES: usize = 10;
/// A recovery code is 120 random bits: over the 112 from which OWASP ASVS 5.0 requirement 6.5.2 takes a
/// plain hash to be enough for a lookup secret.
const RECOVERY_BYTES: usize = 15;
/// A secret never confirmed is deleted this long after it was made, and the retention.
const UNCONFIRMED: Duration = Duration::from_hours(1);

/// Who it is asked of, and the tries it allows.
///
/// Read from a host's configuration as [`crate::AuthConfig`] is: `issuer` must be named, and the others
/// have the defaults of [`TotpSettings::new`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TotpSettings {
    /// What the authenticator app shows the secret under: the application's name.
    pub issuer: String,
    /// Asked of every user: one without it turns it on with the ticket of its first step, before any
    /// session. Otherwise it is offered: asked of those who turned it on.
    #[serde(default)]
    pub required: bool,
    /// After this many tries, right or wrong, every code is refused until none was tried for as long
    /// as a ticket lasts.
    #[serde(default = "tries")]
    pub attempts: u32,
}

fn tries() -> u32 {
    5
}

impl TotpSettings {
    /// Offered, five tries, under the application's name.
    pub fn new(issuer: &str) -> Self {
        Self {
            issuer: issuer.to_owned(),
            required: false,
            attempts: tries(),
        }
    }

    /// Refuses settings that aren't safe, saying which.
    pub fn validate(&self) -> Result<(), String> {
        // The label of the secret's URI is `issuer:account`: a colon would end the name early.
        if self.issuer.trim().is_empty() || self.issuer.contains(':') {
            return Err("the name an authenticator app shows must be set, without a colon".to_owned());
        }
        // Three codes are right at any time: few tries (RFC 4226 section 7.3: "as low as possible").
        if !(1..=10).contains(&self.attempts) {
            return Err("the tries a second step allows must be between 1 and 10".to_owned());
        }
        Ok(())
    }
}

/// The keys the secrets are encrypted under, each with its id, oldest first: the last, the newest,
/// seals new secrets and those sealed again. Each is 32 bytes of the host's, from the operating
/// system's generator, kept where its other keys are.
pub struct TotpKeys(Vec<(String, Secret<[u8; 32]>)>);

impl TotpKeys {
    /// The keys, oldest first; refused if there are none, or an id is empty, longer than 64 bytes, not
    /// letters, digits, `.`, `_` or `-`, or given twice.
    pub fn new(keys: Vec<(String, Secret<[u8; 32]>)>) -> Result<Self, String> {
        let fits = |id: &str| {
            (1..=64).contains(&id.len())
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        };
        if keys.is_empty() {
            return Err("a second step needs a key to encrypt its secrets under".to_owned());
        }
        for (at, (id, _)) in keys.iter().enumerate() {
            if !fits(id) {
                return Err(format!("the id of a second step's key is not one: {id:?}"));
            }
            if keys.iter().skip(at + 1).any(|(other, _)| other == id) {
                return Err(format!("two of a second step's keys are {id:?}"));
            }
        }
        Ok(Self(keys))
    }

    /// The newest key, which seals: there is one, `new` saw to it.
    fn newest(&self) -> Option<&(String, Secret<[u8; 32]>)> {
        self.0.last()
    }
}

/// The second step: its store, the keys its secrets are encrypted under, and its settings.
pub struct Totp {
    store: Arc<dyn TotpStore>,
    keys: TotpKeys,
    settings: TotpSettings,
}

/// `POST /totp/enroll`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct EnrollRequest {
    /// The ticket of a first step, for a user who must have a second step and has none. Without one,
    /// the caller's token.
    pub ticket: Option<Secret<String>>,
}

/// `POST /totp/verify`, `POST /totp/disable` and `POST /totp/recovery-codes`: a code, or a recovery code.
/// The last two take neither from a user who has just proved itself again with a passkey.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct CodeRequest {
    /// The ticket of the first step (`/totp/verify` alone). Without one, the caller's token.
    pub ticket: Option<Secret<String>>,
    /// The code the authenticator app shows.
    pub code: Option<Secret<String>>,
    /// A recovery code, in place of `code`.
    pub recovery_code: Option<Secret<String>>,
}

/// What a code got its user ([`Totp::verify`]).
#[derive(Debug, Clone)]
pub struct Verified {
    /// The session, or the step added to the one the user has.
    pub signed_in: SignedIn,
    /// With the first code of a secret, which turned it on, its recovery codes, shown once: the store
    /// keeps their hashes.
    pub recovery_codes: Option<Vec<Secret<String>>>,
}

/// RFC 4226 section 5.3: HMAC-SHA-1 of the counter, high-order byte first, truncated dynamically to
/// 31 bits and reduced modulo 10^digits.
fn hotp(key: &[u8], counter: u64, digits: u32) -> Option<u32> {
    // HMAC takes a key of any length (RFC 2104 section 2): this refuses none.
    let mut mac = Hmac::<Sha1>::new_from_slice(key).ok()?;
    mac.update(&counter.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    // "the low-order 4 bits of String[19]", then "the Last 31 bits" of the four bytes from there.
    let offset = usize::from(hash.last()? & 0xf);
    let bytes: [u8; 4] = hash.get(offset..offset + 4)?.try_into().ok()?;
    Some((u32::from_be_bytes(bytes) & 0x7fff_ffff) % 10u32.pow(digits))
}

/// RFC 6238 section 4.2: T, the number of time steps since the epoch (T0 = 0), "where the default floor
/// function is used"; a 64-bit number, as it asks for the years past 2038.
fn time_step(at: Timestamp) -> u64 {
    u64::try_from(at.as_second().div_euclid(PERIOD)).unwrap_or(0)
}

/// The time step a code is of: the server's, the one before (RFC 6238 section 5.2: "at most one time
/// step is allowed as the network delay") or the one after (section 6: a clock ahead), no more, and only
/// one after `last`, the last step accepted (section 5.2: the verifier "MUST NOT accept the second
/// attempt of the OTP after the successful validation"). All three are compared, each in constant time,
/// whatever the code. Else why not, for the audit log.
fn step_of(key: &[u8], code: &str, now: Timestamp, last: u64) -> Result<u64, &'static str> {
    let current = time_step(now);
    let (mut fresh, mut used) = (None, false);
    for step in [current.saturating_sub(1), current, current.saturating_add(1)] {
        // A code that can't be made is one nothing equals.
        let expected = hotp(key, step, DIGITS).map_or_else(String::new, |code| format!("{code:06}"));
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
            if step > last {
                fresh = fresh.or(Some(step));
            } else {
                used = true;
            }
        }
    }
    fresh.ok_or(if used { "code_reused" } else { "wrong_code" })
}

/// RFC 4648 section 6's base 32, without its padding: how the apps take a secret, typed or in a URI.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let digit = |bits: u32| char::from(ALPHABET[(bits & 31) as usize]);
    let (mut text, mut buffer, mut held) = (String::new(), 0u32, 0);
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        held += 8;
        while held >= 5 {
            held -= 5;
            text.push(digit(buffer >> held));
        }
    }
    if held > 0 {
        text.push(digit(buffer << (5 - held)));
    }
    text
}

/// Random bytes from the operating system's generator.
fn random<const N: usize>() -> Result<[u8; N], AuthError> {
    let mut bytes = [0u8; N];
    let filled = SysRng.try_fill_bytes(&mut bytes);
    filled.map_err(|_| AuthError::internal("Error generating a secret"))?;
    Ok(bytes)
}

/// A recovery code as it is shown: 120 random bits in base 32, in groups of four.
fn new_recovery_code() -> Result<Secret<String>, AuthError> {
    let text = base32(&random::<RECOVERY_BYTES>()?);
    let groups: Vec<&str> = (0..text.len())
        .step_by(4)
        .filter_map(|at| text.get(at..at + 4))
        .collect();
    Ok(Secret::new(groups.join("-")))
}

fn new_recovery_codes() -> Result<Vec<Secret<String>>, AuthError> {
    (0..RECOVERY_CODES).map(|_| new_recovery_code()).collect()
}

/// What is stored of a recovery code: the SHA-256 of its letters and digits, however it was typed.
fn recovery_hash(code: &Secret<String>) -> Secret<String> {
    let typed = code.expose().chars().filter(char::is_ascii_alphanumeric);
    sha256_hex(&Secret::new(typed.map(|c| c.to_ascii_uppercase()).collect()))
}

/// The one refusal of a second step, whatever the cause.
fn refused() -> AuthError {
    AuthError::new(401, "second_step_invalid", "The code is wrong or has run out")
}

fn store_failed(error: StoreError) -> AuthError {
    AuthError::from_store(error, "Database error verifying the second step")
}

/// A code or a recovery code as it was sent: exactly one, or the request is malformed.
enum Given {
    Code(Secret<String>),
    Recovery(Secret<String>),
}

impl Given {
    fn of(request: &CodeRequest) -> Result<Self, AuthError> {
        let sent = |field: &Option<Secret<String>>| field.clone().filter(|text| !text.expose().is_empty());
        match (sent(&request.code), sent(&request.recovery_code)) {
            (Some(code), None) => Ok(Self::Code(code)),
            (None, Some(code)) => Ok(Self::Recovery(code)),
            // Nothing typed is not a try.
            _ => Err(AuthError::validation("A code or a recovery code is required, not both")),
        }
    }
}

/// The refusal of a user signed in that has no second step to change.
fn not_found() -> AuthError {
    AuthError::not_found("second_step_not_found", "The user has no second step")
}

/// A right try, not yet used up.
struct Checked {
    used: Use,
    /// The recovery codes it turns on, as they are shown.
    recovery_codes: Option<Vec<Secret<String>>>,
}

impl Totp {
    /// The second step, with its store, the keys the secrets are encrypted under, and its settings,
    /// which are refused if they aren't safe.
    pub fn new(store: Arc<dyn TotpStore>, keys: TotpKeys, settings: TotpSettings) -> Result<Self, String> {
        settings.validate()?;
        Ok(Self { store, keys, settings })
    }

    /// How many secrets are under each key id: a key can be dropped once none is under it. Those of users who never sign in again stay under their key; an
    /// admin removes their second step to be done with it.
    #[tracing::instrument(skip_all)]
    pub async fn secrets_by_key(&self) -> Result<Vec<(String, u64)>, StoreError> {
        self.store.count_by_key().await
    }

    fn cipher(key: &Secret<[u8; 32]>) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&Key::from(*key.expose()))
    }

    /// The secret as it is stored, under the newest key: a random nonce, then the secret encrypted and
    /// authenticated with the user's id, so that one user's row put in another's place opens nothing.
    fn seal(&self, user_id: Uuid, secret: &[u8]) -> Result<Sealed, AuthError> {
        let failed = || AuthError::internal("Error encrypting a secret");
        let (key_id, key) = self.keys.newest().ok_or_else(failed)?;
        let nonce = random::<24>()?;
        let payload = Payload {
            msg: secret,
            aad: user_id.as_bytes(),
        };
        let sealed = Self::cipher(key).encrypt(&XNonce::from(nonce), payload);
        let sealed = sealed.map_err(|_| failed())?;
        Ok(Sealed {
            key_id: key_id.clone(),
            secret: [nonce.as_slice(), &sealed].concat(),
        })
    }

    /// The secret of a row, if it opens for this user under the key of its id.
    fn open(&self, user_id: Uuid, key_id: &str, sealed: &[u8]) -> Option<Secret<Vec<u8>>> {
        let (nonce, sealed) = sealed.split_at_checked(24)?;
        let nonce: [u8; 24] = nonce.try_into().ok()?;
        let keys = self.keys.0.iter();
        let mut keys = keys.filter(|(id, _)| key_id == id);
        keys.find_map(|(_, key)| {
            let payload = Payload {
                msg: sealed,
                aad: user_id.as_bytes(),
            };
            Self::cipher(key).decrypt(&XNonce::from(nonce), payload).ok()
        })
        .map(Secret::new)
    }

    /// The URI an authenticator app reads from a QR code: the Key URI format the apps share, which is
    /// no standard. The algorithm, digits and period are RFC 6238's defaults, named all the same.
    fn uri(&self, email: &str, secret: &str) -> String {
        let encode = |text: &str| url::form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>();
        let (label, issuer) = (
            encode(&format!("{}:{email}", self.settings.issuer)),
            encode(&self.settings.issuer),
        );
        let uri = format!(
            "otpauth://totp/{label}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={PERIOD}"
        );
        // A space as `%20`: the apps do not all take a `+` for one.
        uri.replace('+', "%20")
    }

    /// The user a ticket is for, while the ticket is good. The store is asked the same whether or not
    /// there is such a ticket.
    async fn holder(&self, core: &Core, token: &Secret<String>) -> Result<Option<(Ticket, User)>, AuthError> {
        let ticket = core.ticket(token).await?;
        let id = ticket.as_ref().map_or(Uuid::nil(), |ticket| ticket.user_id);
        let user = core.store.user_by_id(id).await.map_err(store_failed)?;
        Ok(ticket.zip(user))
    }

    /// `POST /totp/enroll`: a secret for the caller, shown once, as text and as a URI for a QR code. It
    /// is the user's second step only once a code made from it is typed (`POST /totp/verify`). For a
    /// user signed in who has just proved itself again ([`Core::require_fresh_proof`]), or, where the
    /// step is required, with the ticket of a first step; never over a secret already turned on.
    #[tracing::instrument(skip_all)]
    pub async fn enroll(
        &self,
        core: &Core,
        origin: Origin,
        request: EnrollRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<Value, AuthError> {
        let ticket = request.ticket.filter(|ticket| !ticket.expose().is_empty());
        let (user, fresh) = match &ticket {
            Some(ticket) => (self.holder(core, ticket).await?.map(|(_, user)| user), Ok(())),
            None => {
                let caller = core.authenticate(bearer).await?;
                let fresh = core.require_fresh_proof(&caller);
                (Some(caller.user), fresh)
            }
        };
        let mut trail = Trail::default().with("by", "user");
        let started = match (&user, fresh) {
            (Some(user), Ok(())) => {
                trail.who = Who::User(user.id);
                self.start(core, user, ticket.is_some()).await
            }
            (Some(user), Err(stale)) => {
                trail.who = Who::User(user.id);
                Err(stale)
            }
            // Whoever holds no good ticket is refused as for a wrong code: nothing of a user is told.
            (None, _) => Err(trail.refuse("no_ticket", refused())),
        };
        // A secret made is no change yet: the entry of one turned on is written when it is.
        core.refused(origin, "second_step_add_refused", trail, &started).await;
        started
    }

    async fn start(&self, core: &Core, user: &User, by_ticket: bool) -> Result<Value, AuthError> {
        let secret = Secret::new(random::<SECRET_BYTES>()?);
        let sealed = self.seal(user.id, secret.expose())?;
        let saved = self.store.save_secret(user.id, &sealed, core.clock.now()).await;
        if !saved.map_err(store_failed)? {
            // With a ticket, as any refusal of it; signed in, the user is told what it has.
            return Err(if by_ticket {
                refused()
            } else {
                AuthError::new(409, "second_step_on", "A second step is on already: turn it off first")
            });
        }
        let text = base32(secret.expose());
        Ok(json!({ "secret": text, "uri": self.uri(&user.email, &text) }))
    }

    /// Counts a try at the user's second step and checks what was typed, without using it up. The try
    /// is counted first, and the code compared, whatever the cause of a refusal: an id no user has runs
    /// the same statement and the same comparison.
    async fn check(
        &self,
        core: &Core,
        user: Option<&User>,
        ticket: Option<&Secret<String>>,
        given: &Given,
        now: Timestamp,
        trail: &mut Trail,
    ) -> Result<Checked, AuthError> {
        let quiet = core.config.second_step_lifetime;
        let user_id = user.map_or(Uuid::nil(), |user| user.id);
        let recovery = match given {
            Given::Recovery(code) => Some(recovery_hash(code)),
            Given::Code(_) => None,
        };
        let attempt = self.store.attempt(user_id, recovery.as_ref(), now, now - quiet).await;
        let attempt = attempt.map_err(store_failed)?;
        let secret = attempt
            .as_ref()
            .and_then(|attempt| self.open(user_id, &attempt.key_id, &attempt.sealed));
        let opened = secret.is_some();
        if attempt.is_some() && !opened {
            // Its key was dropped too soon, or is not given: no code of it is right until it is again.
            tracing::error!(user_id = %user_id, "a second step's secret opens under none of the keys given");
        }
        // With no secret to compare against, one nobody has: the same work.
        let key = secret.map_or_else(|| vec![0; SECRET_BYTES], Secret::into_inner);
        let last = attempt.as_ref().map_or(0, |attempt| attempt.last_step);
        let typed = match given {
            Given::Code(code) => code.expose().as_str(),
            Given::Recovery(_) => "",
        };
        let step = step_of(&key, typed, now, last);
        if user.is_none() {
            return Err(trail.refuse("no_ticket", refused()));
        }
        let Some(Attempt {
            sealed,
            key_id,
            confirmed,
            attempts,
            recovery: known,
            ..
        }) = attempt
        else {
            return Err(trail.refuse("no_second_step", refused()));
        };
        if attempts > self.settings.attempts {
            return Err(trail.refuse("too_many_attempts", refused()));
        }
        let code = match (recovery, step) {
            (Some(hash), _) if known && confirmed => Ok(Code::Recovery(hash)),
            (Some(_), _) => Err("wrong_code"),
            (None, step) => step.map(Code::Step),
        };
        let code = match code {
            Ok(code) => code,
            Err(why) => {
                // The first step was passed, or the user is signed in, and this one failed (OWASP ASVS
                // 5.0, 6.3.5: "only one of multiple factors"). Told at the first wrong try of a run
                // only: once at most between two right codes or quiet spells, whoever keeps guessing.
                // The right code after it tells nothing more: the user has heard of the run.
                if let Some(user) = user.filter(|_| confirmed && attempts == 1)
                    && core.config.notify_second_step_failed
                {
                    core.notify_attempt(user, Suspicion::SecondStepFailed, NAME, "");
                }
                return Err(trail.refuse(why, refused()));
            }
        };
        // The first code typed of a secret turns it on, and its recovery codes are made.
        let recovery_codes = if confirmed { None } else { Some(new_recovery_codes()?) };
        // Under an older key: sealed again under the newest, to be kept in the step that uses the code up. A secret that opened under no key (a recovery code is right
        // without it) is left as it is.
        let newest = self.keys.newest().map(|(id, _)| id);
        let reseal = match opened && Some(&key_id) != newest {
            true => Some(self.seal(user_id, &key)?),
            false => None,
        };
        let used = Use {
            reseal,
            user_id,
            sealed,
            code,
            ticket_hash: ticket.map(sha256_hex),
            // Only [`Totp::verify`] turns one on.
            confirm: None,
        };
        Ok(Checked { used, recovery_codes })
    }

    /// `POST /totp/verify`: a code, or a recovery code, with the ticket of the first step, for the
    /// session; or from a user signed in, as a step of its session. The first code typed of a secret
    /// turns it on, and the answer has its recovery codes, once.
    #[tracing::instrument(skip_all)]
    pub async fn verify(
        &self,
        core: &Core,
        origin: Origin,
        request: CodeRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<Verified, AuthError> {
        let given = Given::of(&request)?;
        let ticket = request.ticket.filter(|ticket| !ticket.expose().is_empty());
        // Whose step it is: the ticket's user, else the caller, who is refused as any caller without a
        // good token is, with no try counted. The token is passed on only when it says whose.
        let (held, caller) = match &ticket {
            Some(ticket) => (self.holder(core, ticket).await?, None),
            None => (None, Some(core.authenticate(bearer).await?.user)),
        };
        let bearer = caller.as_ref().and(bearer);
        let user = held.as_ref().map(|(_, user)| user).or(caller.as_ref());
        let mut trail = user.map_or_else(Trail::default, |user| Trail::of(user.id));
        let now = core.clock.now();
        let checked = self.check(core, user, ticket.as_ref(), &given, now, &mut trail).await;
        if matches!(given, Given::Recovery(_)) {
            trail.set("with", "recovery_code");
        }
        let (proof, recovery_codes) = match (checked, user) {
            (Ok(Checked { used, recovery_codes }), Some(user)) => {
                // The first code turns the second step on as it is used up.
                let turned_on = Trail::of(user.id).with("by", "user");
                let confirm = recovery_codes.as_ref().map(|codes| Confirm {
                    recovery_codes: codes.iter().map(recovery_hash).collect(),
                    entry: core.entry(origin, "second_step_added", turned_on),
                });
                let proof = TotpProof {
                    store: self.store.clone(),
                    user: user.clone(),
                    ticket: held.as_ref().map(|(ticket, _)| ticket.clone()),
                    used: Use { confirm, ..used },
                };
                (Ok(proof), recovery_codes)
            }
            (Ok(_), None) => (Err(refused()), None),
            (Err(refusal), _) => (Err(refusal), None),
        };
        let signed_in = core.sign_in(origin, self, proof, None, bearer, trail).await?;
        if let (Some(_), Some(user)) = (&recovery_codes, user) {
            core.notify(user, Change::Added, NAME, "");
        }
        Ok(Verified {
            signed_in,
            recovery_codes,
        })
    }

    /// What lets the caller change its second step: a right code or recovery code, to use up in the step
    /// that changes it; or, with neither sent, None, if it has just proved itself again with both factors
    /// ([`Core::require_fresh_proof_of_both`]). OWASP ASVS 5.0 requirement 7.5.1 asks for "full
    /// re-authentication", which a passkey is; and a user whose phone is lost can't show a code (6.5.6).
    async fn allowed(
        &self,
        core: &Core,
        caller: &Authenticated,
        request: &CodeRequest,
        now: Timestamp,
        trail: &mut Trail,
    ) -> Result<Option<Use>, AuthError> {
        // Left out, not left empty: a form sent with nothing typed in it is malformed, as ever.
        if request.code.is_none() && request.recovery_code.is_none() {
            trail.set("with", "fresh_proof");
            core.require_fresh_proof_of_both(caller)?;
            return Ok(None);
        }
        let given = Given::of(request)?;
        if matches!(given, Given::Recovery(_)) {
            trail.set("with", "recovery_code");
        }
        let checked = self.check(core, Some(&caller.user), None, &given, now, trail).await?;
        // A secret never turned on is not changed by the code that would turn it on.
        if checked.recovery_codes.is_some() {
            return Err(trail.refuse("no_second_step", refused()));
        }
        Ok(Some(checked.used))
    }

    /// `POST /totp/disable`: the caller's second step turned off, with a code or a recovery code, or after
    /// a fresh proof by a passkey: a session alone does not turn it off.
    #[tracing::instrument(skip_all)]
    pub async fn disable(
        &self,
        core: &Core,
        origin: Origin,
        request: CodeRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<(), AuthError> {
        let caller = core.authenticate(bearer).await?;
        let user = &caller.user;
        let mut trail = Trail::of(user.id).with("by", "user");
        let now = core.clock.now();
        let removed = async {
            let used = self.allowed(core, &caller, &request, now, &mut trail).await?;
            let by_proof = used.is_none();
            let entry = core.entry(origin, "second_step_removed", trail.clone());
            let removed = self.store.remove(user.id, used, now, entry).await;
            match removed.map_err(store_failed)? {
                true => Ok(()),
                false if by_proof => Err(not_found()),
                // Another request used the code up between the check and here.
                false => Err(trail.refuse("unknown_or_used", refused())),
            }
        };
        let removed = removed.await;
        core.refused(origin, "second_step_remove_refused", trail, &removed)
            .await;
        if removed.is_ok() {
            core.notify(user, Change::Removed, NAME, "");
        }
        removed
    }

    /// `GET /totp`: whether the caller has a second step, and how many recovery codes it has left, so a
    /// client knows whether to offer turning it on or off. Told only to a user signed in, who passed its
    /// first step and, having one, its second: the ticket of a first step is no token here.
    #[tracing::instrument(skip_all)]
    pub async fn status(&self, core: &Core, bearer: Option<&Secret<String>>) -> Result<Value, AuthError> {
        let user = core.authenticate(bearer).await?.user;
        let left = self.store.recovery_codes_left(user.id).await.map_err(store_failed)?;
        Ok(json!({ "on": left.is_some(), "recovery_codes": left.unwrap_or(0) }))
    }

    /// `POST /totp/recovery-codes`: ten new recovery codes for the caller, shown once, with a code or a
    /// recovery code, or after a fresh proof by a passkey, as for turning it off: a session alone gets
    /// none (OWASP ASVS 5.0 requirement 7.5.1 names "MFA configuration"). The old ones stop in the step
    /// that keeps the new, and the user is told (6.3.7).
    #[tracing::instrument(skip_all)]
    pub async fn renew_recovery_codes(
        &self,
        core: &Core,
        origin: Origin,
        request: CodeRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<Value, AuthError> {
        let caller = core.authenticate(bearer).await?;
        let user = &caller.user;
        let mut trail = Trail::of(user.id).with("by", "user");
        let now = core.clock.now();
        let renewed = async {
            let used = self.allowed(core, &caller, &request, now, &mut trail).await?;
            let by_proof = used.is_none();
            let codes = new_recovery_codes()?;
            let hashes = codes.iter().map(recovery_hash).collect();
            let entry = core.entry(origin, "recovery_codes_renewed", trail.clone());
            let replaced = self
                .store
                .replace_recovery_codes(user.id, used, hashes, now, entry)
                .await;
            match replaced.map_err(store_failed)? {
                true => Ok(codes),
                false if by_proof => Err(not_found()),
                false => Err(trail.refuse("unknown_or_used", refused())),
            }
        };
        let renewed = renewed.await;
        core.refused(origin, "recovery_codes_renew_refused", trail, &renewed)
            .await;
        let codes = renewed?;
        core.notify(user, Change::Renewed, NAME, "");
        Ok(json!({ "recovery_codes": codes.iter().map(|code| code.expose().as_str()).collect::<Vec<_>>() }))
    }

    /// `DELETE /admin/users/{id}/totp`: a user's second step removed by an admin (a phone lost), which
    /// the audit log keeps and the user is told. The user signs in by its first step alone from then on,
    /// or turns a second step on again where one is required.
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_remove(&self, core: &Core, origin: Origin, id: &str) -> Result<(), AuthError> {
        let no_user = || AuthError::not_found("user_not_found", "No such user");
        let id: Uuid = id.parse().map_err(|_| no_user())?;
        let user = core.store.user_by_id(id).await.map_err(store_failed)?;
        let user = user.ok_or_else(no_user)?;
        let trail = Trail::of(user.id).with("by", "admin");
        let entry = core.entry(origin, "second_step_removed", trail.clone());
        let removed = self.store.remove(user.id, None, core.clock.now(), entry).await;
        let removed = match removed.map_err(store_failed)? {
            true => Ok(()),
            false => Err(not_found()),
        };
        core.refused(origin, "second_step_remove_refused", trail, &removed)
            .await;
        if removed.is_ok() {
            core.notify(&user, Change::Removed, NAME, "");
        }
        removed
    }
}

/// A right code, or recovery code, not yet used up.
struct TotpProof {
    store: Arc<dyn TotpStore>,
    user: User,
    /// The ticket it came with, which holds the first step.
    ticket: Option<Ticket>,
    used: Use,
}

#[async_trait]
impl Proof for TotpProof {
    fn user(&self) -> &User {
        &self.user
    }

    fn factor(&self) -> Factor {
        Factor::Second
    }

    fn follows(&self) -> Option<&Ticket> {
        self.ticket.as_ref()
    }

    async fn redeem(&self, grant: Grant, now: Timestamp) -> Result<Option<User>, StoreError> {
        self.store.redeem(self.used.clone(), grant, now).await
    }

    fn used_up(&self) -> AuthError {
        refused()
    }
}

#[async_trait]
impl SignInMethod for Totp {
    fn name(&self) -> &'static str {
        NAME
    }

    /// `otp`: RFC 8176 section 2 names it for RFC 4226 and RFC 6238 by name. A recovery code is one
    /// too, as RFC 4949 defines a one-time password: used "only once as authentication information".
    fn amr(&self) -> &'static str {
        "otp"
    }

    /// Whether it is asked of every user, what a code is, the tries it allows, and how long the ticket
    /// of a first step is good for: the same for everyone.
    fn settings(&self, config: &AuthConfig) -> Value {
        json!({
            "required": self.settings.required,
            "digits": DIGITS,
            "period": PERIOD,
            "max_attempts": self.settings.attempts,
            "ticket_lifetime": config.second_step_lifetime.as_secs(),
        })
    }

    /// A secret never confirmed goes an hour after it was made, and `kept` more; one turned on never.
    async fn delete_expired(&self, now: Timestamp, kept: Duration) -> Result<u64, StoreError> {
        let made_before = now - UNCONFIRMED - kept;
        in_batches(|limit| self.store.delete_unconfirmed(made_before, limit)).await
    }

    #[cfg(feature = "axum")]
    fn routes(self: Arc<Self>, core: Arc<Core>) -> Vec<(&'static str, axum::routing::MethodRouter)> {
        http::routes(self, core)
    }
}

#[async_trait]
impl SecondStep for Totp {
    async fn asked_of(&self, user: &User) -> Result<Asked, StoreError> {
        Ok(match (self.store.is_on(user.id).await?, self.settings.required) {
            (true, _) => Asked::Yes,
            (false, true) => Asked::Enroll,
            (false, false) => Asked::No,
        })
    }
}

#[cfg(test)]
#[path = "../tests/totp.rs"]
mod tests;
