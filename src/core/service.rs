//! The service: the core every sign-in method works with, which has the one way to a session; and the
//! use cases every method shares (a session renewed and ended, a user's own metadata), framework-free, over the ports it is given.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use tracing::Instrument;
use uuid::Uuid;

use crate::core::audit::{AuditEntry, Origin, Trail, Who};
use crate::core::config::{AuthConfig, SignUp};
use crate::core::emails::{Compiled, Emails, Kind};
use crate::core::error::{AuthError, StoreError};
use crate::core::expiry::{self, Deleted};
use crate::core::input;
use crate::core::language::Language;
use crate::core::logout::Teller;
use crate::core::model::{AmrEntry, Ban, EMAIL, Factor, Identity, Json, Session, SignedIn, Ticket, User};
use crate::core::ports::{
    Background, ClaimsHook, Clock, Email, HookInput, Invitations, Keys, LogoutReceiver, Mailer, NoHook, SystemClock,
    VerifiedToken,
};
use crate::core::rate::EmailLimiter;
use crate::core::redirect::is_allowed;
use crate::core::secret::{Secret, random_hex, sha256_hex};
use crate::methods::{Asked, Proof, SecondStep, SignInMethod};
use crate::store::{
    Changed, Expired, Grant, Kept, Link, Linked, NewSession, NewTicket, NewUser, Removal, Rotation, Seen, SignOutScope,
    Store, UserChange,
};

/// What the service and its sign-in methods work with.
pub struct Core {
    /// The host's settings.
    pub config: AuthConfig,
    /// The store, which every method's own store trait is implemented beside.
    pub store: Arc<dyn Store>,
    /// The clock every time is read from.
    pub clock: Arc<dyn Clock>,
    /// The keys that sign and verify tokens.
    pub keys: Arc<dyn Keys>,
    /// The host's say over a token's claims.
    pub hook: Arc<dyn ClaimsHook>,
    /// The limit on e-mails sent, shared by every method.
    pub email_limiter: Arc<EmailLimiter>,
    /// There when sign-up is by invitation, and then alone.
    invitations: Option<Arc<dyn Invitations>>,
    methods: Vec<Arc<dyn SignInMethod>>,
    second_step: Option<Arc<dyn SecondStep>>,
    background: Arc<dyn Background>,
    pub(crate) mailer: Arc<dyn Mailer>,
    emails: Compiled,
    logout: Arc<Teller>,
}

/// The caller of a route that needs a session: the user and the session its token names, with the
/// session's steps, newest first.
#[derive(Debug, Clone)]
pub struct Authenticated {
    /// The caller.
    pub user: User,
    /// The session its token names.
    pub session_id: Uuid,
    /// The session's steps, newest first.
    pub steps: Vec<AmrEntry>,
}

/// What a service is made of, named piece by piece: see [`AuthService::builder`].
pub struct AuthServiceBuilder {
    config: AuthConfig,
    required: Required,
    methods: Vec<Arc<dyn SignInMethod>>,
    second_step: Option<Arc<dyn SecondStep>>,
    clock: Arc<dyn Clock>,
    hook: Arc<dyn ClaimsHook>,
    invitations: Option<Arc<dyn Invitations>>,
    logout_receivers: Vec<Arc<dyn LogoutReceiver>>,
}

/// The pieces no service is without, for [`AuthService::builder`]. A struct, so that one left out does
/// not compile:
///
/// ```
/// # use std::sync::Arc;
/// # use aeacus::core::emails::Emails;
/// # use aeacus::core::ports::{Background, Keys, Mailer};
/// # use aeacus::core::service::Required;
/// # use aeacus::store::Store;
/// # fn pieces(store: Arc<dyn Store>, keys: Arc<dyn Keys>, background: Arc<dyn Background>, mailer: Arc<dyn Mailer>) -> Required {
/// Required { store, keys, background, mailer, emails: Emails::default() }
/// # }
/// ```
///
/// ```compile_fail,E0063
/// # use std::sync::Arc;
/// # use aeacus::core::emails::Emails;
/// # use aeacus::core::ports::{Background, Keys};
/// # use aeacus::core::service::Required;
/// # use aeacus::store::Store;
/// # fn pieces(store: Arc<dyn Store>, keys: Arc<dyn Keys>, background: Arc<dyn Background>) -> Required {
/// Required { store, keys, background, emails: Emails::default() }
/// # }
/// ```
pub struct Required {
    /// Where users, sessions and the audit log are kept.
    pub store: Arc<dyn Store>,
    /// What signs and verifies tokens.
    pub keys: Arc<dyn Keys>,
    /// What runs the work a request leaves to do once it is answered: the library starts no task.
    pub background: Arc<dyn Background>,
    /// How every e-mail leaves: a code, a link, and what a user is told of its account, which no setting
    /// turns off (OWASP ASVS 5.0 requirement 6.3.7). A host with no mail server names
    /// [`LogMailer`](crate::core::ports::LogMailer).
    pub mailer: Arc<dyn Mailer>,
    /// What the e-mails say: [`Emails::default`], or the host's own words in place of some.
    pub emails: Emails,
}

impl AuthServiceBuilder {
    /// A way to sign in, made with its own store and settings. At least one is required.
    pub fn method(mut self, method: Arc<dyn SignInMethod>) -> Self {
        self.methods.push(method);
        self
    }

    /// Several ways to sign in at once.
    pub fn methods(mut self, methods: impl IntoIterator<Item = Arc<dyn SignInMethod>>) -> Self {
        self.methods.extend(methods);
        self
    }

    /// The second step, asked after any first one of a user who has it. Without one, none is asked.
    pub fn second_step(mut self, second_step: Arc<dyn SecondStep>) -> Self {
        self.second_step = Some(second_step);
        self
    }

    /// The host's say over a token's claims. Without one, tokens carry the crate's claims only.
    pub fn hook(mut self, hook: Arc<dyn ClaimsHook>) -> Self {
        self.hook = hook;
        self
    }

    /// What says who is invited: for sign-up by invitation ([`SignUp::Invitation`]), which is refused
    /// without it, and for no other, where it would be asked nothing.
    pub fn invitations(mut self, invitations: Arc<dyn Invitations>) -> Self {
        self.invitations = Some(invitations);
        self
    }

    /// A back end of the host's to tell when a session ends, in a logout token (OpenID Connect
    /// Back-Channel Logout 1.0): any number, each told of every session. None, and nobody is told.
    pub fn logout_receiver(mut self, receiver: Arc<dyn LogoutReceiver>) -> Self {
        self.logout_receivers.push(receiver);
        self
    }

    /// The time. The system's clock unless named: a test names its own.
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The service. Refuses a configuration that isn't safe, sign-up by invitation with nothing that says
    /// who is invited (and that with any other sign-up), no method at
    /// all, two methods of one name, a method named as the address's kind of way in (`email`), and e-mails
    /// that [`Emails`] says can't be.
    pub fn build(self) -> Result<AuthService, String> {
        let Self {
            config,
            required,
            methods,
            second_step,
            clock,
            hook,
            invitations,
            logout_receivers,
        } = self;
        let Required {
            store,
            keys,
            background,
            mailer,
            emails,
        } = required;
        config.validate()?;
        // Named for another sign-up, it would be ignored, and a host think only the invited came in.
        if invitations.is_some() != (config.sign_up == SignUp::Invitation) {
            return Err(
                "sign-up by invitation needs what says who is invited (`invitations`), and no other sign-up takes it"
                    .to_owned(),
            );
        }
        if methods.is_empty() {
            return Err("name at least one way to sign in".to_owned());
        }
        // A second step's name is a step's too: none of a way in's.
        let mut names: HashSet<&str> = second_step.iter().map(|second| second.name()).collect();
        if let Some(twice) = methods.iter().find(|method| !names.insert(method.name())) {
            return Err(format!("two sign-in methods are named {}", twice.name()));
        }
        // A method's kind of way in is its name: `email` is the core's, the user's own address.
        if names.contains(EMAIL) {
            return Err(format!("a sign-in method can't be named {EMAIL}"));
        }
        let emails = emails.compile(&config.site_url, &names.into_iter().collect::<Vec<_>>())?;
        let logout = Teller {
            store: store.clone(),
            clock: clock.clone(),
            keys: keys.clone(),
            receivers: logout_receivers,
            issuer: config.issuer.clone(),
            client_id: config.client_id().to_owned(),
        };
        let core = Core {
            logout: Arc::new(logout),
            email_limiter: Arc::new(EmailLimiter::new(config.emails_per_hour)),
            invitations,
            methods,
            second_step,
            config,
            store,
            clock,
            keys,
            hook,
            background,
            mailer,
            emails,
        };
        Ok(AuthService { core: Arc::new(core) })
    }
}

/// What happened to a way in, or to a second step or a client, that its user is told of ([`Core::notify`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Change {
    /// The user has it from now on.
    Added,
    /// The user has it no more.
    Removed,
    /// The user has new recovery codes for it, and the old ones no more.
    Renewed,
}

impl Change {
    /// The key of its sentence in the e-mails ([`Emails`]).
    pub fn name(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Renewed => "renewed",
        }
    }
}

/// What makes a sign-in attempt one its user is told of ([`Core::notify_attempt`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suspicion {
    /// An e-mailed code was right after wrong tries at it.
    AfterFailedTries,
    /// A session was made long after the last sign-in.
    AfterAway,
    /// A second step was wrong.
    SecondStepFailed,
    /// A session was made on a device none of the user's others is on.
    NewDevice,
    /// A session was made from an address none of the user's others was used from.
    NewAddress,
}

impl Suspicion {
    /// Its name, for the logs, and the key of its sentence in the e-mails ([`Emails`]).
    pub fn name(self) -> &'static str {
        match self {
            Self::AfterFailedTries => "after_failed_tries",
            Self::AfterAway => "after_away",
            Self::SecondStepFailed => "second_step_failed",
            Self::NewDevice => "new_device",
            Self::NewAddress => "new_address",
        }
    }
}

/// What a method that vouches for an address (an account at a provider) has checked and used up, for
/// [`Core::sign_in_vouched`].
#[derive(Debug, Clone)]
pub struct Vouched {
    /// The account at the method, as the method alone knows it, never reassigned: for OpenID Connect,
    /// the issuer and `sub` together, "the only Claims that an RP can rely upon as a stable identifier"
    /// (Core section 5.7), so that one issuer's account never matches another's (RFC 9700 section 4.4).
    pub subject: String,
    /// The address the method says the account has.
    pub email: Option<String>,
    /// Whether the method says it verified the address: OpenID Connect Core section 5.1's
    /// `email_verified`, true when the provider "took affirmative steps to ensure that this e-mail
    /// address was controlled by the End-User".
    pub email_verified: bool,
    /// The step's `amr` value, when the method's own ([`SignInMethod::amr`]) does not say enough: one that
    /// names the provider.
    pub amr: Option<String>,
    /// When the method says the user authenticated, where it knows (an ID token's `auth_time`, OpenID
    /// Connect Core section 2): the step's time in place of now. A proof again made before the
    /// caller's session is refused: it is the sign-in that opened it, or older.
    pub authenticated_at: Option<Timestamp>,
}

/// What a client of a user's proved, for [`Core::sign_in_client`]: whose it is, which client, and the
/// scope its token is for.
#[derive(Debug, Clone)]
pub struct Delegated {
    /// The user whose client it is.
    pub user: User,
    /// The client.
    pub client_id: Uuid,
    /// Short plain words of the host's, each one the client was given.
    pub scope: Vec<String>,
}

/// A client's token, as [`Core::sign_in_client`] issued it: no refresh token, and no session.
#[derive(Debug, Clone)]
pub struct ClientToken {
    /// The access token, a JWT (RFC 9068).
    pub access_token: Secret<String>,
    /// The seconds it is good for.
    pub expires_in: i64,
}

/// A proof its method checked, as [`Core::plan`] is told of it.
struct Step<'a> {
    method: &'a dyn SignInMethod,
    /// Its `amr` value: the method's, or what the method says of this proof.
    amr: &'a str,
    user: &'a User,
    /// Whether using it up confirms the user's address, or makes the user, confirmed.
    confirms: bool,
    factor: Factor,
    follows: Option<&'a Ticket>,
    /// When the user authenticated, if the method says ([`Vouched::authenticated_at`]): else now.
    at: Option<Timestamp>,
    /// Where the proof came from, for what a session keeps of it.
    origin: Origin,
}

/// What a store's step is to make as it uses a proof up, and the answer once it has: a session's
/// tokens are signed before.
struct Planned {
    grant: Grant,
    signed_in: SignedIn,
    now: Timestamp,
    /// A session is made, and the user's last sign-in is older than [`AuthConfig::notify_after_away`].
    away: bool,
    /// The session made, and where from: for [`Core::opened`].
    opened: Option<(Uuid, Seen)>,
}

type BoxFuture = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

/// Whether a session's device, or address, is one none of the user's other sessions has: false when
/// it has none itself, or no other session kept one to compare with.
fn unseen<'a, T: PartialEq + 'a>(new: &Option<T>, others: impl Iterator<Item = &'a Option<T>>) -> bool {
    let mut others = others.flatten().peekable();
    new.as_ref()
        .is_some_and(|new| others.peek().is_some() && others.all(|other| other != new))
}

/// The audit action of a proof refused, signing in or signed in already. What one taken got is the
/// grant's own entry ([`Core::plan`]).
fn refusal_of(again: bool) -> &'static str {
    if again {
        "proof_again_refused"
    } else {
        "sign_in_refused"
    }
}

const BANNED: &str = "The user is banned";

/// The refusal of a sign-in whose way in no user has, where none is signed up.
fn no_user() -> AuthError {
    AuthError::forbidden("no_user", "No user has this way in")
}

/// What the claims hook may not change of a session's token: an absent one stays absent.
const SESSION_KEPT: &[&str] = &[
    "sub",
    "iss",
    "exp",
    "iat",
    "jti",
    "sid",
    "amr",
    "auth_time",
    "typ",
    "act",
];

/// What it may not change of a client's: the same, and who the client is, what it was given, and no
/// class of an authentication that did not happen.
const CLIENT_KEPT: &[&str] = &[
    "sub",
    "iss",
    "exp",
    "iat",
    "jti",
    "sid",
    "amr",
    "auth_time",
    "typ",
    "act",
    "client_id",
    "scope",
    "acr",
];

/// What a token's `acr` is, after the issuer, when its session has a second step.
pub const ACR_SECOND_STEP: &str = "/acr/second-step";

/// RFC 9470 section 3's error: "The authentication event associated with the access token presented
/// with the request does not meet the authentication requirements".
pub const STALE_PROOF: &str = "insufficient_user_authentication";

fn no_identity() -> AuthError {
    AuthError::not_found("identity_not_found", "No such way in")
}

/// A refresh token: 256 bits from the operating system's generator, in hex. Only its hash is stored.
fn new_refresh_token() -> Result<Secret<String>, AuthError> {
    random_hex::<32>().ok_or_else(|| AuthError::internal("Error generating a refresh token"))
}

/// Refuses more metadata of a user's than it may have ([`AuthConfig::max_user_metadata`]).
pub(super) fn metadata_too_large(most: u32) -> AuthError {
    let message = format!("A user's metadata is {most} bytes at most");
    AuthError::bad_request("user_metadata_too_large", message)
}

pub(super) fn store_failed(doing: &'static str) -> impl FnOnce(StoreError) -> AuthError {
    move |error| AuthError::from_store(error, doing)
}

impl Core {
    /// An entry of the audit log about something done, for the store's step that does it, which writes
    /// both or neither.
    pub fn entry(&self, origin: Origin, action: &'static str, trail: Trail) -> AuditEntry {
        AuditEntry {
            at: self.clock.now(),
            action,
            who: trail.who,
            reason: trail.reason,
            details: trail.details,
            address: origin.address,
        }
    }

    /// Writes an entry by itself, about what no step of the store's did: a refusal, an e-mail sent. If it
    /// can't be written, that is logged and the request's answer stands: a refusal is none the less one.
    /// An entry of something done is given to its step instead ([`Core::entry`]).
    #[tracing::instrument(skip_all)]
    pub async fn record(&self, origin: Origin, action: &'static str, trail: Trail) {
        let entry = self.entry(origin, action, trail);
        if let Err(error) = self.store.record_audit(entry).await {
            tracing::error!(%error, action, "an audit entry could not be written");
        }
    }

    /// The entry of a use case that was refused, if it was, with the reason: the trail's, else the error
    /// code answered. A malformed request attempted nothing and leaves no entry.
    pub async fn refused<T>(
        &self,
        origin: Origin,
        action: &'static str,
        mut trail: Trail,
        result: &Result<T, AuthError>,
    ) {
        if trail.reason.is_none() {
            trail.reason = match result {
                Ok(_) => return,
                Err(error) if matches!(error.code, Some("invalid_request" | "invalid_json")) => return,
                Err(error) => error.code.or(Some("refused")),
            };
        }
        self.record(origin, action, trail).await;
    }

    /// The entry of a use case that ended, where no step of the store's says it was done (an e-mail
    /// sent): `done`, or `refused` with the reason ([`Core::refused`]).
    pub async fn outcome<T>(
        &self,
        origin: Origin,
        done: &'static str,
        refused: &'static str,
        trail: Trail,
        result: &Result<T, AuthError>,
    ) {
        if result.is_ok() && trail.reason.is_none() {
            self.record(origin, done, trail).await;
        } else {
            self.refused(origin, refused, trail, result).await;
        }
    }

    /// Runs what a request leaves to do once it is answered, on the host's runtime.
    pub fn after_answer(&self, work: impl Future<Output = ()> + Send + 'static) {
        self.background.run(Box::pin(work.in_current_span()));
    }

    /// Has the host's back ends told of the sessions that ended ([`Teller::tell`]), once the request
    /// is answered: called by whatever may have ended one. Nothing to do when the host named none.
    pub fn tell_ended(&self) {
        if !self.logout.has_receivers() {
            return;
        }
        let teller = self.logout.clone();
        self.after_answer(async move {
            if let Err(error) = teller.tell().await {
                tracing::error!(%error, "the sessions that ended could not be told of");
            }
        });
    }

    /// Where a link lands: the page asked for if it is allowed, else the page the request came from if
    /// that is, else the site.
    pub fn landing_page(&self, redirect_to: Option<&str>, referer: Option<&str>) -> String {
        let config = &self.config;
        [redirect_to, referer]
            .into_iter()
            .flatten()
            .find(|page| is_allowed(&config.site_url, &config.redirect_allow_list, page))
            .unwrap_or(&config.site_url)
            .to_owned()
    }

    /// The ticket a first step left, by its token, while it is good: for the second step to check and
    /// give back with its proof ([`Proof::follows`]). None for one unknown, used or run out.
    #[tracing::instrument(skip_all)]
    pub async fn ticket(&self, token: &Secret<String>) -> Result<Option<Ticket>, AuthError> {
        let found = self.store.ticket(&sha256_hex(token)).await;
        let found = found.map_err(store_failed("Database error finding the ticket"))?;
        let since = self.clock.now() - self.config.second_step_lifetime;
        Ok(found.filter(|ticket| ticket.created_at >= since))
    }

    /// The refusal of a banned user, with its reason on the trail; for a method that refuses before any
    /// session is asked for (a link opened for a code). [`Core::sign_in`] checks it itself.
    pub fn refuse_banned(&self, user: &User, trail: &mut Trail) -> Result<(), AuthError> {
        if user.is_banned(self.clock.now()) {
            return Err(trail.refuse("banned", AuthError::forbidden("user_banned", BANNED)));
        }
        Ok(())
    }

    /// The one way to a session: a method gives the proof it checked (or its refusal), and the core
    /// refuses a banned user, signs the session's token (so a hook's refusal uses nothing up), and has
    /// the proof used up as the session is made and its audit entry written, in one step of the method's
    /// store. A refusal it writes itself. What the proof gets its user is the core's to say:
    ///
    /// - a session (`signed_in`);
    /// - if the user has a second step ([`SecondStep::asked_of`]) and this is a first one, no session
    ///   but a ticket to trade for it with the second step (`second_step_asked`). A proof that is two
    ///   factors by itself ([`Factor::Both`]) is asked none;
    /// - with `bearer`, the token of a user signed in, a step added to that session, marked as made
    ///   while signed in (`proved_again`): the user proving itself again, which a change to its ways
    ///   in needs ([`Core::require_fresh_proof`]). The proof must be the caller's own. If the user has
    ///   a second step, the ticket comes first here too, and both steps are added together.
    ///
    /// A second step's proof ([`Factor::Second`]) is taken with the ticket its first step left
    /// ([`Proof::follows`]) or from a user signed in, never alone.
    #[tracing::instrument(skip_all)]
    pub async fn sign_in<P: Proof>(
        &self,
        origin: Origin,
        method: &dyn SignInMethod,
        proof: Result<P, AuthError>,
        account_role: Option<String>,
        bearer: Option<&Secret<String>>,
        mut trail: Trail,
    ) -> Result<SignedIn, AuthError> {
        trail.set("method", method.name());
        let signed_in = match proof {
            Ok(proof) => {
                self.grant(origin, method, &proof, account_role, bearer, &mut trail)
                    .await
            }
            Err(refused) => Err(refused),
        };
        self.refused(origin, refusal_of(bearer.is_some()), trail, &signed_in)
            .await;
        // A sign-in ends sessions too: those that gave way to it, the one a code used twice made.
        self.tell_ended();
        signed_in
    }

    async fn grant(
        &self,
        origin: Origin,
        method: &dyn SignInMethod,
        proof: &dyn Proof,
        account_role: Option<String>,
        bearer: Option<&Secret<String>>,
        trail: &mut Trail,
    ) -> Result<SignedIn, AuthError> {
        let step = Step {
            method,
            amr: method.amr(),
            user: proof.user(),
            confirms: proof.confirms(),
            factor: proof.factor(),
            follows: proof.follows(),
            at: None,
            origin,
        };
        let planned = self.plan(step, account_role, bearer, trail).await?;
        let Planned {
            grant,
            signed_in,
            now,
            away,
            opened,
        } = planned;
        let redeemed = proof.redeem(grant, now).await;
        match redeemed.map_err(store_failed("Database error granting user"))? {
            Some(user) => {
                tracing::info!(user_id = %user.id, method = method.name(), "proved");
                // Told in the language kept before this sign-in, which may have brought its own.
                let told = User {
                    language: proof.user().language,
                    ..user.clone()
                };
                self.opened(&told, method.name(), "", away, opened);
                if self.config.notify_after_failed_tries && proof.failed_tries() > 0 {
                    self.notify_attempt(&told, Suspicion::AfterFailedTries, method.name(), "");
                }
                Ok(signed_in.of(user))
            }
            // Another request used it up between the check and here.
            None => Err(trail.refuse(proof.not_used().reason(), proof.used_up())),
        }
    }

    /// What a session keeps of where it is used from: only what the host turned on.
    fn seen(&self, origin: Origin) -> Seen {
        let config = &self.config;
        Seen {
            device_name: origin.device.name().filter(|_| config.session_device_name),
            address: origin.address.filter(|_| config.session_address),
        }
    }

    /// What every proof goes through before a store's step uses it up: a banned user is refused, the
    /// caller signed in already is checked, and what the step is to make is decided, with the audit
    /// entry that says so, a session's token signed, so that a hook's refusal uses nothing up.
    async fn plan(
        &self,
        step: Step<'_>,
        account_role: Option<String>,
        bearer: Option<&Secret<String>>,
        trail: &mut Trail,
    ) -> Result<Planned, AuthError> {
        let Step {
            method,
            amr,
            user,
            confirms,
            factor,
            follows,
            at,
            origin,
        } = step;
        let mut user = user.clone();
        trail.who = Who::User(user.id);
        self.refuse_banned(&user, trail)?;
        let now = self.clock.now();
        if confirms {
            // As the token will find it once the proof is used up.
            user.confirmed_at = Some(now);
        }
        // Signed in already: the proof is made again, for the caller's session, and must be its own.
        let caller = match bearer {
            Some(bearer) => Some(self.authenticate(Some(bearer)).await?),
            None => None,
        };
        let others = |id: Uuid| id != user.id;
        if caller.as_ref().is_some_and(|caller| others(caller.user.id)) {
            let refusal = AuthError::forbidden("other_user", "The proof is not the signed-in user's");
            return Err(trail.refuse("other_user", refusal));
        }
        if follows.is_some_and(|ticket| others(ticket.user_id)) {
            return Err(AuthError::internal("The ticket is another user's"));
        }
        // The session the step is added to, if there is one: the ticket's, else the caller's.
        let session_id = match (follows, &caller) {
            (Some(ticket), _) => ticket.session_id,
            (None, Some(caller)) => Some(caller.session_id),
            // A second step is never a way in by itself.
            (None, None) if factor == Factor::Second => {
                return Err(AuthError::internal("A second step alone is no way in"));
            }
            (None, None) => None,
        };
        if let Some(id) = session_id {
            trail.set("session_id", id.to_string());
        }
        // OWASP ASVS 5.0 requirement 7.5.1, "full reauthentication": an authentication the method says
        // was made before the session is the one that opened it, or older, and proves nothing again.
        let opened = caller
            .as_ref()
            .and_then(|caller| caller.steps.iter().map(|step| step.at).min());
        if let (Some(at), Some(opened)) = (at, opened)
            && at.as_second() <= opened
        {
            let refusal = AuthError::new(
                401,
                "insufficient_user_authentication",
                "The provider's sign-in is not newer than the session",
            );
            return Err(trail.refuse("not_authenticated_again", refusal));
        }
        // A provider's clock may be ahead of this one: never a step in the future.
        let at = at.map_or(now, |at| at.min(now));
        let made = AmrEntry {
            method: method.name().to_owned(),
            amr: amr.to_owned(),
            at: at.as_second(),
            again: session_id.is_some(),
            factor,
        };
        // A first step by a user with a second: no session, and no step, before the second.
        if let (Factor::First, Some(second)) = (factor, &self.second_step) {
            let asked = second.asked_of(&user).await;
            let asked = asked.map_err(store_failed("Database error finding the second step"))?;
            if asked != Asked::No {
                // A user is made or confirmed with the ticket, and kept: the hook is asked first, of the
                // token the second step would end in. That one is asked for again, once it is made.
                if confirms && session_id.is_none() {
                    let next = AmrEntry {
                        method: second.name().to_owned(),
                        amr: second.amr().to_owned(),
                        at: now.as_second(),
                        again: false,
                        factor: Factor::Second,
                    };
                    let (steps, role) = ([next, made.clone()], account_role.as_deref());
                    self.customized_claims(&user, Uuid::new_v4(), &steps, second.name(), role, now)
                        .await?;
                }
                let ticket = random_hex::<32>().ok_or_else(|| AuthError::internal("Error generating a ticket"))?;
                trail.set("second_step", second.name());
                let new = NewTicket {
                    token_hash: sha256_hex(&ticket),
                    user_id: user.id,
                    session_id,
                    step: made,
                    account_role,
                    entry: self.entry(origin, "second_step_asked", trail.clone()),
                };
                let signed_in = SignedIn::SecondStep {
                    ticket,
                    expires_in: self.config.second_step_lifetime.as_secs(),
                    method: second.name(),
                    enroll: asked == Asked::Enroll,
                };
                return Ok(Planned {
                    grant: Grant::Ticket(new),
                    signed_in,
                    now,
                    away: false,
                    opened: None,
                });
            }
        }
        // Newest first: this step, then the first one, if this is the second.
        let mut steps = vec![made];
        steps.extend(follows.map(|ticket| ticket.step.clone()));
        if let Some(session_id) = session_id {
            let grant = Grant::Steps {
                user_id: user.id,
                session_id,
                steps,
                entry: self.entry(origin, "proved_again", trail.clone()),
            };
            let signed_in = SignedIn::Step {
                auth_time: at.as_second(),
            };
            return Ok(Planned {
                grant,
                signed_in,
                now,
                away: false,
                opened: None,
            });
        }
        // The role the first step's client named, when there was a first step before this one.
        let account_role = follows.map_or(account_role, |ticket| ticket.account_role.clone());
        if let Some(role) = &account_role {
            trail.set("account_role", role.as_str());
        }
        let refresh_token = new_refresh_token()?;
        let id = Uuid::new_v4();
        let minted = self.mint(&user, id, &steps, method.name(), account_role.as_deref(), now);
        let (access_token, expires_at) = minted.await?;
        trail.set("session_id", id.to_string());
        let session = NewSession {
            id,
            user_id: user.id,
            refresh_token_hash: sha256_hex(&refresh_token),
            steps: steps.clone(),
            account_role,
            limit: self.config.max_sessions,
            seen: self.seen(origin),
            language: origin.language,
            entry: self.entry(origin, "signed_in", trail.clone()),
        };
        // The user as it was found, before the store's step stamps this sign-in.
        let last = user.last_sign_in_at.zip(self.config.notify_after_away);
        let away = last.is_some_and(|(last, away)| last < now - away);
        let opened = Some((session.id, session.seen.clone()));
        let signed_in = self.session(access_token, expires_at, refresh_token, user, now, steps);
        Ok(Planned {
            grant: Grant::Session(session),
            signed_in: SignedIn::Session(Box::new(signed_in)),
            now,
            away,
            opened,
        })
    }

    /// The one way to a session for a method that vouches for an address (an account at a provider),
    /// with the rules of linking, here alone so that no method gets them wrong:
    ///
    /// - The account is matched first, by itself (OpenID Connect Core section 5.7: an address "MUST NOT
    ///   be used as unique identifiers for the End-User").
    /// - Else the address matches a user only if the method says it verified it (section 5.1's
    ///   `email_verified`): an address not verified is never an address of the user, and is not even
    ///   looked up. The account is then added to the user as a way in.
    /// - If that user's own address was never confirmed, the method's proof confirms it, and every
    ///   session and every other way in it had is removed: whoever made the user for an address not
    ///   theirs is locked out.
    /// - A verified address no user has signs a user up when [`AuthConfig::sign_up`] allows it, confirmed
    ///   (the method's word is the proof an e-mailed code gives), with the address and the account as
    ///   its ways in; of two at once, one makes the user and the other finds it. Sign-up off, an address
    ///   not invited (one whose user signed up and was never confirmed too), or a
    ///   caller signed in: refused. The refusal is the same whether or not an unverified address has a
    ///   user, after the same store calls.
    ///
    /// Then as [`Core::sign_in`]: the ban check, the second step, the hook (asked before a user is made or
    /// confirmed, a second step still to come or not), the tokens, the audit entry,
    /// and with `bearer` a step added to the caller's session; the match, the user made, the
    /// confirmation, the removals, the session and the audit entries of them all are one step of the
    /// store ([`crate::store::Identities::link_identity`]). Each way in added or removed is an audit
    /// entry and an e-mail to the user.
    pub async fn sign_in_vouched(
        &self,
        origin: Origin,
        method: &dyn SignInMethod,
        vouched: Result<Vouched, AuthError>,
        account_role: Option<String>,
        bearer: Option<&Secret<String>>,
        trail: Trail,
    ) -> Result<SignedIn, AuthError> {
        let link = |link, grant, now| self.store.link_identity(link, grant, now);
        self.sign_in_vouched_with(origin, method, vouched, account_role, bearer, trail, link)
            .await
    }

    /// The same, for a method that keeps a proof of its own with the account (a provider's code): `link`
    /// is the method's store's step that uses it up together with the linking step
    /// ([`crate::store::Identities::link_identity`]'s), in one, run only once the core has decided what to
    /// grant.
    // The arguments are `sign_in_vouched`'s, and the store's step.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(name = "sign_in_vouched", skip_all)]
    pub async fn sign_in_vouched_with<F>(
        &self,
        origin: Origin,
        method: &dyn SignInMethod,
        vouched: Result<Vouched, AuthError>,
        account_role: Option<String>,
        bearer: Option<&Secret<String>>,
        mut trail: Trail,
        link: impl Fn(Link, Grant, Timestamp) -> F + Send,
    ) -> Result<SignedIn, AuthError>
    where
        F: Future<Output = Result<Option<Linked>, StoreError>> + Send,
    {
        trail.set("method", method.name());
        let linked = match vouched {
            Ok(vouched) => {
                self.link(origin, method, vouched, account_role, bearer, &mut trail, link)
                    .await
            }
            Err(refused) => Err(refused),
        };
        self.refused(origin, refusal_of(bearer.is_some()), trail, &linked).await;
        let signed_in = linked.map(|(signed_in, linked)| {
            // A user just made was given its ways in, not a change to them: no notice.
            if !linked.signed_up {
                for identity in &linked.removed {
                    self.notify(&linked.user, Change::Removed, &identity.kind, &identity.subject);
                }
                if let Some(identity) = &linked.added {
                    self.notify(&linked.user, Change::Added, &identity.kind, &identity.subject);
                }
            }
            signed_in
        });
        self.tell_ended();
        signed_in
    }

    // `sign_in_vouched_with`'s.
    #[allow(clippy::too_many_arguments)]
    async fn link<F>(
        &self,
        origin: Origin,
        method: &dyn SignInMethod,
        vouched: Vouched,
        account_role: Option<String>,
        bearer: Option<&Secret<String>>,
        trail: &mut Trail,
        store_step: impl Fn(Link, Grant, Timestamp) -> F + Send,
    ) -> Result<(SignedIn, Linked), AuthError>
    where
        F: Future<Output = Result<Option<Linked>, StoreError>> + Send,
    {
        if vouched.subject.is_empty() {
            return Err(AuthError::internal("The method vouched for no account"));
        }
        let (kind, failed) = (method.name(), "Database error finding user");
        let mut raced = false;
        loop {
            let found = self.store.user_by_identity(kind, &vouched.subject).await;
            let (user, email, sign_up) = match found.map_err(store_failed(failed))? {
                Some(user) => (user, None, None),
                None => {
                    let email = match vouched.email.as_deref().map(input::email) {
                        Some(Ok(email)) if vouched.email_verified => email,
                        Some(_) if !vouched.email_verified => {
                            return Err(trail.refuse("unverified_address", no_user()));
                        }
                        _ => return Err(trail.refuse("no_user", no_user())),
                    };
                    let found = self.store.user_by_email(&email).await.map_err(store_failed(failed))?;
                    trail.who = Who::of(found.as_ref(), &email);
                    // A caller signed in proves itself again: never a user made.
                    if found.is_none() && (self.config.sign_up == SignUp::Off || bearer.is_some()) {
                        return Err(trail.refuse("no_user", no_user()));
                    }
                    if self.uninvited(&email, found.as_ref()).await? {
                        return Err(trail.refuse("not_invited", no_user()));
                    }
                    match found {
                        Some(user) => (user, Some(email), None),
                        None => {
                            let new = self.signing_up(&email);
                            (new.0, Some(email), Some(new.1))
                        }
                    }
                }
            };
            let confirms = sign_up.is_some() || (email.is_some() && !user.is_confirmed());
            let amr = vouched.amr.as_deref().unwrap_or(method.amr());
            let step = Step {
                method,
                amr,
                user: &user,
                confirms,
                factor: Factor::First,
                follows: None,
                at: vouched.authenticated_at,
                origin,
            };
            let planned = self.plan(step, account_role.clone(), bearer, trail).await?;
            let Planned {
                grant,
                signed_in,
                now,
                away,
                opened,
            } = planned;
            let signing_up = sign_up.is_some();
            let link = Link {
                kind: kind.to_owned(),
                subject: vouched.subject.clone(),
                email,
                sign_up,
            };
            let linked = store_step(link, grant, now).await;
            let Some(mut linked) = linked.map_err(store_failed("Database error granting user"))? else {
                if signing_up && !raced {
                    // A sign-up at the same moment made the user: this one finds it, and only signs in.
                    raced = true;
                    continue;
                }
                // What it matched changed between the look and the lock: the client may try again.
                return Err(trail.refuse("unknown_or_used", no_user()));
            };
            tracing::info!(user_id = %linked.user.id, method = kind, signed_up = linked.signed_up, "proved");
            let signed_in = signed_in.of(linked.user.clone());
            // Told in the language kept before this sign-in, which may have brought its own.
            linked.user.language = user.language;
            self.opened(&linked.user, method.name(), &vouched.subject, away, opened);
            return Ok((signed_in, linked));
        }
    }

    /// Whether the address may not sign up for want of an invitation, `found` being its user: the host is
    /// asked where sign-up is by invitation, of an address no user has, and of one whose user signed up
    /// and was never confirmed, which counts as not signed up yet. Of any other user it is never asked.
    pub(crate) async fn uninvited(&self, email: &str, found: Option<&User>) -> Result<bool, AuthError> {
        let Some(invitations) = &self.invitations else {
            return Ok(false);
        };
        if found.is_some_and(|user| user.is_confirmed() || !user.signed_up) {
            return Ok(false);
        }
        match invitations.invited(email).await {
            Ok(invited) => Ok(!invited),
            // What the host's function raised is for the log alone, as the claims hook's is.
            Err(error) => Err(AuthError {
                database: None,
                ..AuthError::from_store(error, "Error asking whether an address is invited")
            }),
        }
    }

    /// A user to make for an address its provider verified, confirmed by that (OpenID Connect Core
    /// section 5.1), as the tokens will find it and as the store is to make it.
    fn signing_up(&self, email: &str) -> (User, NewUser) {
        let now = self.clock.now();
        let new = NewUser {
            id: Uuid::new_v4(),
            email: email.to_owned(),
            confirmed: true,
            user_metadata: Json::new(),
            app_metadata: Json::new(),
            ban: Ban::None,
            signed_up: true,
        };
        let user = User {
            id: new.id,
            email: new.email.clone(),
            confirmed_at: Some(now),
            email_sent_at: None,
            last_sign_in_at: None,
            app_metadata: Json::new(),
            user_metadata: Json::new(),
            created_at: now,
            updated_at: now,
            ban: Ban::None,
            signed_up: true,
            language: None,
        };
        (user, new)
    }

    /// Whether the caller proved itself again recently enough to add or remove a way in: a step of its
    /// session made while signed in ([`Core::sign_in`] with the caller's token), by a way in, within
    /// [`AuthConfig::fresh_proof`]. The sign-in that opened the session is not one, however recent, nor
    /// is a renewal, nor a second step alone; a user with a second step has made it with the first, or
    /// the first added no step. OWASP ASVS 5.0 requirement 7.5.1 asks for "full re-authentication
    /// before allowing modifications to sensitive account attributes which may affect authentication
    /// such as email address, phone number, MFA configuration". Refused as RFC 9470 section 3 says
    /// (`insufficient_user_authentication`; the HTTP API adds its `max_age`).
    pub fn require_fresh_proof(&self, caller: &Authenticated) -> Result<(), AuthError> {
        self.proved_again(caller, |factor| factor != Factor::Second)
    }

    /// The same, by a proof that is two factors by itself ([`Factor::Both`], a passkey's): what stands in for
    /// a second step's own code where that step is changed. One factor made again is not enough, even if the
    /// second was none of the user's when it was.
    pub fn require_fresh_proof_of_both(&self, caller: &Authenticated) -> Result<(), AuthError> {
        self.proved_again(caller, |factor| factor == Factor::Both)
    }

    /// Whether the caller proved itself again, within [`AuthConfig::fresh_proof`], by a step that `counts`.
    fn proved_again(&self, caller: &Authenticated, counts: impl Fn(Factor) -> bool) -> Result<(), AuthError> {
        let since = (self.clock.now() - self.config.fresh_proof).as_second();
        let again = |step: &AmrEntry| step.again && counts(step.factor) && step.at >= since;
        if caller.steps.iter().any(again) {
            return Ok(());
        }
        Err(AuthError::new(
            401,
            STALE_PROOF,
            "More recent authentication is required",
        ))
    }

    /// Adds a way in of `method`'s kind to the caller's user, after a fresh proof: what a passkey's
    /// registration, or an account at a provider linked by a user signed in, calls. Refused when it is
    /// a user's already (`identity_taken`).
    pub async fn add_identity(
        &self,
        origin: Origin,
        caller: &Authenticated,
        method: &dyn SignInMethod,
        subject: &str,
    ) -> Result<Identity, AuthError> {
        let (user_id, now) = (caller.user.id, self.clock.now());
        let add = |entry| self.store.add_identity(user_id, method.name(), subject, now, entry);
        self.add_identity_with(origin, caller, method, subject, add).await
    }

    /// The same, for a method that keeps a record of its own with the way in (a passkey's credential):
    /// `add` is the method's store's step that adds both and writes the audit entry it is given, about
    /// the way in added ([`AuditEntry::about`]), run only once the fresh proof is checked.
    #[tracing::instrument(name = "add_identity", skip_all)]
    pub async fn add_identity_with<F>(
        &self,
        origin: Origin,
        caller: &Authenticated,
        method: &dyn SignInMethod,
        subject: &str,
        add: impl FnOnce(AuditEntry) -> F + Send,
    ) -> Result<Identity, AuthError>
    where
        F: Future<Output = Result<Option<Identity>, StoreError>> + Send,
    {
        let trail = Trail::of(caller.user.id).with("by", "user").with("kind", method.name());
        let entry = self.entry(origin, "identity_added", trail.clone());
        let added = async {
            self.require_fresh_proof(caller)?;
            if subject.is_empty() {
                return Err(AuthError::internal("The method named no way in"));
            }
            let added = add(entry).await;
            let added = added.map_err(store_failed("Database error adding a way in"))?;
            added.ok_or_else(|| AuthError::new(409, "identity_taken", "This way in is a user's already"))
        };
        let added = added.await;
        self.refused(origin, "identity_add_refused", trail, &added).await;
        if let Ok(identity) = &added {
            self.notify(&caller.user, Change::Added, &identity.kind, &identity.subject);
        }
        added
    }

    /// Removes a way in of a user's, never its last: the store decides under the user's lock. Who asks
    /// is the caller's to check first (a fresh proof, or an admin key); `by` names it.
    pub(super) async fn remove_identity(
        &self,
        origin: Origin,
        user_id: Uuid,
        id: &str,
        by: &'static str,
    ) -> Result<(), AuthError> {
        let trail = Trail::of(user_id).with("by", by);
        let entry = self.entry(origin, "identity_removed", trail.clone());
        let removed = async {
            let id: Uuid = id.parse().map_err(|_| no_identity())?;
            let removal = self.store.remove_identity(user_id, id, entry).await;
            match removal.map_err(store_failed("Database error removing a way in"))? {
                Removal::Removed(identity, user) => Ok((identity, user)),
                Removal::NotFound => Err(no_identity()),
                Removal::Last => Err(AuthError::new(409, "last_identity", "A user keeps one way in at least")),
            }
        };
        let removed = removed.await;
        self.refused(origin, "identity_remove_refused", trail, &removed).await;
        removed.map(|(identity, user)| self.notify(&user, Change::Removed, &identity.kind, &identity.subject))
    }

    /// The name of the provider a way in is an account at, as the host named it. None for any other way in,
    /// and for a provider the host no longer names.
    pub fn provider_of(&self, identity: &Identity) -> Option<&str> {
        let method = self.methods.iter().find(|method| method.name() == identity.kind)?;
        method.provider_of(&identity.subject)
    }

    /// What people call a method or a way in of its kind, in the language of the e-mail that says it: the
    /// provider's own title for an account ([`SignInMethod::title_of`]), else the word for its name.
    fn called(&self, language: Option<Language>, kind: &str, subject: &str) -> String {
        let method = self.methods.iter().find(|method| method.name() == kind);
        let title = method.and_then(|method| method.title_of(subject));
        title.unwrap_or_else(|| self.emails.word(language, kind)).to_owned()
    }

    /// The languages the e-mails are sent in, the default first ([`Emails::languages`]).
    pub fn languages(&self) -> &[Language] {
        &self.emails.languages
    }

    /// The user's own language, of those e-mails are sent in now.
    fn language_of(&self, user: &User) -> Option<Language> {
        Language::lookup(user.language?.as_str(), self.languages())
    }

    /// An e-mail a user asked for (a code, a link), `values` its own variables': in the user's language, else
    /// in the request's, else in the default one.
    pub(crate) fn email(&self, user: &User, origin: Origin, kind: Kind, values: &[(&str, &str)]) -> Email {
        let language = self.language_of(user).or(origin.language);
        self.emails.email(language, kind, &user.email, values)
    }

    /// E-mails the user's address that a way in, its second step or a client was added or removed, or has
    /// new recovery codes, once the request is answered. `kind` is the way in's, or the method's name, and `subject` the way in's, empty
    /// where there is none. It is in the user's own language or the default one, never in the request's: whoever
    /// made the change may not be the user, and would choose the language of the warning.
    pub fn notify(&self, user: &User, change: Change, kind: &str, subject: &str) {
        let language = self.language_of(user);
        let way = self.called(language, kind, subject);
        let email = self
            .emails
            .email(language, Kind::Change(change), &user.email, &[("way", &way)]);
        let (mailer, user_id) = (self.mailer.clone(), user.id);
        self.after_answer(async move {
            if let Err(error) = mailer.send(email).await {
                tracing::error!(%user_id, error, "a notice of a way in could not be sent");
            }
        });
    }

    /// E-mails the user's address that a sign-in attempt looks suspicious, once the request is answered:
    /// OWASP ASVS 5.0, 6.3.5 ("users are notified of suspicious authentication attempts (successful or
    /// unsuccessful)"), which is guidance. `method` is the name of the one it was made with, and `subject` the
    /// way in's, empty where there is none. Called only after
    /// a proof of the user's, so nobody else sets one off; each takes one of the hour's allowance of
    /// e-mails, and is dropped when none is left. Not held to the address's interval, which the e-mail
    /// of the code just tried has claimed. Its language is chosen as [`Core::notify`]'s is.
    pub fn notify_attempt(&self, user: &User, event: Suspicion, method: &str, subject: &str) {
        let send = self.attempt(user, event, method, subject);
        self.after_answer(send());
    }

    /// The notice of an attempt, written: what sends it, if the hour's allowance has one left.
    fn attempt(
        &self,
        user: &User,
        event: Suspicion,
        method: &str,
        subject: &str,
    ) -> impl FnOnce() -> BoxFuture + Send + 'static + use<> {
        let language = self.language_of(user);
        let method = self.called(language, method, subject);
        let email = self
            .emails
            .email(language, Kind::Attempt(event), &user.email, &[("method", &method)]);
        let (mailer, limiter) = (self.mailer.clone(), self.email_limiter.clone());
        let (user_id, now, event) = (user.id, self.clock.now(), event.name());
        move || {
            Box::pin(async move {
                if !limiter.allow(now) {
                    tracing::warn!(%user_id, event, "no notice of an attempt: the hourly e-mail limit is reached");
                } else if let Err(error) = mailer.send(email).await {
                    tracing::error!(%user_id, error, event, "a notice of an attempt could not be sent");
                }
            })
        }
    }

    /// What a session just made may tell its user: that it was away long, and that the session is on
    /// a device, or from an address, none of its other live sessions is. The others are read once the
    /// request is answered; a user with none that kept a name, or an address, is told nothing of it.
    fn opened(&self, user: &User, method: &str, subject: &str, away: bool, opened: Option<(Uuid, Seen)>) {
        if away {
            self.notify_attempt(user, Suspicion::AfterAway, method, subject);
        }
        let config = &self.config;
        let Some((session_id, seen)) = opened else { return };
        let device = seen.device_name.filter(|_| config.notify_new_device);
        let address = seen.address.filter(|_| config.notify_new_address);
        if device.is_none() && address.is_none() {
            return;
        }
        let new_device = self.attempt(user, Suspicion::NewDevice, method, subject);
        let new_address = self.attempt(user, Suspicion::NewAddress, method, subject);
        let (store, user_id) = (self.store.clone(), user.id);
        let outlived = config.outlived(self.clock.now());
        self.after_answer(async move {
            let kept = match store.sessions(user_id).await {
                Ok(kept) => kept,
                Err(error) => {
                    tracing::error!(%user_id, %error, "the user's other sessions could not be read");
                    return;
                }
            };
            let others: Vec<Seen> = kept
                .into_iter()
                .filter(|kept| kept.id != session_id && outlived.which(kept.created_at, kept.refreshed_at).is_none())
                .map(|kept| kept.seen)
                .collect();
            if unseen(&device, others.iter().map(|seen| &seen.device_name)) {
                new_device().await;
            }
            if unseen(&address, others.iter().map(|seen| &seen.address)) {
                new_address().await;
            }
        });
    }

    fn session(
        &self,
        access_token: Secret<String>,
        expires_at: i64,
        refresh_token: Secret<String>,
        user: User,
        now: Timestamp,
        steps: Vec<AmrEntry>,
    ) -> Session {
        Session {
            access_token,
            expires_in: expires_at - now.as_second(),
            expires_at,
            refresh_token,
            user,
            at: now,
            steps,
        }
    }

    /// The claims of an access token, after the hook has had its say. The hook may add claims and change
    /// the user's own; it may not change whose token it is, who issued it, which token it is, for which
    /// session, for how long, or how and when the user proved itself.
    async fn customized_claims(
        &self,
        user: &User,
        session_id: Uuid,
        steps: &[AmrEntry],
        method: &str,
        account_role: Option<&str>,
        now: Timestamp,
    ) -> Result<(Json, i64), AuthError> {
        let expires_at = (now + self.config.access_token_lifetime).as_second();
        // Each step's RFC 8176 value, in the order the steps were made: a code e-mailed and a code of an
        // authenticator app are two `otp`.
        let amr: Vec<&str> = steps.iter().rev().map(|step| step.amr.as_str()).collect();
        let mut claims = json!({
            // RFC 9068 section 2.2: what every access token carries.
            "iss": self.config.issuer,
            "exp": expires_at,
            "aud": self.config.audience,
            "sub": user.id,
            "client_id": self.config.client_id(),
            "iat": now.as_second(),
            "jti": Uuid::new_v4(),
            // Section 2.2.1, as OpenID Connect Core section 2 defines them: the same at every renewal.
            "auth_time": steps.iter().map(|step| step.at).max(),
            "amr": amr,
            // OpenID Connect Front-Channel Logout 1.0 section 3: the session's id.
            "sid": session_id,
            // OpenID Connect Core section 5.1.
            "email": user.email,
            "email_verified": user.confirmed_at.is_some(),
            // The host's own, for its services alone (RFC 9068 section 2.2.2).
            "app_metadata": user.app_metadata,
            "user_metadata": user.user_metadata,
        });
        // OpenID Connect Core section 2: `acr` names the class the authentication satisfied, as "an
        // absolute URI". Ours is the issuer's: a second step was made, or a way in that is two factors.
        if steps.iter().any(|step| step.factor != Factor::First) {
            claims["acr"] = format!("{}{ACR_SECOND_STEP}", self.config.issuer).into();
        }
        let Value::Object(claims) = claims else {
            return Err(AuthError::internal("error generating jwt token"));
        };
        let customized = self.hooked(user, claims, method, account_role, now, SESSION_KEPT);
        Ok((customized.await?, expires_at))
    }

    /// The claims after the hook has had its say: refused, and not signed, if it changed one of `kept`
    /// (an absent one added is a change), dropped our audience, or left no `client_id`.
    async fn hooked(
        &self,
        user: &User,
        claims: Json,
        method: &str,
        account_role: Option<&str>,
        now: Timestamp,
        kept: &[&str],
    ) -> Result<Json, AuthError> {
        let input = HookInput {
            user_id: user.id,
            claims: claims.clone(),
            authentication_method: method.to_owned(),
            account_role: account_role.map(str::to_owned),
            at: now,
        };
        let customized = self.hook.customize(input).await.map_err(AuthError::refused_by_hook)?;
        let same = |name: &&str| customized.get(*name) == claims.get(*name);
        // The hook may name more audiences, but ours stays among them: the bearer check holds to it.
        let audience = customized.get("aud");
        let ours = audience.is_some_and(|aud| Some(aud) == claims.get("aud"))
            || audience
                .and_then(Value::as_array)
                .is_some_and(|all| all.iter().any(|aud| aud == &self.config.audience));
        if !kept.iter().all(same) || !ours || !customized.contains_key("client_id") {
            tracing::error!(user_id = %user.id, "the claims hook removed or changed a claim it must keep");
            return Err(AuthError::internal("The claims hook changed a claim it must keep"));
        }
        Ok(customized)
    }

    /// The one way to a client's token: a client of a user's (`methods::clients`) gives what it proved
    /// (or its refusal), and the core refuses a banned user with the method's one refusal, signs the
    /// token (so a hook's refusal uses nothing up), and has the store's step `redeem` use the proof up,
    /// find the client still good, and write the audit entry it is given. A refusal it writes itself. No
    /// session is made, and nothing renews the token: a client proves itself again for the next.
    ///
    /// The token is the user's, as RFC 9068 section 2.2 asks of "grants where a resource owner is
    /// involved": the user arranged the client beforehand (RFC 6749 section 4.4: "previously arranged
    /// with the authorization server"). Its `client_id` is the client's, its `act` names the client
    /// acting for the user (RFC 8693 section 4.1), and its `scope` is what the client was given (section
    /// 4.2). It has no `sid`, `auth_time`, `amr` or `acr`: no user authenticated (RFC 9068 section
    /// 2.2.1), and no session is there to end.
    // The arguments are the proof, its refusal, the trail and the store's step.
    #[allow(clippy::too_many_arguments)]
    #[tracing::instrument(skip_all)]
    pub async fn sign_in_client<F>(
        &self,
        origin: Origin,
        method: &dyn SignInMethod,
        delegated: Result<Delegated, AuthError>,
        refusal: AuthError,
        mut trail: Trail,
        redeem: impl FnOnce(AuditEntry, Timestamp) -> F + Send,
    ) -> Result<ClientToken, AuthError>
    where
        F: Future<Output = Result<Option<User>, StoreError>> + Send,
    {
        trail.set("method", method.name());
        let issued = match delegated {
            Ok(delegated) => {
                self.client_token(origin, method, delegated, refusal, &mut trail, redeem)
                    .await
            }
            Err(refused) => Err(refused),
        };
        self.refused(origin, "client_token_refused", trail, &issued).await;
        issued
    }

    async fn client_token<F>(
        &self,
        origin: Origin,
        method: &dyn SignInMethod,
        delegated: Delegated,
        refusal: AuthError,
        trail: &mut Trail,
        redeem: impl FnOnce(AuditEntry, Timestamp) -> F,
    ) -> Result<ClientToken, AuthError>
    where
        F: Future<Output = Result<Option<User>, StoreError>>,
    {
        let Delegated { user, client_id, scope } = delegated;
        trail.who = Who::User(user.id);
        trail.set("client_id", client_id.to_string());
        let now = self.clock.now();
        // The same refusal as any other: a client is never told its user is banned.
        if user.is_banned(now) {
            return Err(trail.refuse("banned", refusal));
        }
        let expires_at = (now + self.config.access_token_lifetime).as_second();
        let mut claims = json!({
            // RFC 9068 section 2.2, the user's token, the client's `client_id`.
            "iss": self.config.issuer,
            "exp": expires_at,
            "aud": self.config.audience,
            "sub": user.id,
            "client_id": client_id,
            "iat": now.as_second(),
            "jti": Uuid::new_v4(),
            // RFC 8693 section 4.1: the client acts for the user.
            "act": {"sub": client_id},
            "email": user.email,
            "email_verified": user.confirmed_at.is_some(),
            "app_metadata": user.app_metadata,
            "user_metadata": user.user_metadata,
        });
        if !scope.is_empty() {
            // RFC 8693 section 4.2: space-separated, as RFC 6749 section 3.3 writes a scope.
            claims["scope"] = scope.join(" ").into();
        }
        let Value::Object(claims) = claims else {
            return Err(AuthError::internal("error generating jwt token"));
        };
        let claims = self
            .hooked(&user, claims, method.name(), None, now, CLIENT_KEPT)
            .await?;
        let access_token = self.keys.sign(&claims)?;
        let redeemed = redeem(self.entry(origin, "client_token_issued", trail.clone()), now).await;
        if redeemed
            .map_err(store_failed("Database error using a client"))?
            .is_none()
        {
            // The client revoked or run out or its user banned meanwhile, or its proof used by another
            // request first.
            return Err(trail.refuse("unknown_or_used", refusal));
        }
        tracing::info!(user_id = %user.id, %client_id, "a client's token issued");
        Ok(ClientToken {
            access_token,
            expires_in: expires_at - now.as_second(),
        })
    }

    async fn mint(
        &self,
        user: &User,
        session_id: Uuid,
        steps: &[AmrEntry],
        method: &str,
        account_role: Option<&str>,
        now: Timestamp,
    ) -> Result<(Secret<String>, i64), AuthError> {
        let customized = self.customized_claims(user, session_id, steps, method, account_role, now);
        let (claims, expires_at) = customized.await?;
        Ok((self.keys.sign(&claims)?, expires_at))
    }

    /// A bearer's claims, if its signature holds, it is an access token of ours (or an admin key), and
    /// it has an `exp` that hasn't passed.
    fn bearer_claims(&self, bearer: Option<&Secret<String>>) -> Result<VerifiedToken, AuthError> {
        let bearer = bearer.ok_or_else(|| AuthError::new(401, "token_missing", "A bearer token is required"))?;
        let config = &self.config;
        let verified = self
            .keys
            .verify(bearer, &config.issuer, &config.audience)
            .map_err(|why| token_invalid(&why))?;
        // RFC 7519 section 4.1.4: `exp` is a NumericDate. A bearer without one, or with another kind of
        // value, would never expire, so it is refused, an admin key's too.
        let exp = match verified.claims.get("exp") {
            None => return Err(token_invalid("missing exp claim")),
            Some(exp) => exp
                .as_f64()
                .ok_or_else(|| token_invalid("exp claim must be a number"))?,
        };
        // It ends in that second: "on or after which the JWT MUST NOT be accepted".
        let now = self.clock.now().as_second() as f64;
        if now >= exp {
            return Err(token_invalid("token has invalid claims: token is expired"));
        }
        // Section 4.1.5: nor before its `nbf`, which a host may give an admin key.
        if verified
            .claims
            .get("nbf")
            .and_then(Value::as_f64)
            .is_some_and(|nbf| now < nbf)
        {
            return Err(token_invalid("token has invalid claims: token is not valid yet"));
        }
        Ok(verified)
    }

    /// Who a route's caller is: the user and session of a token this server signed, both still there.
    #[tracing::instrument(skip_all)]
    pub async fn authenticate(&self, bearer: Option<&Secret<String>>) -> Result<Authenticated, AuthError> {
        let verified = self.bearer_claims(bearer)?;
        if verified.admin {
            // The host's key, and nobody's token: no user, no session.
            return Err(token_invalid("an admin key is not an access token"));
        }
        // A client's token is no session's: it acts for its user within its scope, and never changes
        // the user's ways in, second step or sessions.
        if verified.claims.contains_key("act") {
            return Err(AuthError::forbidden(
                "client_token",
                "A client's token is not taken here: only the user's own session is",
            ));
        }
        let claim = |name: &str| verified.claims.get(name).and_then(Value::as_str).unwrap_or_default();
        if claim("sub").is_empty() {
            return Err(token_invalid("missing sub claim"));
        }
        let user_id: Uuid = claim("sub")
            .parse()
            .map_err(|_| token_invalid("sub claim must be a UUID"))?;
        let session_id: Uuid = claim("sid")
            .parse()
            .map_err(|_| token_invalid("sid claim must be a UUID"))?;
        let user = self
            .store
            .user_by_id(user_id)
            .await
            .map_err(store_failed("Database error loading user"))?;
        let user = user.ok_or_else(|| AuthError::new(401, "user_not_found", "The token's user no longer exists"))?;
        let kept = self
            .store
            .session(session_id)
            .await
            .map_err(store_failed("Database error loading session"))?;
        let now = self.clock.now();
        // One past a limit of its age has ended too, though no renewal or run has deleted it yet.
        let live = kept.filter(|kept| {
            let outlived = self.config.outlived(now);
            outlived.which(kept.created_at, kept.refreshed_at).is_none()
        });
        let Some(Kept { steps, .. }) = live else {
            return Err(AuthError::new(401, "session_ended", "The token's session has ended"));
        };
        if user.is_banned(self.clock.now()) {
            return Err(AuthError::forbidden("user_banned", BANNED));
        }
        Ok(Authenticated {
            user,
            session_id,
            steps,
        })
    }

    /// The claims of a client's token (`methods::clients`), checked as the bearer check checks any token
    /// (its signature, type, issuer, audience, an `exp` not passed), and a client's: one with `act`.
    pub fn client_claims(&self, bearer: Option<&Secret<String>>) -> Result<Json, AuthError> {
        let verified = self.bearer_claims(bearer)?;
        if verified.admin || !verified.claims.contains_key("act") {
            return Err(token_invalid("not a client's token"));
        }
        Ok(verified.claims)
    }

    /// Whether a bearer is an admin's: an admin key, typed `admin+jwt`, made for this server alone and
    /// signed by a key of the host's own, whose public half the keys were given
    /// ([`crate::core::keys::JwkKeys::from_json`]). The key is the host itself, and no user is an admin:
    /// whom a host lets act as one is the host's to decide, before it uses the key or calls here. A
    /// user's access token never is one, whatever claims its hook gave it (RFC 8725 section 3.12: the
    /// two kinds are told apart by their types and their keys). A caller who is not one leaves an audit entry, with the
    /// user if the bearer was a user's token.
    #[tracing::instrument(skip_all)]
    pub async fn authorize_admin(&self, origin: Origin, bearer: Option<&Secret<String>>) -> Result<(), AuthError> {
        let mut trail = Trail::default();
        let allowed = self.bearer_claims(bearer).and_then(|verified| {
            let claim = |name: &str| verified.claims.get(name).and_then(Value::as_str).unwrap_or_default();
            if verified.admin {
                return Ok(());
            }
            if let Ok(user) = claim("sub").parse() {
                trail.who = Who::User(user);
            }
            Err(AuthError::forbidden("not_admin", "Only an admin may do this"))
        });
        if let Err(error) = &allowed {
            trail.reason = error.code;
            self.record(origin, "admin_refused", trail).await;
        }
        allowed
    }

    /// RFC 7009's revocation: a refresh token or an access token ends its session, and with it the
    /// session's refresh tokens and, for the bearer check, its access tokens (section 2.1). Whoever holds a
    /// token may revoke it: the clients are public, with no credentials to check. Anything else ends nothing
    /// and is answered the same (section 2.2).
    ///
    /// `replaced_by` is the session that a sign-in made in its place, if one did: OWASP ASVS 5.0, 7.2.4, as
    /// guidance, has a sign-in terminate "the current session token". The session ends the same; the audit
    /// log then says that it gave way to the other, and not that its user signed out.
    #[tracing::instrument(skip_all)]
    pub async fn revoke(
        &self,
        origin: Origin,
        token: &Secret<String>,
        replaced_by: Option<&Session>,
    ) -> Result<(), AuthError> {
        // The type is told by the token itself, so a hint is not needed (section 2.1 lets it be ignored).
        let (kind, owner) = match self.access_token_session(token) {
            Some(owner) => ("access_token", Some(owner)),
            None => {
                // Any other text is looked for by its hash: one not of our making is a token nobody has.
                let found = self.store.refresh_token_owner(&sha256_hex(token)).await;
                let found = found.map_err(store_failed("Database error finding refresh token"))?;
                ("refresh_token", found.map(|owner| (owner.user.id, owner.session_id)))
            }
        };
        let Some((user_id, session_id)) = owner else {
            return Ok(());
        };
        let mut trail = Trail::of(user_id).with("session_id", session_id.to_string());
        let action = if let Some(session) = replaced_by {
            trail.reason = Some("replaced");
            if let Some((_, id)) = self.access_token_session(&session.access_token) {
                trail.set("for_session", id.to_string());
            }
            "session_ended"
        } else {
            trail.set("revoked", kind);
            "signed_out"
        };
        let entry = self.entry(origin, action, trail);
        let ended = self
            .store
            .sign_out(user_id, session_id, SignOutScope::Local, entry)
            .await;
        if ended.map_err(store_failed("Error signing out user"))? > 0 {
            self.tell_ended();
        }
        Ok(())
    }

    /// The user and session of an access token of ours, checked as the bearer check checks one: its
    /// signature, type, issuer, audience and an `exp` not passed; never an admin key. None for any other.
    fn access_token_session(&self, token: &Secret<String>) -> Option<(Uuid, Uuid)> {
        let verified = self
            .bearer_claims(Some(token))
            .ok()
            .filter(|verified| !verified.admin)?;
        let claim = |name: &str| verified.claims.get(name)?.as_str()?.parse().ok();
        Some((claim("sub")?, claim("sid")?))
    }
}

fn token_invalid(why: &str) -> AuthError {
    AuthError::new(401, "token_invalid", format!("The bearer token is invalid: {why}"))
}

/// The service a host builds and names its sign-in methods to: every use case that is not one
/// method's own, behind the HTTP API or called directly.
pub struct AuthService {
    core: Arc<Core>,
}

// --- what clients send. A field that is absent or `null` is not set; one the server doesn't know is
// ignored. ---------------------------------------------------------------------------------------------

/// What a client sends to renew a session.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RefreshRequest {
    /// The refresh token it holds.
    pub refresh_token: Option<Secret<String>>,
    /// The role the session is for from now on: unset, the one it holds.
    pub account_role: Option<String>,
}

/// A field that is there, `null` or not: what tells `null` from a field left out.
fn given<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Option<String>>, D::Error> {
    Option::deserialize(from).map(Some)
}

/// What a user sends to change itself. Any other field is refused, not left unused: nothing else of a
/// user (its address least of all) is the client's to set, and a client is not left to think it was.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UpdateMeRequest {
    /// Keys of its metadata to set, or with `null` to remove.
    pub user_metadata: Option<Json>,
    /// The language of its e-mails: a tag, for the one of [`Core::languages`] that matches it, or `null` to
    /// forget it, and the next sign-in says it again.
    #[serde(deserialize_with = "given")]
    pub language: Option<Option<String>>,
}

impl AuthService {
    /// Starts a service for a configuration and the pieces none is without. At least one way to sign
    /// in must be named before [`AuthServiceBuilder::build`]; the clock and the claims hook have
    /// defaults.
    pub fn builder(config: AuthConfig, required: Required) -> AuthServiceBuilder {
        AuthServiceBuilder {
            config,
            required,
            methods: Vec::new(),
            second_step: None,
            clock: Arc::new(SystemClock),
            hook: Arc::new(NoHook),
            invitations: None,
            logout_receivers: Vec::new(),
        }
    }

    /// The host's settings.
    pub fn config(&self) -> &AuthConfig {
        &self.core.config
    }

    /// The core, which the methods' routes are given.
    pub fn core(&self) -> &Arc<Core> {
        &self.core
    }

    /// The methods the host named.
    pub fn methods(&self) -> &[Arc<dyn SignInMethod>] {
        &self.core.methods
    }

    // --- a session ---------------------------------------------------------------------------------

    /// `POST /session/refresh`: a session renewed, its refresh token replaced.
    #[tracing::instrument(skip_all)]
    pub async fn refresh(&self, origin: Origin, request: RefreshRequest) -> Result<Session, AuthError> {
        let (mut trail, mut ended) = (Trail::default(), false);
        let renewed = self.renew(origin, request, &mut trail, &mut ended).await;
        if ended {
            // For reuse, or for its age: the step that ended the session wrote the refusal's entry.
            self.core.tell_ended();
        } else {
            self.core
                .refused(origin, "token_refresh_refused", trail, &renewed)
                .await;
        }
        renewed
    }

    /// `ended` is set when the renewal ended the session in place of renewing it.
    async fn renew(
        &self,
        origin: Origin,
        request: RefreshRequest,
        trail: &mut Trail,
        ended: &mut bool,
    ) -> Result<Session, AuthError> {
        let token = input::secret_text(request.refresh_token);
        if token.expose().is_empty() {
            return Err(AuthError::validation("A refresh token is required"));
        }
        // Any other text is looked for by its hash: one not of our making is a token nobody has.
        let token_hash = sha256_hex(&token);
        let named = input::role(request.account_role)?;
        let core = &self.core;
        let now = core.clock.now();
        let store = &core.store;
        let not_found = || AuthError::new(401, "refresh_token_invalid", "The refresh token is unknown");
        let no_session = || AuthError::new(401, "session_ended", "The refresh token's session has ended");
        let failed = "Database error finding refresh token";
        let owner = store
            .refresh_token_owner(&token_hash)
            .await
            .map_err(store_failed(failed))?
            .ok_or_else(not_found)?;
        trail.who = Who::User(owner.user.id);
        if owner.user.is_banned(now) {
            return Err(trail.refuse(
                "banned",
                AuthError::forbidden("user_banned", "The refresh token's user is banned"),
            ));
        }
        let session_id = owner.session_id;
        trail.set("session_id", session_id.to_string());
        let kept = store.session(session_id).await.map_err(store_failed(failed))?;
        let steps = kept.ok_or_else(no_session)?.steps;
        // The role named now, which the session takes with the swap, else the one it holds.
        let account_role = named.as_deref().or(owner.account_role.as_deref());
        if let Some(role) = &named {
            trail.set("account_role", role.as_str());
        }
        // Signed before the swap: a hook's refusal leaves the refresh token, and the session's role, as they were.
        let minted = core.mint(&owner.user, session_id, &steps, "token_refresh", account_role, now);
        let (access_token, expires_at) = minted.await?;
        let replacement = new_refresh_token()?;
        let rotation = store
            .rotate_refresh_token(
                &token_hash,
                &sha256_hex(&replacement),
                named.as_deref(),
                &core.seen(origin),
                core.config.refresh_reuse_interval,
                core.config.outlived(now),
                now,
                core.entry(origin, "token_refreshed", trail.clone()),
            )
            .await
            .map_err(store_failed("Database error rotating refresh token"))?;
        *ended = matches!(rotation, Rotation::AlreadyUsed | Rotation::Ended(_));
        match rotation {
            Rotation::Issued => Ok(core.session(access_token, expires_at, replacement, owner.user, now, steps)),
            Rotation::AlreadyUsed => {
                tracing::warn!(user_id = %owner.user.id, %session_id, "refresh token reused: the session is ended");
                Err(AuthError::new(
                    401,
                    "refresh_token_reused",
                    "The refresh token was used already: the session has ended",
                ))
            }
            // Told as a session that has ended is, to whoever holds its token: the audit log says why.
            Rotation::Ended(_) => Err(no_session()),
            Rotation::NotFound => Err(not_found()),
        }
    }

    /// Who a route's caller is ([`Core::authenticate`]).
    pub async fn authenticate(&self, bearer: Option<&Secret<String>>) -> Result<Authenticated, AuthError> {
        self.core.authenticate(bearer).await
    }

    /// `POST /session/revoke`: RFC 7009's revocation, the way to sign out ([`Core::revoke`]).
    pub async fn revoke(&self, origin: Origin, token: &Secret<String>) -> Result<(), AuthError> {
        self.core.revoke(origin, token, None).await
    }

    /// `DELETE /session`: ends all the caller's other sessions (`others`), or all the user's (`all`, the
    /// default), after a fresh proof ([`Core::require_fresh_proof`]): OWASP ASVS 5.0, 7.5.2, has users
    /// "(having authenticated again with at least one factor) terminate any or all currently active
    /// sessions". It names no window: the proof is fresh for [`AuthConfig::fresh_proof`], as for a
    /// way in changed, so one proof ends any number of sessions within it. The caller's own session
    /// ends by revoking its token ([`AuthService::revoke`]), which needs none: whoever holds a token
    /// may give it up (RFC 7009).
    #[tracing::instrument(skip_all, fields(user_id = %caller.user.id))]
    pub async fn sign_out(&self, origin: Origin, caller: &Authenticated, scope: Option<&str>) -> Result<(), AuthError> {
        let (scope, named) = match scope.unwrap_or_default() {
            "" | "all" => (SignOutScope::Global, "all"),
            "others" => (SignOutScope::Others, "others"),
            other => {
                return Err(AuthError::validation(format!("scope {other:?} is none of others, all")));
            }
        };
        let core = &self.core;
        let trail = Trail::of(caller.user.id)
            .with("session_id", caller.session_id.to_string())
            .with("scope", named);
        let entry = core.entry(origin, "signed_out", trail.clone());
        let signed_out = async {
            core.require_fresh_proof(caller)?;
            let signed_out = core
                .store
                .sign_out(caller.user.id, caller.session_id, scope, entry)
                .await;
            signed_out.map_err(store_failed("Error signing out user"))
        }
        .await;
        core.refused(origin, "sign_out_refused", trail, &signed_out).await;
        core.tell_ended();
        signed_out.map(|_| ())
    }

    /// `GET /session`: the caller's sessions, the newest made first, each with when it was made and
    /// last renewed and how it was authenticated, and which is the caller's. One past a limit of its
    /// age has ended, and is not among them. OWASP ASVS 5.0, 7.5.2: "users are able to view and
    /// (having authenticated again with at least one factor) terminate any or all currently active
    /// sessions".
    #[tracing::instrument(skip_all)]
    pub async fn sessions(&self, caller: &Authenticated) -> Result<Value, AuthError> {
        self.sessions_of(caller.user.id, caller.session_id).await
    }

    /// A user's sessions as `GET /session` answers them, `current` the one the caller is in.
    pub(super) async fn sessions_of(&self, user: Uuid, current: Uuid) -> Result<Value, AuthError> {
        let core = &self.core;
        let kept = core.store.sessions(user).await;
        let kept = kept.map_err(store_failed("Database error finding sessions"))?;
        let outlived = core.config.outlived(core.clock.now());
        let live = kept
            .iter()
            .filter(|kept| outlived.which(kept.created_at, kept.refreshed_at).is_none());
        let shown = |kept: &Kept| {
            // As a token of the session says them: `amr` oldest first, `auth_time` the newest step's.
            let amr: Vec<&str> = kept.steps.iter().rev().map(|step| step.amr.as_str()).collect();
            let mut shown = json!({
                "id": kept.id,
                "created_at": kept.created_at.to_string(),
                "refreshed_at": kept.refreshed_at.map(|at| at.to_string()),
                "auth_time": kept.steps.iter().map(|step| step.at).max(),
                "amr": amr,
                "current": kept.id == current,
            });
            // Only what the host keeps is a member, null where a session has none: what was kept
            // before a setting was turned off is not shown.
            if core.config.session_device_name {
                shown["device_name"] = json!(kept.seen.device_name);
            }
            if core.config.session_address {
                shown["address"] = json!(kept.seen.address);
            }
            shown
        };
        Ok(json!({ "sessions": live.map(shown).collect::<Vec<_>>() }))
    }

    /// `DELETE /session/{id}`: one of the caller's sessions ended, whichever, after a fresh proof
    /// ([`Core::require_fresh_proof`]), as OWASP ASVS 5.0, 7.5.2, asks: a session stolen does not end
    /// the user's others one by one. Another user's is no session at all.
    #[tracing::instrument(skip_all, fields(user_id = %caller.user.id))]
    pub async fn end_session(&self, origin: Origin, caller: &Authenticated, id: &str) -> Result<(), AuthError> {
        let core = &self.core;
        let trail = Trail::of(caller.user.id).with("by_session", caller.session_id.to_string());
        let ended = async {
            core.require_fresh_proof(caller)?;
            let no_session = || AuthError::not_found("session_not_found", "No such session");
            let id: Uuid = id.parse().map_err(|_| no_session())?;
            let trail = trail.clone().with("session_id", id.to_string());
            let entry = core.entry(origin, "signed_out", trail);
            let ended = core
                .store
                .sign_out(caller.user.id, id, SignOutScope::Local, entry)
                .await;
            match ended.map_err(store_failed("Error signing out user"))? {
                0 => Err(no_session()),
                _ => Ok(()),
            }
        }
        .await;
        core.refused(origin, "sign_out_refused", trail, &ended).await;
        core.tell_ended();
        ended
    }

    // --- a user's own calls ------------------------------------------------------------------------

    /// `PATCH /me`: saves user metadata over the keys held, and the language of the user's e-mails. Nothing else
    /// of a user is the client's to change.
    #[tracing::instrument(skip_all, fields(user_id = %caller.user.id))]
    pub async fn update_me(
        &self,
        origin: Origin,
        caller: &Authenticated,
        request: UpdateMeRequest,
    ) -> Result<User, AuthError> {
        let core = &self.core;
        let mut changed: Vec<Value> = Vec::new();
        let mut trail = Trail::of(caller.user.id).with("by", "user");
        if let Some(data) = &request.user_metadata {
            changed.push("user_metadata".into());
            // The names of the keys, never their values: a name is the user's own business.
            let keys: Vec<Value> = data.keys().map(|key| key.as_str().into()).collect();
            trail.set("keys", keys);
        }
        let language = match request.language {
            None => None,
            Some(None) => Some(None),
            Some(Some(tag)) => {
                let found = Language::lookup(&tag, core.languages());
                let none = || AuthError::validation("There are no e-mails in this language: GET /settings has those");
                Some(Some(found.ok_or_else(none)?))
            }
        };
        if let Some(language) = language {
            changed.push("language".into());
            trail.set("language", language.map(|language| language.to_string()));
        }
        if changed.is_empty() {
            return Ok(caller.user.clone());
        }
        let change = UserChange {
            user_metadata: request.user_metadata,
            language,
            ..UserChange::default()
        };
        let entry = core.entry(origin, "user_changed", trail.with("changed", changed));
        let most = core.config.max_user_metadata;
        let changed = core
            .store
            .update_user(caller.user.id, change, most, core.clock.now(), entry)
            .await;
        match changed.map_err(store_failed("Error updating user"))? {
            Changed::User(user) => Ok(*user),
            Changed::NoUser => Err(AuthError::new(
                401,
                "user_not_found",
                "The token's user no longer exists",
            )),
            Changed::TooLarge => Err(metadata_too_large(most)),
        }
    }

    // --- a user's ways in ---------------------------------------------------------------------------

    /// `GET /me/identities`, `GET /admin/users/{id}/identities`: a user's ways in, oldest first.
    #[tracing::instrument(skip_all)]
    pub async fn identities(&self, user_id: Uuid) -> Result<Value, AuthError> {
        let core = &self.core;
        let all = core.store.identities(user_id).await;
        let all = all.map_err(store_failed("Database error finding ways in"))?;
        let shown = all.iter().map(|identity| identity.to_json(core.provider_of(identity)));
        Ok(json!({ "identities": shown.collect::<Vec<_>>() }))
    }

    /// `DELETE /me/identities/{id}`: one of the caller's ways in removed, after a fresh proof
    /// ([`Core::require_fresh_proof`]), never its last.
    #[tracing::instrument(skip_all, fields(user_id = %caller.user.id))]
    pub async fn remove_my_identity(&self, origin: Origin, caller: &Authenticated, id: &str) -> Result<(), AuthError> {
        if let Err(stale) = self.core.require_fresh_proof(caller) {
            let trail = Trail::of(caller.user.id).with("by", "user");
            let refused = Err(stale);
            self.core
                .refused(origin, "identity_remove_refused", trail, &refused)
                .await;
            return refused;
        }
        self.core.remove_identity(origin, caller.user.id, id, "user").await
    }

    // --- what a host calls on a schedule ---------------------------------------------------------------

    /// Deletes what has run out by the clock's time ([`expiry::rules`], then each method's
    /// [`SignInMethod::delete_expired`]), a batch at a time, each its own short step. The library starts no task: a host calls this on a schedule, saying
    /// how long it will be until its next call (`next_run_in`), which the audit log's retention is held to.
    #[tracing::instrument(skip_all)]
    pub async fn delete_expired(&self, next_run_in: Duration) -> Result<Deleted, StoreError> {
        let mut deleted = Deleted::default();
        let (config, now) = (&self.core.config, self.core.clock.now());
        for rule in expiry::rules(config, now, next_run_in) {
            let count = match rule {
                Expired::RevokedRefreshTokens { .. } => &mut deleted.refresh_tokens,
                Expired::SessionsWithoutRefreshToken | Expired::Sessions(_) => &mut deleted.sessions,
                Expired::AuditEntries { .. } => &mut deleted.audit_entries,
                Expired::UnconfirmedSignUps { .. } => &mut deleted.unconfirmed_users,
                Expired::Tickets { .. } => &mut deleted.tickets,
            };
            let store = &self.core.store;
            *count += expiry::in_batches(|limit| store.delete_expired(rule, limit)).await?;
        }
        // Each method by its own rules, in its own tables.
        let second = self
            .core
            .second_step
            .iter()
            .map(|second| second.as_ref() as &dyn SignInMethod);
        for method in self.core.methods.iter().map(AsRef::as_ref).chain(second) {
            let gone = method.delete_expired(now, config.expired_retention).await?;
            if gone > 0 {
                deleted.methods.insert(method.name(), gone);
            }
        }
        // The sessions that ended, this run's and those a receiver was away for, are told of here,
        // or forgotten when the host named no receiver.
        self.core.logout.tell().await?;
        Ok(deleted)
    }

    // --- what anyone may read -------------------------------------------------------------------------

    /// The JWKS document: the public halves of the signing keys.
    pub fn jwks(&self) -> Value {
        self.core.keys.jwks()
    }

    /// `GET /settings`: the ways to sign in that are on, each with its terms, who may sign up, and the
    /// languages of the e-mails, the default first.
    pub fn settings(&self) -> Value {
        let methods: Json = self
            .core
            .methods
            .iter()
            .map(|method| (method.name().to_owned(), method.settings(&self.core.config)))
            .filter(|(_, terms)| !terms.is_null())
            .collect();
        let mut settings = json!({
            "methods": methods,
            "sign_up": self.core.config.sign_up,
            "languages": self.core.languages(),
        });
        if let Some(second) = &self.core.second_step {
            settings["second_step"] = json!({ second.name(): second.settings(&self.core.config) });
        }
        settings
    }

    /// The second step the host named.
    pub fn second_step(&self) -> Option<&Arc<dyn SecondStep>> {
        self.core.second_step.as_ref()
    }

    /// The crate's name and version, for a health check.
    pub fn health(&self) -> Value {
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "name": env!("CARGO_PKG_NAME"),
            "description": env!("CARGO_PKG_DESCRIPTION"),
        })
    }
}

#[cfg(test)]
#[path = "tests/service.rs"]
mod tests;
