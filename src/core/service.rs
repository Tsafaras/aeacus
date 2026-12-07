//! The service: the core every sign-in method works with, which has the one way to a session; and the
//! use cases every method shares (a session renewed and ended, a user's own metadata, the admin's
//! calls), framework-free, over the ports it is given.

use std::collections::HashSet;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::Instrument;
use uuid::Uuid;

use crate::core::audit::{AuditEntry, Origin, Trail, Who};
use crate::core::config::AuthConfig;
use crate::core::error::{AuthError, StoreError};
use crate::core::expiry::{self, Deleted};
use crate::core::input::{self, text};
use crate::core::logout::Teller;
use crate::core::model::{
    ADMIN, AmrEntry, Ban, EMAIL, Factor, Identity, Json, Session, SignedIn, Ticket, User, format_time,
};
use crate::core::ports::{
    Background, ClaimsHook, Clock, Email, HookInput, Keys, LogoutReceiver, Mailer, NoHook, SystemClock, VerifiedToken,
};
use crate::core::rate::EmailLimiter;
use crate::core::redirect::is_allowed;
use crate::core::secret::{Secret, random_hex, sha256_hex};
use crate::core::template::EmailTemplate;
use crate::methods::{Asked, Proof, SecondStep, SignInMethod, fits};
use crate::store::{
    Changed, Expired, Grant, Kept, Link, Linked, NewSession, NewTicket, NewUser, Removal, Rotation, SignOutScope,
    Store, UserAfter, UserChange,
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
    pub email_limiter: EmailLimiter,
    second_step: Option<Arc<dyn SecondStep>>,
    background: Arc<dyn Background>,
    notice: Notice,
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

/// The caller of an admin's route ([`Core::authorize_admin`]), which the audit log names with what it
/// did.
#[derive(Debug, Clone)]
pub enum Admin {
    /// The admin key: the host itself, held to no role and asked no proof.
    Key,
    /// A user signed in who held the role [`ADMIN`] when the store was asked.
    User(Box<Authenticated>),
}

impl Admin {
    /// The trail of what the admin did to a user.
    pub fn trail(&self, user: Uuid) -> Trail {
        self.mark(Trail::of(user))
    }

    /// The trail with who did it: `by: admin`, and for a user signed in its id, as `admin_id`. With
    /// no `admin_id`, it was the admin key.
    pub fn mark(&self, trail: Trail) -> Trail {
        let trail = trail.with("by", "admin");
        match self {
            Self::Key => trail,
            Self::User(caller) => trail.with("admin_id", caller.user.id.to_string()),
        }
    }

    /// Whether it is a user, whom the store keeps from removing the last admin; the key is kept
    /// from nothing.
    fn is_user(&self) -> bool {
        matches!(self, Self::User(_))
    }
}

/// What a service is made of, named piece by piece: see [`AuthService::builder`].
pub struct AuthServiceBuilder {
    config: AuthConfig,
    store: Option<Arc<dyn Store>>,
    methods: Vec<Arc<dyn SignInMethod>>,
    second_step: Option<Arc<dyn SecondStep>>,
    clock: Arc<dyn Clock>,
    keys: Option<Arc<dyn Keys>>,
    hook: Arc<dyn ClaimsHook>,
    background: Option<Arc<dyn Background>>,
    notice: Option<Notice>,
    logout_receivers: Vec<Arc<dyn LogoutReceiver>>,
}

impl AuthServiceBuilder {
    /// Where users, sessions and the audit log are kept. Required.
    pub fn store(mut self, store: Arc<dyn Store>) -> Self {
        self.store = Some(store);
        self
    }

    /// A way to sign in, made with its own store, mailer and settings. At least one is required.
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

    /// What signs and verifies tokens. Required.
    pub fn keys(mut self, keys: Arc<dyn Keys>) -> Self {
        self.keys = Some(keys);
        self
    }

    /// What runs the work a request leaves to do once it is answered: the library starts no task.
    /// Required.
    pub fn background(mut self, background: Arc<dyn Background>) -> Self {
        self.background = Some(background);
        self
    }

    /// The e-mail that tells a user a way in was added or removed. Required.
    pub fn notice(mut self, notice: Notice) -> Self {
        self.notice = Some(notice);
        self
    }

    /// The host's say over a token's claims. Without one, tokens carry the crate's claims only.
    pub fn hook(mut self, hook: Arc<dyn ClaimsHook>) -> Self {
        self.hook = hook;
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

    /// The service. Refuses a required piece left out, a configuration that isn't safe, no method at
    /// all, two methods of one name, a method named as the address's kind of way in (`email`), and a
    /// notice whose template uses a variable it does not have.
    pub fn build(self) -> Result<AuthService, String> {
        let Self {
            config,
            store,
            methods,
            second_step,
            clock,
            keys,
            hook,
            background,
            notice,
            logout_receivers,
        } = self;
        let store = store.ok_or("name the store")?;
        let keys = keys.ok_or("name the keys")?;
        let background = background.ok_or("name what runs the work left after an answer")?;
        let notice = notice.ok_or("name the notice of a way in added or removed")?;
        config.validate()?;
        fits(&notice.template, NOTICE_VARIABLES, &[])?;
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
        let logout = Teller {
            store: store.clone(),
            clock: clock.clone(),
            keys: keys.clone(),
            receivers: logout_receivers,
            issuer: config.issuer.clone(),
            client_id: config.client_id.clone(),
        };
        let core = Core {
            logout: Arc::new(logout),
            email_limiter: EmailLimiter::new(config.emails_per_hour),
            second_step,
            config,
            store,
            clock,
            keys,
            hook,
            background,
            notice,
        };
        Ok(AuthService {
            core: Arc::new(core),
            methods,
        })
    }
}

/// The e-mail that tells a user a way in was added to it or removed: OWASP ASVS 5.0 requirement 6.3.7
/// ("users are notified after updates to authentication details"). Not optional: a host can't turn
/// the notice off.
pub struct Notice {
    /// How the notice leaves.
    pub mailer: Arc<dyn Mailer>,
    /// Made with [`NOTICE_VARIABLES`].
    pub template: EmailTemplate,
}

/// The variables the notice's template may use: `change` is `added` or `removed`, `kind` the way in's
/// ([`Identity::kind`]).
pub const NOTICE_VARIABLES: &[&str] = &["email", "site_url", "kind", "change"];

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
    pub authenticated_at: Option<DateTime<Utc>>,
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
    confirms: bool,
    factor: Factor,
    follows: Option<&'a Ticket>,
    /// When the user authenticated, if the method says ([`Vouched::authenticated_at`]): else now.
    at: Option<DateTime<Utc>>,
    /// The user is made by the store's step, which then decides whether it is the first admin
    /// ([`Link::first_admin`]): it has no row to make one of before.
    signs_up: bool,
}

/// What a store's step is to make as it uses a proof up, and the answer once it has: a session's
/// tokens are signed before.
struct Planned {
    grant: Grant,
    signed_in: SignedIn,
    now: DateTime<Utc>,
    /// The session is the first admin's, made one by this proof.
    first_admin: bool,
}

/// The audit actions of a proof: what it got, or that it was refused, signing in or signed in already.
fn actions(signed_in: &Result<SignedIn, AuthError>, again: bool) -> (&'static str, &'static str) {
    let done = match signed_in {
        Ok(SignedIn::SecondStep { .. }) => "second_step_asked",
        Ok(SignedIn::Step { .. }) => "proved_again",
        _ => "signed_in",
    };
    (
        done,
        if again {
            "proof_again_refused"
        } else {
            "sign_in_refused"
        },
    )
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

fn last_admin() -> AuthError {
    AuthError::new(409, "last_admin", "The last admin stays one")
}

fn no_identity() -> AuthError {
    AuthError::not_found("identity_not_found", "No such way in")
}

/// A refresh token: 256 bits from the operating system's generator, in hex. Only its hash is stored.
fn new_refresh_token() -> Result<Secret<String>, AuthError> {
    random_hex::<32>().ok_or_else(|| AuthError::internal("Error generating a refresh token"))
}

fn store_failed(doing: &'static str) -> impl FnOnce(StoreError) -> AuthError {
    move |error| AuthError::from_store(error, doing)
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
            Err(error) if trail.reason.is_none() && matches!(error.code, Some("invalid_request" | "invalid_json")) => {
                return;
            }
            Err(error) => {
                trail.reason = trail.reason.or(error.code).or(Some("refused"));
                refused
            }
        };
        self.record(origin, action, trail).await;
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
    pub async fn ticket(&self, token: &Secret<String>) -> Result<Option<Ticket>, AuthError> {
        let found = self.store.ticket(&sha256_hex(token)).await;
        let found = found.map_err(store_failed("Database error finding the ticket"))?;
        let good_until = |ticket: &Ticket| ticket.created_at + self.config.second_step_lifetime;
        Ok(found.filter(|ticket| self.clock.now() <= good_until(ticket)))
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
    /// refuses a banned user, signs the session's token (so a hook's refusal uses nothing up), has the
    /// proof used up as the session is made in one step of the method's store, and writes the audit
    /// entry, whatever became of it. What the proof gets its user is the core's to say:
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
            Ok(proof) => self.grant(method, &proof, account_role, bearer, &mut trail).await,
            Err(refused) => Err(refused),
        };
        let (done, refused) = actions(&signed_in, bearer.is_some());
        self.outcome(origin, done, refused, trail, &signed_in).await;
        // A sign-in ends sessions too: those that gave way to it, the one a code used twice made.
        self.tell_ended();
        signed_in
    }

    async fn grant(
        &self,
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
            signs_up: false,
        };
        let Planned {
            grant, signed_in, now, ..
        } = self.plan(step, account_role, bearer, trail).await?;
        let redeemed = proof.redeem(grant, now).await;
        match redeemed.map_err(store_failed("Database error granting user"))? {
            Some(user) => {
                tracing::info!(user_id = %user.id, method = method.name(), "proved");
                Ok(signed_in.of(user))
            }
            // Another request used it up between the check and here.
            None => Err(trail.refuse(proof.not_used().reason(), proof.used_up())),
        }
    }

    /// What every proof goes through before a store's step uses it up: a banned user is refused, the
    /// caller signed in already is checked, and what the step is to make is decided, a session's
    /// token signed, so that a hook's refusal uses nothing up.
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
            signs_up,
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
            && at.timestamp() <= opened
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
            at: at.timestamp(),
            again: session_id.is_some(),
            factor,
        };
        // A first step by a user with a second: no session, and no step, before the second.
        if let (Factor::First, Some(second)) = (factor, &self.second_step) {
            let asked = second.asked_of(&user).await;
            let asked = asked.map_err(store_failed("Database error finding the second step"))?;
            if asked != Asked::No {
                let ticket = random_hex::<32>().ok_or_else(|| AuthError::internal("Error generating a ticket"))?;
                let new = NewTicket {
                    token_hash: sha256_hex(&ticket),
                    user_id: user.id,
                    session_id,
                    step: made,
                    account_role,
                };
                trail.set("second_step", second.name());
                let signed_in = SignedIn::SecondStep {
                    ticket,
                    expires_in: self.config.second_step_lifetime.num_seconds(),
                    method: second.name(),
                    enroll: asked == Asked::Enroll,
                };
                return Ok(Planned {
                    grant: Grant::Ticket(new),
                    signed_in,
                    now,
                    first_admin: false,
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
            };
            let signed_in = SignedIn::Step {
                auth_time: at.timestamp(),
            };
            return Ok(Planned {
                grant,
                signed_in,
                now,
                first_admin: false,
            });
        }
        // The role the first step's client named, when there was a first step before this one.
        let account_role = follows.map_or(account_role, |ticket| ticket.account_role.clone());
        if let Some(role) = &account_role {
            trail.set("account_role", role.as_str());
        }
        // The first admin, named in the settings, is made one here: where a session is about to be
        // made for a proof its method checked, of a user whose address is confirmed (by this proof
        // or one before), so never for an address only claimed; and only while no admin is there. A
        // user signing up is made one by the step that makes it, which decides that.
        let named = |first: &String| first.to_lowercase() == user.email;
        let mut first_admin = false;
        if self.config.first_admin.as_ref().is_some_and(named) && user.is_confirmed() && !user.is_admin() {
            first_admin = signs_up || {
                let made = self.store.make_first_admin(user.id, now).await;
                made.map_err(store_failed("Database error making the first admin"))?
            };
            if first_admin {
                user.roles.push(ADMIN.to_owned());
                user.roles.sort();
                trail.set("first_admin", true);
            }
        }
        let refresh_token = new_refresh_token()?;
        let session = NewSession {
            id: Uuid::new_v4(),
            user_id: user.id,
            refresh_token_hash: sha256_hex(&refresh_token),
            steps,
            account_role,
            limit: self.config.max_sessions,
        };
        let role = session.account_role.as_deref();
        let minted = self.mint(&user, session.id, &session.steps, method.name(), role, now);
        let (access_token, expires_at) = minted.await?;
        trail.set("session_id", session.id.to_string());
        let signed_in = self.session(access_token, expires_at, refresh_token, user, now);
        Ok(Planned {
            grant: Grant::Session(session),
            signed_in: SignedIn::Session(Box::new(signed_in)),
            now,
            first_admin,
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
    /// - A verified address no user has signs a user up when [`AuthConfig::sign_up`] is on, confirmed
    ///   (the method's word is the proof an e-mailed code gives), with the address and the account as
    ///   its ways in; of two at once, one makes the user and the other finds it. Sign-up off, or a
    ///   caller signed in: refused. The refusal is the same whether or not an unverified address has a
    ///   user, after the same store calls.
    ///
    /// Then as [`Core::sign_in`]: the ban check, the second step, the hook, the tokens, the audit entry,
    /// and with `bearer` a step added to the caller's session; the match, the user made, the
    /// confirmation, the removals and the session are one step of the store ([`crate::store::Identities::link_identity`]).
    /// Each way in added or removed is an audit entry and an e-mail to the user.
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
    pub async fn sign_in_vouched_with<F>(
        &self,
        origin: Origin,
        method: &dyn SignInMethod,
        vouched: Result<Vouched, AuthError>,
        account_role: Option<String>,
        bearer: Option<&Secret<String>>,
        mut trail: Trail,
        link: impl Fn(Link, Grant, DateTime<Utc>) -> F + Send,
    ) -> Result<SignedIn, AuthError>
    where
        F: Future<Output = Result<Option<Linked>, StoreError>> + Send,
    {
        trail.set("method", method.name());
        let linked = match vouched {
            Ok(vouched) => self.link(method, vouched, account_role, bearer, &mut trail, link).await,
            Err(refused) => Err(refused),
        };
        let (signed_in, changes) = match linked {
            Ok((session, linked)) => (Ok(session), Some(linked)),
            Err(refused) => (Err(refused), None),
        };
        let (done, refused) = actions(&signed_in, bearer.is_some());
        // A user made: said before its sign-in, with the method and what else the trail names (a provider).
        if let Some(linked) = changes.as_ref().filter(|linked| linked.signed_up) {
            let mut entry = Trail::of(linked.user.id);
            let named = trail
                .details
                .iter()
                .filter(|(name, _)| *name == "method" || *name == "provider");
            for (name, value) in named {
                entry.set(name, value.clone());
            }
            self.record(origin, "signed_up", entry).await;
        }
        self.outcome(origin, done, refused, trail, &signed_in).await;
        // A user just made was given its ways in, not a change to them: no entry, and no notice.
        if let Some(linked) = changes.filter(|linked| !linked.signed_up) {
            for identity in &linked.removed {
                let trail = Trail::of(linked.user.id).with("by", "address_confirmed");
                self.identity_changed(origin, &linked.user, "removed", identity, trail)
                    .await;
            }
            if let Some(identity) = &linked.added {
                let trail = Trail::of(linked.user.id).with("by", "sign_in");
                self.identity_changed(origin, &linked.user, "added", identity, trail)
                    .await;
            }
        }
        self.tell_ended();
        signed_in
    }

    async fn link<F>(
        &self,
        method: &dyn SignInMethod,
        vouched: Vouched,
        account_role: Option<String>,
        bearer: Option<&Secret<String>>,
        trail: &mut Trail,
        store_step: impl Fn(Link, Grant, DateTime<Utc>) -> F + Send,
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
                    match found {
                        Some(user) => (user, Some(email), None),
                        // A caller signed in proves itself again: never a user made.
                        None if !self.config.sign_up || bearer.is_some() => {
                            trail.who = Who::Address(email);
                            return Err(trail.refuse("no_user", no_user()));
                        }
                        None => {
                            let new = self.signing_up(&email);
                            (new.0, Some(email), Some(new.1))
                        }
                    }
                }
            };
            let confirms = email.is_some() && !user.is_confirmed();
            let amr = vouched.amr.as_deref().unwrap_or(method.amr());
            let step = Step {
                method,
                amr,
                user: &user,
                confirms,
                factor: Factor::First,
                follows: None,
                at: vouched.authenticated_at,
                // Once a step made nothing, as an admin was there by then, the user is made no admin.
                signs_up: sign_up.is_some() && !raced,
            };
            let planned = self.plan(step, account_role.clone(), bearer, trail).await?;
            let Planned {
                grant,
                signed_in,
                now,
                first_admin,
            } = planned;
            let signing_up = sign_up.is_some();
            let first_admin = first_admin && signing_up;
            let mut sign_up = sign_up;
            if let Some(new) = sign_up.as_mut().filter(|_| first_admin) {
                new.roles.push(ADMIN.to_owned());
            }
            let link = Link {
                kind: kind.to_owned(),
                subject: vouched.subject.clone(),
                email,
                sign_up,
                first_admin,
            };
            let linked = store_step(link, grant, now).await;
            let Some(linked) = linked.map_err(store_failed("Database error granting user"))? else {
                if signing_up && !raced {
                    // A sign-up at the same moment made the user, or an admin is there by now: this one
                    // finds it, or makes it again, and only signs in.
                    trail.details.remove("first_admin");
                    raced = true;
                    continue;
                }
                // What it matched changed between the look and the lock: the client may try again.
                return Err(trail.refuse("unknown_or_used", no_user()));
            };
            if confirms {
                trail.set("sessions_ended", linked.sessions_ended);
            }
            tracing::info!(user_id = %linked.user.id, method = kind, signed_up = linked.signed_up, "proved");
            return Ok((signed_in.of(linked.user.clone()), linked));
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
            roles: Vec::new(),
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
            roles: Vec::new(),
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
        let (now, fresh) = (self.clock.now().timestamp(), self.config.fresh_proof.num_seconds());
        let again = |step: &AmrEntry| step.again && step.factor != Factor::Second && now - step.at <= fresh;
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
        let added = self
            .store
            .add_identity(caller.user.id, method.name(), subject, self.clock.now());
        self.add_identity_with(origin, caller, method, subject, added).await
    }

    /// The same, for a method that keeps a record of its own with the way in (a passkey's credential):
    /// `add` is the method's store's step that adds both, run only once the fresh proof is checked.
    pub async fn add_identity_with(
        &self,
        origin: Origin,
        caller: &Authenticated,
        method: &dyn SignInMethod,
        subject: &str,
        add: impl Future<Output = Result<Option<Identity>, StoreError>> + Send,
    ) -> Result<Identity, AuthError> {
        let mut trail = Trail::of(caller.user.id).with("by", "user").with("kind", method.name());
        let added = async {
            self.require_fresh_proof(caller)?;
            if subject.is_empty() {
                return Err(AuthError::internal("The method named no way in"));
            }
            let added = add.await.map_err(store_failed("Database error adding a way in"))?;
            added.ok_or_else(|| AuthError::new(409, "identity_taken", "This way in is a user's already"))
        };
        let added = added.await;
        match &added {
            Ok(identity) => {
                trail.set("identity_id", identity.id.to_string());
                self.record(origin, "identity_added", trail).await;
                self.notify(&caller.user, "added", &identity.kind);
            }
            Err(_) => {
                self.outcome(origin, "identity_added", "identity_add_refused", trail, &added)
                    .await
            }
        }
        added
    }

    /// Removes a way in of a user's, never its last: the store decides under the user's lock. Who asks
    /// is the caller's to check first (a fresh proof, or an admin); the trail names it.
    async fn remove_identity(&self, origin: Origin, user_id: Uuid, id: &str, trail: Trail) -> Result<(), AuthError> {
        let removed = async {
            let id: Uuid = id.parse().map_err(|_| no_identity())?;
            let removal = self.store.remove_identity(user_id, id).await;
            match removal.map_err(store_failed("Database error removing a way in"))? {
                Removal::Removed(identity, user) => Ok((identity, user)),
                Removal::NotFound => Err(no_identity()),
                Removal::Last => Err(AuthError::new(409, "last_identity", "A user keeps one way in at least")),
            }
        };
        match removed.await {
            Ok((identity, user)) => {
                self.identity_changed(origin, &user, "removed", &identity, trail).await;
                Ok(())
            }
            Err(refused) => {
                let refused = Err(refused);
                self.outcome(origin, "identity_removed", "identity_remove_refused", trail, &refused)
                    .await;
                refused
            }
        }
    }

    /// The audit entry of a way in added or removed, and the e-mail that tells the user.
    async fn identity_changed(
        &self,
        origin: Origin,
        user: &User,
        change: &'static str,
        identity: &Identity,
        trail: Trail,
    ) {
        let trail = trail
            .with("kind", identity.kind.as_str())
            .with("identity_id", identity.id.to_string());
        let action = if change == "added" {
            "identity_added"
        } else {
            "identity_removed"
        };
        self.record(origin, action, trail).await;
        self.notify(user, change, &identity.kind);
    }

    /// E-mails the user's address that a way in, or its second step, was added or removed, once the
    /// request is answered.
    pub fn notify(&self, user: &User, change: &'static str, kind: &str) {
        let template = &self.notice.template;
        let html = template.render(&[
            ("email", &user.email),
            ("site_url", &self.config.site_url),
            ("kind", kind),
            ("change", change),
        ]);
        let email = Email {
            to: user.email.clone(),
            subject: template.subject().to_owned(),
            html: Secret::new(html),
        };
        let (mailer, user_id) = (self.notice.mailer.clone(), user.id);
        self.after_answer(async move {
            if let Err(error) = mailer.send(email).await {
                tracing::error!(%user_id, error, "a notice of a way in could not be sent");
            }
        });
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
            at: now,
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
        now: DateTime<Utc>,
    ) -> Result<(Json, i64), AuthError> {
        let expires_at = (now + self.config.access_token_lifetime).timestamp();
        // Each step's RFC 8176 value, in the order the steps were made: a code e-mailed and a code of an
        // authenticator app are two `otp`.
        let amr: Vec<&str> = steps.iter().rev().map(|step| step.amr.as_str()).collect();
        let mut claims = json!({
            // RFC 9068 section 2.2: what every access token carries.
            "iss": self.config.issuer,
            "exp": expires_at,
            "aud": self.config.audience,
            "sub": user.id,
            "client_id": self.config.client_id,
            "iat": now.timestamp(),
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
        // RFC 9068 section 2.2.3.1: the user's roles as `roles`, encoded as RFC 7643 has the "User"
        // resource's attribute of that name (section 4.1.2: a list, each role's name its `value`).
        // Absent for a user with none. A client's token has none: it is never an admin's.
        if !user.roles.is_empty() {
            claims["roles"] = user.roles.iter().map(|role| json!({ "value": role })).collect();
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
        now: DateTime<Utc>,
        kept: &[&str],
    ) -> Result<Json, AuthError> {
        let input = HookInput {
            user_id: user.id,
            claims: claims.clone(),
            authentication_method: method.to_owned(),
            account_role: account_role.map(str::to_owned),
            at: now,
        };
        let customized = self.hook.customize(input).await?;
        let same = |name: &&str| customized.get(*name) == claims.get(*name);
        // The hook may name more audiences, but ours stays among them: the bearer check holds to it.
        let audience = customized.get("aud");
        let ours = audience.is_some_and(|aud| Some(aud) == claims.get("aud"))
            || audience
                .and_then(Value::as_array)
                .is_some_and(|all| all.iter().any(|aud| aud == &self.config.audience));
        if !kept.iter().all(same) || !ours || !customized.contains_key("client_id") {
            tracing::error!(user_id = %user.id, "the claims hook removed or changed a claim it must keep");
            return Err(AuthError::internal(
                "output claims do not conform to the expected schema",
            ));
        }
        Ok(customized)
    }

    /// The one way to a client's token: a client of a user's (`methods::clients`) gives what it proved
    /// (or its refusal), and the core refuses a banned user with the method's one refusal, signs the
    /// token (so a hook's refusal uses nothing up), has the store's step `redeem` use the proof up and
    /// find the client still good, and writes the audit entry, whatever became of it. No session is
    /// made, and nothing renews the token: a client proves itself again for the next.
    ///
    /// The token is the user's, as RFC 9068 section 2.2 asks of "grants where a resource owner is
    /// involved": the user arranged the client beforehand (RFC 6749 section 4.4: "previously arranged
    /// with the authorization server"). Its `client_id` is the client's, its `act` names the client
    /// acting for the user (RFC 8693 section 4.1), and its `scope` is what the client was given (section
    /// 4.2). It has no `sid`, `auth_time`, `amr` or `acr`: no user authenticated (RFC 9068 section
    /// 2.2.1), and no session is there to end.
    // The arguments are the proof, its refusal, the trail and the store's step.
    #[allow(clippy::too_many_arguments)]
    pub async fn sign_in_client<F>(
        &self,
        origin: Origin,
        method: &dyn SignInMethod,
        delegated: Result<Delegated, AuthError>,
        refusal: AuthError,
        mut trail: Trail,
        redeem: impl FnOnce(DateTime<Utc>) -> F + Send,
    ) -> Result<ClientToken, AuthError>
    where
        F: Future<Output = Result<Option<User>, StoreError>> + Send,
    {
        trail.set("method", method.name());
        let issued = match delegated {
            Ok(delegated) => self.client_token(method, delegated, refusal, &mut trail, redeem).await,
            Err(refused) => Err(refused),
        };
        self.outcome(origin, "client_token_issued", "client_token_refused", trail, &issued)
            .await;
        issued
    }

    async fn client_token<F>(
        &self,
        method: &dyn SignInMethod,
        delegated: Delegated,
        refusal: AuthError,
        trail: &mut Trail,
        redeem: impl FnOnce(DateTime<Utc>) -> F,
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
        let expires_at = (now + self.config.access_token_lifetime).timestamp();
        let mut claims = json!({
            // RFC 9068 section 2.2, the user's token, the client's `client_id`.
            "iss": self.config.issuer,
            "exp": expires_at,
            "aud": self.config.audience,
            "sub": user.id,
            "client_id": client_id,
            "iat": now.timestamp(),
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
        let redeemed = redeem(now)
            .await
            .map_err(store_failed("Database error using a client"))?;
        if redeemed.is_none() {
            // The client revoked or run out or its user banned meanwhile, or its proof used by another
            // request first.
            return Err(trail.refuse("unknown_or_used", refusal));
        }
        tracing::info!(user_id = %user.id, %client_id, "a client's token issued");
        Ok(ClientToken {
            access_token,
            expires_in: expires_at - now.timestamp(),
        })
    }

    async fn mint(
        &self,
        user: &User,
        session_id: Uuid,
        steps: &[AmrEntry],
        method: &str,
        account_role: Option<&str>,
        now: DateTime<Utc>,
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
        if self.clock.now().timestamp() as f64 > exp {
            return Err(token_invalid("token has invalid claims: token is expired"));
        }
        Ok(verified)
    }

    /// Who a route's caller is: the user and session of a token this server signed, both still there.
    #[tracing::instrument(skip_all)]
    pub async fn authenticate(&self, bearer: Option<&Secret<String>>) -> Result<Authenticated, AuthError> {
        let verified = self.bearer_claims(bearer)?;
        if verified.symmetric {
            // A user's token is signed asymmetrically, always: the shared secret makes admins only.
            return Err(token_invalid("signing method HS256 is invalid"));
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
        if verified.symmetric || !verified.claims.contains_key("act") {
            return Err(token_invalid("not a client's token"));
        }
        Ok(verified.claims)
    }

    /// Whether a bearer is an admin's, and whose, for an admin's route that reads. Two kinds are:
    ///
    /// - an admin key, signed with the shared secret, whose `role` is one of
    ///   [`AuthConfig::admin_key_roles`]. A user's access token never is one, whatever claims its hook
    ///   gave it (RFC 8725 section 3.12: the two kinds are told apart by their keys);
    /// - the session of a user who holds the role [`ADMIN`], checked as [`Core::authenticate`] checks
    ///   any (so never a client's token, an ended session's, or a banned user's), and the role read
    ///   from the user in the store now, never from the token: a role taken away, and a ban, hold
    ///   at once (OWASP ASVS 5.0, 8.3.2: "changes to values on which authorization decisions are made
    ///   are applied immediately").
    ///
    /// Every other caller with a token of ours has one refusal (`not_admin`), and leaves an audit
    /// entry that says why, with the user if the bearer was a user's token.
    pub async fn authorize_admin(&self, origin: Origin, bearer: Option<&Secret<String>>) -> Result<Admin, AuthError> {
        self.admin(origin, bearer, false).await
    }

    /// The same, for an admin's route that changes something: a user signed in must have proved
    /// itself again ([`Core::require_fresh_proof`]) first. No standard asks it; OWASP ASVS 5.0, 7.5.3,
    /// does: "further authentication with at least one factor or secondary verification before
    /// performing highly sensitive transactions or operations". The admin key is asked nothing.
    pub async fn authorize_admin_change(
        &self,
        origin: Origin,
        bearer: Option<&Secret<String>>,
    ) -> Result<Admin, AuthError> {
        self.admin(origin, bearer, true).await
    }

    async fn admin(&self, origin: Origin, bearer: Option<&Secret<String>>, change: bool) -> Result<Admin, AuthError> {
        let mut trail = Trail::default();
        let allowed = self.admin_of(bearer, change, &mut trail).await;
        if let Err(error) = &allowed {
            trail.reason = trail.reason.or(error.code);
            self.record(origin, "admin_refused", trail).await;
        }
        allowed
    }

    async fn admin_of(
        &self,
        bearer: Option<&Secret<String>>,
        change: bool,
        trail: &mut Trail,
    ) -> Result<Admin, AuthError> {
        let verified = self.bearer_claims(bearer)?;
        let claim = |name: &str| verified.claims.get(name).and_then(Value::as_str).unwrap_or_default();
        let not_admin = || AuthError::forbidden("not_admin", "Only an admin may do this");
        if let Ok(user) = claim("sub").parse() {
            trail.who = Who::User(user);
        }
        if verified.symmetric {
            let key = self.config.admin_key_roles.iter().any(|role| role == claim("role"));
            return if key { Ok(Admin::Key) } else { Err(not_admin()) };
        }
        let caller = match self.authenticate(bearer).await {
            Ok(caller) if caller.user.is_admin() => caller,
            Ok(_) => return Err(not_admin()),
            Err(failed) if failed.status >= 500 => return Err(failed),
            // The same refusal as a user who is no admin: the audit log says which it was.
            Err(refused) => return Err(trail.refuse(refused.code.unwrap_or("refused"), not_admin())),
        };
        if change {
            self.require_fresh_proof(&caller)?;
        }
        Ok(Admin::User(Box::new(caller)))
    }

    /// The user and session of an access token of ours, checked as the bearer check checks one: its
    /// signature, type, issuer, audience and an `exp` not passed; never an admin key. None for any other.
    fn access_token_session(&self, token: &Secret<String>) -> Option<(Uuid, Uuid)> {
        let verified = self
            .bearer_claims(Some(token))
            .ok()
            .filter(|verified| !verified.symmetric)?;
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
    methods: Vec<Arc<dyn SignInMethod>>,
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

/// What a user sends to change itself.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct UpdateMeRequest {
    /// Keys of its metadata to set, or with `null` to remove.
    pub user_metadata: Option<Json>,
    /// Read only to be refused: a user's address, phone and password are not the client's to set.
    pub email: Option<String>,
    /// Refused, as `email` is.
    pub phone: Option<String>,
    /// Refused, as `email` is.
    pub password: Option<Secret<String>>,
}

/// What an admin sends to make a user or change one.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct AdminUserRequest {
    /// The user's address.
    pub email: Option<String>,
    /// Whether the address is confirmed: made so, or confirmed now.
    pub confirmed: Option<bool>,
    /// The user's own metadata: for a change, keys to set, or with `null` to remove.
    pub user_metadata: Option<Json>,
    /// The host's metadata of the user, changed as `user_metadata` is.
    pub app_metadata: Option<Json>,
    /// The roles the user holds from now on, in place of those it held: `[]` for none.
    pub roles: Option<Vec<String>>,
    /// `true` bans the user, `false` lifts a ban of either kind.
    pub banned: Option<bool>,
    /// With `banned: true`, how long the ban lasts, as `1h30m`; without it, or `0s`, it has no end.
    pub ban_duration: Option<String>,
}

/// A duration as `1h`, `90m`, `1h30m`, `2.5s`, which is how a ban's length is given.
fn parse_duration(text: &str) -> Option<Duration> {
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

impl AuthService {
    /// Starts a service for a configuration. The store, the keys, what runs work after an answer, the
    /// notice and at least one way to sign in must be named before [`AuthServiceBuilder::build`]; the
    /// clock and the claims hook have defaults.
    pub fn builder(config: AuthConfig) -> AuthServiceBuilder {
        AuthServiceBuilder {
            config,
            store: None,
            methods: Vec::new(),
            second_step: None,
            clock: Arc::new(SystemClock),
            keys: None,
            hook: Arc::new(NoHook),
            background: None,
            notice: None,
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
        &self.methods
    }

    // --- a session ---------------------------------------------------------------------------------

    /// `POST /session/refresh`: a session renewed, its refresh token replaced.
    #[tracing::instrument(skip_all)]
    pub async fn refresh(&self, origin: Origin, request: RefreshRequest) -> Result<Session, AuthError> {
        let mut trail = Trail::default();
        let renewed = self.renew(request, &mut trail).await;
        let reused = matches!(&renewed, Err(error) if error.code == Some("refresh_token_reused"));
        let refused = if reused {
            "refresh_token_reuse_detected"
        } else {
            "token_refresh_refused"
        };
        self.core
            .outcome(origin, "token_refreshed", refused, trail, &renewed)
            .await;
        // A renewal refused may have ended its session: for reuse, or for its age.
        if renewed.is_err() {
            self.core.tell_ended();
        }
        renewed
    }

    async fn renew(&self, request: RefreshRequest, trail: &mut Trail) -> Result<Session, AuthError> {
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
                core.config.refresh_reuse_interval,
                core.config.outlived(now),
                now,
            )
            .await
            .map_err(store_failed("Database error rotating refresh token"))?;
        match rotation {
            Rotation::Issued => Ok(core.session(access_token, expires_at, replacement, owner.user, now)),
            Rotation::AlreadyUsed => {
                tracing::warn!(user_id = %owner.user.id, %session_id, "refresh token reused: the session is ended");
                Err(AuthError::new(
                    401,
                    "refresh_token_reused",
                    "The refresh token was used already: the session has ended",
                ))
            }
            // Told as a session that has ended is, to whoever holds its token: the audit log says why.
            Rotation::Ended(which) => Err(trail.refuse(which, no_session())),
            Rotation::NotFound => Err(not_found()),
        }
    }

    /// Who a route's caller is ([`Core::authenticate`]).
    pub async fn authenticate(&self, bearer: Option<&Secret<String>>) -> Result<Authenticated, AuthError> {
        self.core.authenticate(bearer).await
    }

    /// Whether a bearer is an admin's, and whose: the admin key, or the session of a user who holds
    /// the role `admin` now ([`Core::authorize_admin`]). What a host's own route asks before it reads
    /// as an admin.
    pub async fn authorize_admin(&self, origin: Origin, bearer: Option<&Secret<String>>) -> Result<Admin, AuthError> {
        self.core.authorize_admin(origin, bearer).await
    }

    /// The same, before a host's own route changes something as an admin: a user signed in must
    /// have proved itself again ([`Core::authorize_admin_change`]).
    pub async fn authorize_admin_change(
        &self,
        origin: Origin,
        bearer: Option<&Secret<String>>,
    ) -> Result<Admin, AuthError> {
        self.core.authorize_admin_change(origin, bearer).await
    }

    /// `POST /session/revoke`: RFC 7009's revocation, the way to sign out. A refresh token or an access
    /// token ends its session, and with it the session's refresh tokens and, for the bearer check, its
    /// access tokens (section 2.1). Whoever holds a token may revoke it: the clients are public, with
    /// no credentials to check. Anything else ends nothing and is answered the same (section 2.2).
    #[tracing::instrument(skip_all)]
    pub async fn revoke(&self, origin: Origin, token: &Secret<String>) -> Result<(), AuthError> {
        let core = &self.core;
        // The type is told by the token itself, so a hint is not needed (section 2.1 lets it be ignored).
        let (kind, owner) = match core.access_token_session(token) {
            Some(owner) => ("access_token", Some(owner)),
            None => {
                // Any other text is looked for by its hash: one not of our making is a token nobody has.
                let found = core.store.refresh_token_owner(&sha256_hex(token)).await;
                let found = found.map_err(store_failed("Database error finding refresh token"))?;
                ("refresh_token", found.map(|owner| (owner.user.id, owner.session_id)))
            }
        };
        let Some((user_id, session_id)) = owner else {
            return Ok(());
        };
        let ended = core.store.sign_out(user_id, session_id, SignOutScope::Local).await;
        if ended.map_err(store_failed("Error signing out user"))? > 0 {
            let trail = Trail::of(user_id)
                .with("session_id", session_id.to_string())
                .with("revoked", kind);
            core.record(origin, "signed_out", trail).await;
            core.tell_ended();
        }
        Ok(())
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
        let signed_out = async {
            core.require_fresh_proof(caller)?;
            let signed_out = core.store.sign_out(caller.user.id, caller.session_id, scope).await;
            signed_out.map_err(store_failed("Error signing out user"))
        }
        .await;
        core.outcome(origin, "signed_out", "sign_out_refused", trail, &signed_out)
            .await;
        core.tell_ended();
        signed_out.map(|_| ())
    }

    /// `GET /session`: the caller's sessions, the newest made first, each with when it was made and
    /// last renewed and how it was authenticated, and which is the caller's. One past a limit of its
    /// age has ended, and is not among them. OWASP ASVS 5.0, 7.5.2: "users are able to view and
    /// (having authenticated again with at least one factor) terminate any or all currently active
    /// sessions".
    pub async fn sessions(&self, caller: &Authenticated) -> Result<Value, AuthError> {
        self.sessions_of(caller.user.id, caller.session_id).await
    }

    /// A user's sessions as `GET /session` answers them, `current` the one the caller is in.
    async fn sessions_of(&self, user: Uuid, current: Uuid) -> Result<Value, AuthError> {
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
            json!({
                "id": kept.id,
                "created_at": format_time(&kept.created_at),
                "refreshed_at": kept.refreshed_at.as_ref().map(format_time),
                "auth_time": kept.steps.iter().map(|step| step.at).max(),
                "amr": amr,
                "current": kept.id == current,
            })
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
            let ended = core.store.sign_out(caller.user.id, id, SignOutScope::Local).await;
            match ended.map_err(store_failed("Error signing out user"))? {
                0 => Err(no_session()),
                _ => Ok(id),
            }
        }
        .await;
        let trail = match &ended {
            Ok(id) => trail.with("session_id", id.to_string()),
            Err(_) => trail,
        };
        core.outcome(origin, "signed_out", "sign_out_refused", trail, &ended)
            .await;
        core.tell_ended();
        ended.map(|_| ())
    }

    // --- a user's own calls ------------------------------------------------------------------------

    /// `PATCH /me`: saves user metadata over the keys held. Nothing else of a user is the client's to change.
    #[tracing::instrument(skip_all, fields(user_id = %caller.user.id))]
    pub async fn update_me(
        &self,
        origin: Origin,
        caller: &Authenticated,
        request: UpdateMeRequest,
    ) -> Result<User, AuthError> {
        let set = |value: &Option<String>| value.as_deref().is_some_and(|value| !value.is_empty());
        if set(&request.email) || set(&request.phone) || request.password.is_some() {
            return Err(AuthError::validation("Only user_metadata can be changed"));
        }
        let Some(data) = request.user_metadata else {
            return Ok(caller.user.clone());
        };
        // The names of the keys, never their values: a name is the user's own business.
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
            .done()
            .ok_or_else(|| AuthError::new(401, "user_not_found", "The token's user no longer exists"))?;
        let trail = Trail::of(user.id).with("keys", keys);
        self.core.record(origin, "user_metadata_changed", trail).await;
        Ok(user)
    }

    // --- a user's ways in ---------------------------------------------------------------------------

    /// `GET /me/identities`, `GET /admin/users/{id}/identities`: a user's ways in, oldest first.
    pub async fn identities(&self, user_id: Uuid) -> Result<Value, AuthError> {
        let all = self.core.store.identities(user_id).await;
        Ok(json!({ "identities": all.map_err(store_failed("Database error finding ways in"))? }))
    }

    /// `DELETE /me/identities/{id}`: one of the caller's ways in removed, after a fresh proof
    /// ([`Core::require_fresh_proof`]), never its last.
    #[tracing::instrument(skip_all, fields(user_id = %caller.user.id))]
    pub async fn remove_my_identity(&self, origin: Origin, caller: &Authenticated, id: &str) -> Result<(), AuthError> {
        if let Err(stale) = self.core.require_fresh_proof(caller) {
            let trail = Trail::of(caller.user.id).with("by", "user");
            let refused = Err(stale);
            let core = &self.core;
            core.outcome(origin, "identity_removed", "identity_remove_refused", trail, &refused)
                .await;
            return refused;
        }
        let trail = Trail::of(caller.user.id).with("by", "user");
        self.core.remove_identity(origin, caller.user.id, id, trail).await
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
        for method in self.methods.iter().map(AsRef::as_ref).chain(second) {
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

    /// `GET /settings`: the ways to sign in that are on, each with its terms, and whether an address
    /// with no user may sign up.
    pub fn settings(&self) -> Value {
        let methods: Json = self
            .methods
            .iter()
            .map(|method| (method.name().to_owned(), method.settings(&self.core.config)))
            .filter(|(_, terms)| !terms.is_null())
            .collect();
        let mut settings = json!({ "methods": methods, "sign_up": self.core.config.sign_up });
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

    // --- the admin's calls ----------------------------------------------------------------------------

    /// The ban a request asks for, if any: `banned: true`, for a time or with no end; `banned: false`,
    /// lifted. A length without `banned: true` is refused, not guessed at.
    fn ban(&self, request: &AdminUserRequest) -> Result<Option<Ban>, AuthError> {
        let duration = request.ban_duration.as_deref().filter(|duration| !duration.is_empty());
        match (request.banned, duration) {
            (None, None) => Ok(None),
            (Some(false), None) => Ok(Some(Ban::None)),
            (Some(true), None) => Ok(Some(Ban::NoEnd)),
            (Some(true), Some(duration)) => match parse_duration(duration) {
                Some(length) if length.is_zero() => Ok(Some(Ban::NoEnd)),
                // Checked: a length past the calendar's end is refused, not a panic.
                Some(length) => match self.core.clock.now().checked_add_signed(length) {
                    Some(until) => Ok(Some(Ban::Until(until))),
                    None => Err(AuthError::validation(format!("ban_duration {duration:?} is too long"))),
                },
                None => Err(AuthError::validation(format!(
                    "ban_duration {duration:?} is not a duration such as 1h30m"
                ))),
            },
            (_, Some(_)) => Err(AuthError::validation("ban_duration is given with banned: true only")),
        }
    }

    /// `POST /admin/users`: a user for an address, confirmed if the admin says so, with the roles
    /// the admin gives it.
    #[tracing::instrument(skip_all)]
    pub async fn admin_create_user(
        &self,
        origin: Origin,
        by: &Admin,
        request: AdminUserRequest,
    ) -> Result<User, AuthError> {
        let ban = self.ban(&request)?.unwrap_or_default();
        let new = NewUser {
            roles: input::roles(request.roles.unwrap_or_default())?,
            id: Uuid::new_v4(),
            email: input::email(&text(request.email))?,
            confirmed: request.confirmed.unwrap_or(false),
            user_metadata: request.user_metadata.unwrap_or_default(),
            app_metadata: request.app_metadata.unwrap_or_default(),
            ban,
            signed_up: false,
        };
        let created = self.core.store.create_user(new, self.core.clock.now()).await;
        let user = created
            .map_err(store_failed("Database error creating new user"))?
            .ok_or_else(|| AuthError::new(409, "email_taken", "A user has this address already"))?;
        tracing::info!(user_id = %user.id, "user created");
        let mut trail = by.trail(user.id);
        if !user.roles.is_empty() {
            trail.set("roles", user.roles.clone());
        }
        self.core.record(origin, "user_created", trail).await;
        Ok(user)
    }

    fn user_id(id: &str) -> Result<Uuid, AuthError> {
        id.parse()
            .map_err(|_| AuthError::not_found("invalid_request", "A user's id is a UUID"))
    }

    fn no_user() -> AuthError {
        AuthError::not_found("user_not_found", "No such user")
    }

    /// `GET /admin/users/{id}`.
    pub async fn admin_get_user(&self, id: &str) -> Result<User, AuthError> {
        let found = self.core.store.user_by_id(Self::user_id(id)?).await;
        found
            .map_err(store_failed("Database error loading user"))?
            .ok_or_else(Self::no_user)
    }

    /// `PATCH /admin/users/{id}`: metadata saved over the keys held, a ban set or lifted, an address
    /// confirmed, the roles replaced. A user signed in as an admin never removes the last admin, by
    /// taking its role or banning it, itself or another (`last_admin`): the store decides, in the step
    /// that would make the change. The admin key may.
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_update_user(
        &self,
        origin: Origin,
        by: &Admin,
        id: &str,
        request: AdminUserRequest,
    ) -> Result<User, AuthError> {
        let id = Self::user_id(id)?;
        if request.email.as_deref().is_some_and(|email| !email.is_empty()) {
            return Err(AuthError::validation("A user's email cannot be changed"));
        }
        let change = UserChange {
            ban: self.ban(&request)?,
            user_metadata: request.user_metadata,
            app_metadata: request.app_metadata,
            confirm: request.confirmed.unwrap_or(false),
            roles: request.roles.map(input::roles).transpose()?,
            keep_an_admin: by.is_user(),
        };
        // What was changed, by name: never the values, but for the roles.
        let changed: Vec<Value> = [
            ("user_metadata", change.user_metadata.is_some()),
            ("app_metadata", change.app_metadata.is_some()),
            ("confirmed", change.confirm),
            ("banned", matches!(change.ban, Some(Ban::NoEnd | Ban::Until(_)))),
            ("ban_lifted", change.ban == Some(Ban::None)),
            ("roles", change.roles.is_some()),
        ]
        .into_iter()
        .filter(|(_, changed)| *changed)
        .map(|(name, _)| name.into())
        .collect();
        let (change_ban, roles) = (change.ban, change.roles.clone());
        let updated = self.core.store.update_user(id, change, self.core.clock.now()).await;
        let user = match updated.map_err(store_failed("Error updating user"))? {
            Changed::Done(user) => user,
            Changed::NotFound => return Err(Self::no_user()),
            Changed::LastAdmin => return Err(self.kept_last_admin(origin, by, id, "user_change_refused").await),
        };
        let mut trail = by.trail(id).with("changed", changed);
        if let Some(roles) = roles {
            trail.set("roles", roles);
        }
        // Which kind of ban it is.
        match change_ban {
            Some(Ban::NoEnd) => trail.set("ban", "no_end"),
            Some(Ban::Until(_)) => trail.set("ban", "timed"),
            _ => {}
        }
        self.core.record(origin, "user_changed", trail).await;
        // A ban ended the user's sessions.
        self.core.tell_ended();
        Ok(user)
    }

    /// The refusal of a change that would leave no admin, and its audit entry.
    async fn kept_last_admin(&self, origin: Origin, by: &Admin, id: Uuid, action: &'static str) -> AuthError {
        let mut trail = by.trail(id);
        let refusal = trail.refuse("last_admin", last_admin());
        self.core.record(origin, action, trail).await;
        refusal
    }

    /// `DELETE /admin/users/{id}`: the user and everything of it, unless the database holds on to it;
    /// by a user signed in as an admin, never the last admin (`last_admin`).
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_delete_user(&self, origin: Origin, by: &Admin, id: &str) -> Result<(), AuthError> {
        let id = Self::user_id(id)?;
        let deleted = self.core.store.delete_user(id, by.is_user(), self.core.clock.now());
        match deleted.await.map_err(store_failed("Database error deleting user"))? {
            Changed::Done(()) => {}
            Changed::NotFound => return Err(Self::no_user()),
            Changed::LastAdmin => return Err(self.kept_last_admin(origin, by, id, "user_delete_refused").await),
        }
        self.core.record(origin, "user_deleted", by.trail(id)).await;
        self.core.tell_ended();
        Ok(())
    }

    /// `DELETE /admin/users/{id}/sessions`: every session of the user ended, with their refresh
    /// tokens: how many. OWASP ASVS 5.0, 7.4.5: "application administrators are able to terminate
    /// active sessions for an individual user or for all users".
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_end_sessions(&self, origin: Origin, by: &Admin, id: &str) -> Result<Value, AuthError> {
        let user = self.admin_get_user(id).await?;
        let ended = self
            .core
            .store
            .sign_out(user.id, Uuid::nil(), SignOutScope::Global)
            .await;
        let ended = ended.map_err(store_failed("Error signing out user"))?;
        let trail = by.trail(user.id).with("scope", "all").with("sessions_ended", ended);
        self.core.record(origin, "signed_out", trail).await;
        self.core.tell_ended();
        Ok(json!({ "sessions_ended": ended }))
    }

    /// `GET /admin/users/{id}/sessions`: the user's sessions, as `GET /session` answers them; `current`
    /// marks the admin's own, when it lists its own.
    pub async fn admin_sessions(&self, by: &Admin, id: &str) -> Result<Value, AuthError> {
        let user = self.admin_get_user(id).await?;
        let current = match by {
            Admin::Key => Uuid::nil(),
            Admin::User(caller) => caller.session_id,
        };
        self.sessions_of(user.id, current).await
    }

    /// `DELETE /admin/users/{id}/sessions/{session}`: one session of the user ended, in the step
    /// `DELETE /session/{id}` takes, so a stolen laptop's ends and the phone's does not (OWASP ASVS
    /// 5.0, 7.4.5). Another user's session is no session at all.
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_end_session(
        &self,
        origin: Origin,
        by: &Admin,
        id: &str,
        session: &str,
    ) -> Result<(), AuthError> {
        let user = self.admin_get_user(id).await?;
        let core = &self.core;
        let no_session = || AuthError::not_found("session_not_found", "No such session");
        let ended = async {
            let session: Uuid = session.parse().map_err(|_| no_session())?;
            let ended = core.store.sign_out(user.id, session, SignOutScope::Local).await;
            match ended.map_err(store_failed("Error signing out user"))? {
                0 => Err(no_session()),
                _ => Ok(session),
            }
        }
        .await;
        let trail = match &ended {
            Ok(session) => by.trail(user.id).with("session_id", session.to_string()),
            Err(_) => by.trail(user.id),
        };
        core.outcome(origin, "signed_out", "sign_out_refused", trail, &ended)
            .await;
        core.tell_ended();
        ended.map(|_| ())
    }

    /// `DELETE /admin/sessions`: every session of every user ended (OWASP ASVS 5.0, 7.4.5): those made
    /// by now, a user at a time, each under the user's lock as any sign-out is, so none is skipped
    /// for being renewed just then, and no request waits long or fails for it.
    #[tracing::instrument(skip_all)]
    pub async fn admin_end_all_sessions(&self, origin: Origin, by: &Admin) -> Result<Value, AuthError> {
        let (store, now) = (&self.core.store, self.core.clock.now());
        let failed = "Error signing out users";
        let (mut users, mut ended) = (0_u64, 0_u64);
        loop {
            // A user listed has all its sessions ended, so is not listed again: the list runs out.
            let batch = store.signed_in_users(now, expiry::BATCH).await;
            let batch = batch.map_err(store_failed(failed))?;
            for user in &batch {
                let signed_out = store.sign_out(*user, Uuid::nil(), SignOutScope::Global).await;
                ended += signed_out.map_err(store_failed(failed))?;
            }
            users += batch.len() as u64;
            if batch.len() < expiry::BATCH as usize {
                break;
            }
        }
        let trail = by
            .mark(Trail::default())
            .with("users", users)
            .with("sessions_ended", ended);
        self.core.record(origin, "all_signed_out", trail).await;
        self.core.tell_ended();
        Ok(json!({ "sessions_ended": ended }))
    }

    /// `GET /admin/users/{id}/identities`.
    pub async fn admin_identities(&self, id: &str) -> Result<Value, AuthError> {
        let user = self.admin_get_user(id).await?;
        self.identities(user.id).await
    }

    /// `DELETE /admin/users/{id}/identities/{identity}`: a way in of a user's removed, never its last.
    /// The admin's proof is the route's to ask ([`Core::authorize_admin_change`]); the audit log says
    /// who.
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_remove_identity(
        &self,
        origin: Origin,
        by: &Admin,
        id: &str,
        identity: &str,
    ) -> Result<(), AuthError> {
        let user = Self::user_id(id)?;
        self.core.remove_identity(origin, user, identity, by.trail(user)).await
    }

    /// `GET /admin/users`: a page of users whose address holds `email`, any case, newest first and by
    /// id among those made at once, from where `after` (a page's `next`) says: `{"users", "total"}`,
    /// how many hold `email` in all, and `next` unless this page is the last.
    pub async fn admin_list_users(
        &self,
        email: Option<&str>,
        after: Option<&str>,
        per_page: Option<&str>,
    ) -> Result<Value, AuthError> {
        let per_page = match per_page.filter(|value| !value.is_empty()) {
            None => 50,
            Some(value) => value
                .parse::<u64>()
                .map_err(|_| AuthError::validation(format!("per_page {value:?} is not a number")))?
                .clamp(1, 1000),
        };
        let after = after.filter(|after| !after.is_empty()).map(cursor).transpose()?;
        // Stored lower-cased (`input::email`): so the filter is.
        let email = email.unwrap_or_default().to_lowercase();
        // One more than the page: whether there is a next page is known without asking for it.
        let listed = self.core.store.list_users(&email, after, per_page + 1).await;
        let (mut users, total) = listed.map_err(store_failed("Database error finding users"))?;
        let mut answer = json!({ "total": total });
        if users.len() as u64 > per_page {
            users.truncate(per_page as usize);
            if let Some(last) = users.last() {
                answer["next"] = format!("{}.{}", last.created_at.timestamp_micros(), last.id.simple()).into();
            }
        }
        let now = self.core.clock.now();
        answer["users"] = users.iter().map(|user| user.to_json(now)).collect();
        Ok(answer)
    }
}

/// Where a page of users starts, as a page's `next` writes it: the last user's creation, in
/// microseconds since the epoch, and its id.
fn cursor(text: &str) -> Result<UserAfter, AuthError> {
    let after = text.split_once('.').and_then(|(micros, id)| {
        Some(UserAfter {
            created_at: DateTime::from_timestamp_micros(micros.parse().ok()?)?,
            id: id.parse().ok()?,
        })
    });
    after.ok_or_else(|| AuthError::validation(format!("after {text:?} is not a page's next")))
}

#[cfg(test)]
#[path = "tests/service.rs"]
mod tests;
