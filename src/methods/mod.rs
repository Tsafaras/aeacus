//! The ways to sign in. Each is one unit a host builds and hands to the service
//! ([`crate::AuthService::builder`]): its name, its settings, its store trait, its e-mail, its routes, and
//! its proof, which it checks and gives the core to make the session with ([`Core::sign_in`]), the
//! one way a session is made. A host names only the methods it wants; the others have no route.
//!
//! - [`email_code`]: a code e-mailed and typed.
//! - [`magic_link`]: a link e-mailed and opened, its code traded for a session with PKCE.
//! - `passkeys` (the `passkeys` feature): a passkey, WebAuthn's, two factors by itself.
//! - `oidc` (the `oidc` feature): an account at a provider, OpenID Connect or GitHub's OAuth 2.0.
//! - `totp` (the `totp` feature): a second step, codes from an authenticator app.
//! - `clients` (the `clients` feature): a user's clients, scripts and services that act for it, each
//!   proving itself with a key of its own or a token of an issuer the host trusts, for an access token
//!   and no session ([`Core::sign_in_client`]).
//!
//! A new way is a module beside these, implementing [`SignInMethod`]
//! and [`Proof`]. A second step ([`SecondStep`]) is asked by [`Core::sign_in`] after any first one, and
//! is never a way in by itself. A method's ways in are identities of
//! the kind of its name ([`crate::store::Identities`]), added through [`Core::add_identity`]; one that
//! vouches for an address (a provider) signs in through [`Core::sign_in_vouched`], which holds the rules
//! of linking.
//!
//! # What no method tells
//!
//! Nobody who has not proved who they are learns whether an address has a user. Every route of every
//! method holds to these rules:
//!
//! 1. Before someone has proved who they are, an answer (status, headers, body) depends only on the
//!    shape of the request and on the settings. It is made before the store is asked; what remains goes
//!    to [`crate::core::ports::Background`]. A challenge given to anyone (a passkey's, a provider's
//!    flow) is the one answer that waits on the store, to keep the challenge: the same for everyone but
//!    its random values, and about no user.
//! 2. Where an answer can't come first because it is the result of checking a proof, every refusal of
//!    a method is the same to the byte, and the same steps are taken whatever the cause: the same store
//!    calls, the same comparisons.
//! 3. What is learned after a proof (that a user is banned, that it has a second step) is told only to
//!    whoever made the proof.
//!
//! `tests/each/leaks.rs` holds every route the server registers to them: each is sent the same request with
//! the address in each situation (no user, a user, unconfirmed, banned, out of tries, inside its
//! interval, the hour's allowance spent, the mailer failing), with each kind of sign-up, and must answer
//! the same to the byte after the same store calls, none before a rule 1 answer. A method declares a probe of each of its routes,
//! and the rule it is held to, in its part of the harness (`tests/common/leaks.rs`); a route without
//! one fails it.

use std::time::Duration;

use async_trait::async_trait;
use jiff::Timestamp;
use serde_json::Value;

use crate::core::audit::{Origin, Trail, Who};
use crate::core::config::{AuthConfig, SignUp};
use crate::core::error::{AuthError, StoreError};
use crate::core::model::{Ban, EMAIL, Factor, Json, Ticket, User};
use crate::core::secret::Secret;
use crate::core::service::{Authenticated, Core};
use crate::store::{EmailClaim, Grant, NewUser};
use uuid::Uuid;

#[cfg(feature = "clients")]
pub mod clients;
pub mod email_code;
#[cfg(any(feature = "oidc", feature = "clients"))]
pub(crate) mod fetch;
#[cfg(any(feature = "oidc", feature = "clients"))]
pub(crate) mod issuers;
#[cfg(any(feature = "oidc", feature = "clients"))]
pub(crate) mod jwk;
pub mod magic_link;
#[cfg(feature = "oidc")]
pub mod oidc;
#[cfg(feature = "passkeys")]
pub mod passkeys;
#[cfg(feature = "totp")]
pub mod totp;

/// A way to sign in, as the service holds it.
#[async_trait]
pub trait SignInMethod: Send + Sync {
    /// Its name: the `method` of its audit entries and of a session's steps, its key in `GET /settings`.
    fn name(&self) -> &'static str;
    /// What a token's `amr` says of it: a value of the IANA registry RFC 8176 section 6.1 made, since
    /// OpenID Connect Core section 2 says the values "SHOULD be from those registered".
    fn amr(&self) -> &'static str;
    /// What `GET /settings` says of it: its terms, the same for everyone. Null leaves it out, for a
    /// method users can't use themselves.
    fn settings(&self, config: &AuthConfig) -> Value;
    /// The name of the provider that a way in of its kind is an account at, by the way in's `subject`: None
    /// for a method without providers, and for a provider the host no longer names.
    fn provider_of(&self, _subject: &str) -> Option<&str> {
        None
    }
    /// What people call it, for the e-mails that tell a user of a way in changed or of a sign-in attempt: by
    /// the way in's `subject` where its ways in are called differently (an account, by its provider), which
    /// is empty where none is known. Its name, unless the method has a better one.
    fn title_of(&self, _subject: &str) -> &str {
        self.name()
    }
    /// Deletes what it keeps that has run out by `now`, once kept `kept` more, in its own tables and a
    /// batch at a time ([`crate::core::expiry::in_batches`]): how many rows. A method that keeps nothing
    /// deletes nothing.
    async fn delete_expired(&self, _now: Timestamp, _kept: Duration) -> Result<u64, StoreError> {
        Ok(0)
    }
    /// Its routes, each a path and what answers there, relative to wherever the host puts the API.
    #[cfg(feature = "axum")]
    fn routes(
        self: std::sync::Arc<Self>,
        core: std::sync::Arc<Core>,
    ) -> Vec<(&'static str, axum::routing::MethodRouter)>;
}

/// A proof its method has checked and not yet used up: what the method gives [`Core::sign_in`].
#[async_trait]
pub trait Proof: Send + Sync {
    /// Whose it is.
    fn user(&self) -> &User;
    /// Whether using it up confirms the user's address.
    fn confirms(&self) -> bool {
        false
    }
    /// What it counts for: a way in, unless the method says otherwise. One that is two factors by itself
    /// ([`Factor::Both`]) is asked no second step.
    fn factor(&self) -> Factor {
        Factor::First
    }
    /// For a second step ([`Factor::Second`]) traded with a ticket: the ticket, which holds the first
    /// step. Without one, a second step is taken only from a user signed in.
    fn follows(&self) -> Option<&Ticket> {
        None
    }
    /// How many tries failed before this one, where the method's store counts them (an e-mailed
    /// code): a user whose proof follows any is told ([`Core::notify_attempt`]). A second step says
    /// none: its first wrong try was told already.
    fn failed_tries(&self) -> u32 {
        0
    }
    /// Uses it up and makes what the core grants (a session, a ticket for the second step, a step of
    /// a session that exists), in one step of the method's store: None when another request used it up
    /// first, or nothing could be made.
    async fn redeem(&self, grant: Grant, now: Timestamp) -> Result<Option<User>, StoreError>;
    /// How the method refuses a proof that is used up: the same as any other refusal of it.
    fn used_up(&self) -> AuthError;
    /// Why [`Proof::redeem`] answered None, for the audit log only.
    fn not_used(&self) -> NotUsed {
        NotUsed::Gone
    }
}

/// A second step: asked after any first one of a user who has it, never a way in by itself. A unit as a
/// way in is (its name, its routes, its settings, its store), which the host names once
/// ([`crate::core::service::AuthServiceBuilder::second_step`]). Its proof is [`Factor::Second`], and
/// goes to [`Core::sign_in`] as any proof does: with the ticket the first step left, or from a user
/// signed in.
#[async_trait]
pub trait SecondStep: SignInMethod {
    /// Whether a user who has just passed a first step is asked for this one. Told only to whoever
    /// passed the first.
    async fn asked_of(&self, user: &User) -> Result<Asked, StoreError>;
}

/// Whether a second step is asked of a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// The user has none, and need not: the first step is enough.
    No,
    /// The user has one.
    Yes,
    /// The user has none and must: the ticket is for turning it on.
    Enroll,
}

/// Why a store's step that uses a proof up made nothing. The client is refused the same either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotUsed {
    /// It is gone: used up by another request first, or its user deleted.
    Gone,
    /// The user no longer has the way in it proves: removed after the proof was e-mailed. OWASP ASVS 5.0
    /// requirement 6.5.6: a factor "can be revoked", so a removed one stops working at once.
    WayInRemoved,
}

impl NotUsed {
    /// The `reason` of its audit entry.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Gone => "unknown_or_used",
            Self::WayInRemoved => "way_in_removed",
        }
    }
}

/// The reason of a session ended, and of the refusal, when a code that made one is used again: RFC 6749
/// section 4.1.2, "SHOULD revoke (when possible) all tokens previously issued based on that authorization
/// code".
pub const CODE_REUSED: &str = "code_reused";

/// Who an e-mail asked for goes to.
pub(crate) struct Recipient {
    pub user: User,
    pub now: Timestamp,
    /// Asked for by the user signed in, to prove itself again: the session that asked, the only one
    /// the proof is taken with. Sent without the address's interval, which it neither claims nor stamps.
    pub again: Option<Uuid>,
}

/// The user a bearer signs in; None for one invalid, expired, of a session ended or a user banned. A store
/// that failed has not said so of it, and is told as the failure it is.
async fn signed_in(core: &Core, bearer: &Secret<String>) -> Result<Option<Authenticated>, AuthError> {
    match core.authenticate(Some(bearer)).await {
        Err(refused) if !refused.is_failure() => Ok(None),
        asked => asked.map(Some),
    }
}

/// The session of a valid bearer: the only one a proof asked for to prove the user again is taken with.
/// None for a bearer missing, or that signs nobody in.
pub(crate) async fn session_of(core: &Core, bearer: Option<&Secret<String>>) -> Result<Option<Uuid>, AuthError> {
    let Some(bearer) = bearer else { return Ok(None) };
    Ok(signed_in(core, bearer).await?.map(|caller| caller.session_id))
}

/// The caller of a request for an e-mail, when it is signed in and asks for one to its own address as
/// a way in, to prove itself again: the user of a valid bearer, and its session. None for any other
/// request, which is anyone's: a bearer that signs nobody in, or another address.
pub(crate) async fn caller(
    core: &Core,
    bearer: &Secret<String>,
    email: &str,
) -> Result<Option<(User, Uuid)>, AuthError> {
    let Some(caller) = signed_in(core, bearer).await? else {
        return Ok(None);
    };
    // Another address is not looked up: the answer to it is anyone's, made before the store is asked
    // about it.
    if caller.user.email != email {
        return Ok(None);
    }
    // By the address as a way in: a code to an address that is none would not prove the user.
    let found = core.store.user_by_identity(EMAIL, email).await;
    let found = found.map_err(|error| AuthError::from_store(error, "Database error loading user"))?;
    let own = found.filter(|found| found.id == caller.user.id);
    Ok(own.map(|found| (found, caller.session_id)))
}

/// An e-mail to the caller signed in, to prove itself again: no interval, which is for strangers'
/// requests, but the hour's allowance, which is the server's. Past it, a 429 that says how long to wait
/// (RFC 6585 section 4): the caller proved who it is, and is told of nobody else.
pub(crate) fn again(core: &Core, (user, session): (User, Uuid), trail: &mut Trail) -> Result<Recipient, AuthError> {
    let now = core.clock.now();
    match core.email_limiter.take(now) {
        Ok(()) => Ok(Recipient {
            user,
            now,
            again: Some(session),
        }),
        Err(wait) => {
            tracing::warn!("the hourly e-mail limit is reached");
            // Whole seconds, rounded up, and one at least: a client that waits that long finds room.
            let seconds = u64::try_from(wait.as_millis().div_ceil(1000)).map_or(1, |seconds| seconds.max(1));
            let refusal =
                AuthError::too_many_requests("too_many_emails", "Too many e-mails were sent: try later", seconds);
            Err(trail.refuse("hourly_limit", refusal))
        }
    }
}

/// What every way to sign in by e-mail does before it sends one: finds the user, or makes one where the
/// address may sign up, and holds the address to its interval and all addresses to the hour's allowance.
/// None when nothing is sent, with the reason on the trail: whoever asked is never told which.
pub(crate) async fn recipient(
    core: &Core,
    origin: Origin,
    email: &str,
    confirmation: bool,
    trail: &mut Trail,
) -> Result<Option<Recipient>, AuthError> {
    let find = || async {
        // By the address as a way in: a user who removed it is signed in by it no more.
        let found = core.store.user_by_identity(EMAIL, email).await;
        found.map_err(|error| AuthError::from_store(error, "Database error finding user"))
    };
    let mut found = find().await?;
    trail.who = Who::of(found.as_ref(), email);
    // Before the allowance, of which an address not invited takes nothing. A confirmation asked for an
    // address with no user signs nobody up: there is nothing to ask.
    if (found.is_some() || !confirmation) && core.uninvited(email, found.as_ref()).await? {
        return trail.refuse("not_invited", Ok(None));
    }
    let now = core.clock.now();
    let sign_up = core.config.sign_up != SignUp::Off && !confirmation;
    if found.is_none() && sign_up {
        // The hour's allowance first: a user is made only to be e-mailed, or anyone could fill the table.
        if !core.email_limiter.allow(now) {
            tracing::warn!("the hourly e-mail limit is reached");
            return trail.refuse("hourly_limit", Ok(None));
        }
        let made = sign_up_user(core, origin, email, now, trail).await;
        if !matches!(made, Ok(Some(_))) {
            // No user made, so no e-mail sent: of two requests at once, the one that finds the address
            // taken is answered as any user is, and takes the allowance again only if it sends one.
            core.email_limiter.give_back(now);
        }
        let made = made?;
        if let Some(user) = made {
            trail.who = Who::User(user.id);
            // Its interval, claimed with the allowance already taken: given back if a request at the same
            // moment, which found the user just made, claimed the interval first and sends the e-mail.
            let claimed = claimed(core, user, now, &|| true, trail).await;
            if !matches!(claimed, Ok(Some(_))) {
                core.email_limiter.give_back(now);
            }
            return claimed;
        }
        // Made by a request at the same moment: that one is answered as any user is.
        found = find().await?;
        trail.who = Who::of(found.as_ref(), email);
    }
    let user = match found {
        // A confirmation is resent only to a user still waiting for one.
        Some(user) if confirmation && !user.is_confirmed() => user,
        _ if confirmation => return trail.refuse("nothing_to_confirm", Ok(None)),
        // Unless sign-up is off, a user never confirmed asks again as it would sign up: its proof confirms it.
        Some(user) if user.is_confirmed() || sign_up => user,
        Some(_) => return trail.refuse("not_confirmed", Ok(None)),
        None => return trail.refuse("no_user", Ok(None)),
    };
    let allowed = || core.email_limiter.allow(now);
    claimed(core, user, now, &allowed, trail).await
}

/// A user made for an address by signing up, unconfirmed, with the address as its way in: None when
/// the address is taken, by a request at the same moment or by a user that removed it as a way in. Its
/// audit entry names the request's method, as its trail does.
async fn sign_up_user(
    core: &Core,
    origin: Origin,
    email: &str,
    now: Timestamp,
    trail: &Trail,
) -> Result<Option<User>, AuthError> {
    let new = NewUser {
        id: Uuid::new_v4(),
        email: email.to_owned(),
        confirmed: false,
        user_metadata: Json::new(),
        app_metadata: Json::new(),
        ban: Ban::None,
        signed_up: true,
    };
    let method = trail.details.get("method").cloned().unwrap_or_default();
    let entry = core.entry(origin, "signed_up", Trail::of(new.id).with("method", method));
    let made = core.store.create_user(new, now, entry).await;
    let made = made.map_err(|error| AuthError::from_store(error, "Database error signing up"))?;
    if let Some(user) = &made {
        tracing::info!(user_id = %user.id, "signed up");
    }
    Ok(made)
}

/// Claims the address's interval for an e-mail to the user, `allowed` saying whether the hour's
/// allowance has one.
async fn claimed(
    core: &Core,
    user: User,
    now: Timestamp,
    allowed: &(dyn Fn() -> bool + Sync),
    trail: &mut Trail,
) -> Result<Option<Recipient>, AuthError> {
    // One e-mail to an address in the interval, whichever method sent the last, then the hour's
    // allowance for all addresses. Claimed before what is sent is saved: if sending fails, the address
    // still waits out its interval.
    let claim = core
        .store
        .claim_email(user.id, now, core.config.email_interval, allowed)
        .await
        .map_err(|error| AuthError::from_store(error, "Database error stamping the e-mail"))?;
    match claim {
        EmailClaim::Claimed => Ok(Some(Recipient { user, now, again: None })),
        EmailClaim::TooSoon => trail.refuse("too_soon", Ok(None)),
        EmailClaim::OverAllowance => {
            tracing::warn!("the hourly e-mail limit is reached");
            trail.refuse("hourly_limit", Ok(None))
        }
    }
}

/// Checks a template's variables against those its e-mail has, and that it uses each of `needed` (a
/// method's proof): a template made for another e-mail, or one that sends nothing to sign in with, is
/// refused when the method is made.
pub(crate) fn fits(
    template: &crate::core::template::EmailTemplate,
    variables: &[&str],
    needed: &[&str],
) -> Result<(), String> {
    if let Some(other) = template.variables().find(|used| !variables.contains(used)) {
        return Err(format!(
            "the e-mail template uses {{{{ {other} }}}}, which this e-mail does not have"
        ));
    }
    match needed
        .iter()
        .find(|name| !template.variables().any(|used| used == **name))
    {
        Some(missing) => Err(format!("the e-mail template does not use {{{{ {missing} }}}}")),
        None => Ok(()),
    }
}
