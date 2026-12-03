//! The ways to sign in. Each is one unit a host builds and hands to the service
//! ([`crate::AuthService::builder`]): its name, its settings, its store trait, its e-mail, its routes, and
//! its proof, which it checks and gives the core to make the session with ([`Core::sign_in`]), the
//! one way a session is made. A host names only the methods it wants; the others have no route.
//!
//! - [`email_code`]: a code e-mailed and typed.
//! - [`magic_link`]: a link e-mailed and opened, its code traded for a session with PKCE.
//!
//! A new way (a passkey, OAuth, an API key) is a module beside these, implementing [`SignInMethod`]
//! and [`Proof`]; a second factor would be a step of [`Core::sign_in`]. Its ways in are identities of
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
//!    to [`crate::core::ports::Background`].
//! 2. Where an answer can't come first because it is the result of checking a proof, every refusal of
//!    a method is the same to the byte, and the same steps are taken whatever the cause: the same store
//!    calls, the same comparisons.
//! 3. What is learned after a proof (that a user is banned, that it has a second step) is told only to
//!    whoever made the proof.
//!
//! `tests/leaks.rs` holds every route the server registers to them: each is sent the same request with
//! the address in each situation (no user, a user, unconfirmed, banned, out of tries, inside its
//! interval, the hour's allowance spent, the mailer failing), and must answer the same to the byte after
//! the same store calls, none before a rule 1 answer. A method declares a probe of each of its routes,
//! and the rule it is held to, in its part of the harness (`tests/common/leaks.rs`); a route without
//! one fails it.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde_json::Value;

use crate::core::audit::{Trail, Who};
use crate::core::config::AuthConfig;
use crate::core::error::{AuthError, StoreError};
use crate::core::model::{EMAIL, User};
use crate::core::service::Core;
use crate::store::{EmailClaim, NewSession};

pub mod email_code;
pub mod magic_link;

/// A way to sign in, as the service holds it.
#[async_trait]
pub trait SignInMethod: Send + Sync {
    /// Its name: the `method` of its audit entries and of a session's steps, its key in `GET /settings`.
    fn name(&self) -> &'static str;
    /// What a token's `amr` says of it: a value of the IANA registry RFC 8176 section 6.1 made, since
    /// OpenID Connect Core section 2 says the values "SHOULD be from those registered".
    fn amr(&self) -> &'static str;
    /// What `GET /settings` says of it: its terms, the same for everyone.
    fn settings(&self, config: &AuthConfig) -> Value;
    /// Deletes what it keeps that has run out by `now`, once kept `kept` more, in its own tables and a
    /// batch at a time ([`crate::core::expiry::in_batches`]): how many rows. A method that keeps nothing
    /// deletes nothing.
    async fn delete_expired(&self, _now: DateTime<Utc>, _kept: Duration) -> Result<u64, StoreError> {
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
    /// Uses it up and makes the session, in one step of the method's store: None when another request
    /// used it up first.
    async fn redeem(&self, session: NewSession, now: DateTime<Utc>) -> Result<Option<User>, StoreError>;
    /// How the method refuses a proof that is used up: the same as any other refusal of it.
    fn used_up(&self) -> AuthError;
    /// Why [`Proof::redeem`] answered None, for the audit log only.
    fn not_used(&self) -> NotUsed {
        NotUsed::Gone
    }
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

/// Who an e-mail asked for goes to.
pub(crate) struct Recipient {
    pub user: User,
    pub now: DateTime<Utc>,
}

/// What every way to sign in by e-mail does before it sends one: finds the user (sign-up is closed),
/// and holds the address to its interval and all addresses to the hour's allowance. None when nothing
/// is sent, with the reason on the trail: whoever asked is never told which.
pub(crate) async fn recipient(
    core: &Core,
    email: &str,
    confirmation: bool,
    trail: &mut Trail,
) -> Result<Option<Recipient>, AuthError> {
    let now = core.clock.now();
    // By the address as a way in: a user who removed it is signed in by it no more.
    let found = core
        .store
        .user_by_identity(EMAIL, email)
        .await
        .map_err(|error| AuthError::from_store(error, "Database error finding user"))?;
    trail.who = match &found {
        Some(user) => Who::User(user.id),
        None => Who::Address(email.to_owned()),
    };
    let user = match found {
        // A confirmation is resent only to a user still waiting for one.
        Some(user) if confirmation && !user.is_confirmed() => user,
        _ if confirmation => return trail.refuse("nothing_to_confirm", Ok(None)),
        Some(user) if user.is_confirmed() => user,
        // Sign-up is closed: no user is made for an address without one, or with one never confirmed.
        Some(_) => return trail.refuse("not_confirmed", Ok(None)),
        None => return trail.refuse("no_user", Ok(None)),
    };
    // One e-mail to an address in the interval, whichever method sent the last, then the hour's
    // allowance for all addresses. Claimed before what is sent is saved: if sending fails, the address
    // still waits out its interval.
    let allowed = || core.email_limiter.allow(now);
    let claim = core
        .store
        .claim_email(user.id, now, core.config.email_interval, &allowed)
        .await
        .map_err(|error| AuthError::from_store(error, "Database error stamping the e-mail"))?;
    match claim {
        EmailClaim::Claimed => Ok(Some(Recipient { user, now })),
        EmailClaim::TooSoon => trail.refuse("too_soon", Ok(None)),
        EmailClaim::OverAllowance => {
            tracing::warn!("the hourly e-mail limit is reached");
            trail.refuse("hourly_limit", Ok(None))
        }
    }
}

/// Checks a template's variables against those its method's e-mail has: a template made for another
/// e-mail is refused when the method is made.
pub(crate) fn fits(template: &crate::core::template::EmailTemplate, variables: &[&str]) -> Result<(), String> {
    match template.variables().find(|used| !variables.contains(used)) {
        Some(other) => Err(format!(
            "the e-mail template uses {{{{ {other} }}}}, which this e-mail does not have"
        )),
        None => Ok(()),
    }
}
