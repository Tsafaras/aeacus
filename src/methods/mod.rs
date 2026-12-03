//! The ways to sign in. Each is one unit a host builds and hands to the service
//! ([`crate::AuthService::new`]): its name, its settings, its store trait, its e-mail, its routes, and
//! its proof, which it checks and gives the core to make the session with ([`Core::sign_in`]), the
//! one way a session is made. A host names only the methods it wants; the others have no route.
//!
//! - [`email_code`]: a code e-mailed and typed.
//! - [`magic_link`]: a link e-mailed and opened, its code traded for a session with PKCE.
//!
//! A new way (a passkey, OAuth, an API key) is a module beside these, implementing [`SignInMethod`]
//! and [`Proof`]; a second factor would be a step of [`Core::sign_in`].

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde_json::Value;

use crate::core::audit::{Trail, Who};
use crate::core::config::AuthConfig;
use crate::core::error::{AuthError, StoreError};
use crate::core::model::User;
use crate::core::service::Core;
use crate::store::{Expired, NewSession};

pub mod email_code;
pub mod magic_link;

/// A way to sign in, as the service holds it.
pub trait SignInMethod: Send + Sync {
    /// Its name: a session's `amr`, the `method` of its audit entries, its key in `GET /settings`.
    fn name(&self) -> &'static str;
    /// What `GET /settings` says of it: its terms, the same for everyone.
    fn settings(&self, config: &AuthConfig) -> Value;
    /// What it keeps that has run out, by the time given, once kept `kept` more ([`crate::core::expiry`]).
    fn expired(&self, _now: DateTime<Utc>, _kept: Duration) -> Vec<Expired> {
        Vec::new()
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
}

/// Which of a user's one-time tokens: a sign-in's, or an address confirmation's. A code is kept as one
/// too, so both e-mail methods use it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    Recovery,
    Confirmation,
}

/// Who an e-mail asked for goes to, and which of the user's one-time tokens it is about.
pub(crate) struct Recipient {
    pub user: User,
    pub kind: LinkKind,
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
    let found = core
        .store
        .user_by_email(email, &core.config.audience)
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
    let (kind, sent_at) = if confirmation {
        (LinkKind::Confirmation, user.confirmation_sent_at)
    } else {
        (LinkKind::Recovery, user.recovery_sent_at)
    };
    // One e-mail to an address in the interval, then the hour's allowance for all addresses.
    if sent_at.is_some_and(|sent| now < sent + core.config.email_interval) {
        return trail.refuse("too_soon", Ok(None));
    }
    if !core.email_limiter.allow(now) {
        tracing::warn!("the hourly e-mail limit is reached");
        return trail.refuse("hourly_limit", Ok(None));
    }
    Ok(Some(Recipient { user, kind, now }))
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
