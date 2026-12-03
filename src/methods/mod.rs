//! The ways to sign in, each a module behind [`SignInMethod`] with a store trait of its own for what
//! only it keeps: by an e-mailed link, or by an e-mailed code. The settings say which of the two a
//! login is e-mailed. A method checks its proof and uses it up; the session is the core's to make
//! (`Core::sign_in`).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::core::audit::{Trail, Who};
use crate::core::config::AuthConfig;
use crate::core::error::{AuthError, StoreError};
use crate::core::model::User;
use crate::core::ports::EmailKind;
use crate::core::secret::Secret;
use crate::core::service::Core;
use crate::store::NewSession;

pub mod email_code;
pub mod magic_link;

/// Which of a login's one-time tokens: a sign-in link's, or an address confirmation's. A code is kept
/// as one too, so both e-mail methods use it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    Recovery,
    Confirmation,
}

/// What a client asks a method to start with: an address, and for PKCE the challenge.
#[derive(Debug, Clone)]
pub struct StartRequest {
    pub email: String,
    pub code_challenge: Option<Secret<String>>,
    /// Where the link should land, already checked against the allow list.
    pub redirect_to: String,
    /// The verification type the link will carry: `magiclink`, or `signup` for a resent confirmation.
    pub verification_type: &'static str,
}

/// What a client comes back with.
#[derive(Debug, Clone)]
pub enum Proof {
    /// The token of a link.
    LinkToken {
        verification_type: String,
        token_hash: Secret<String>,
    },
    /// The code of an e-mail, typed, with the address it was sent to.
    Code {
        verification_type: String,
        email: String,
        code: Secret<String>,
    },
}

/// A proof that holds, not yet used up: whose it is, and the one-time token to use up with the session.
#[derive(Debug, Clone)]
pub struct Checked {
    pub user: User,
    pub kind: LinkKind,
    /// The login's one-time token as the store keeps it.
    pub token: Secret<String>,
    /// Using it up confirms the address too.
    pub confirms: bool,
}

#[async_trait]
pub trait SignInMethod: Send + Sync {
    /// Whether a sign-in asked for by e-mail is this method's to start.
    fn sends_email(&self) -> bool;
    /// What the settings say of the e-mail it sends: the answer to whoever asks for one, the same for
    /// every address.
    fn email_terms(&self, config: &AuthConfig) -> Value;
    /// Whether a proof is this method's to check.
    fn handles(&self, proof: &Proof) -> bool;
    /// Starts a sign-in: sends whatever the method sends, or nothing. The trail is told who asked and
    /// why nothing was sent; an error is a failure of the store's.
    async fn start(&self, core: &Core, request: StartRequest, trail: &mut Trail) -> Result<(), AuthError>;
    /// Checks a proof without using it up; [`SignInMethod::redeem`] does that as the session is made.
    async fn check(&self, core: &Core, proof: &Proof, trail: &mut Trail) -> Result<Checked, AuthError>;
    /// Uses a checked proof up and makes the session, in one step of the store: None when another
    /// request used it up first.
    async fn redeem(
        &self,
        checked: &Checked,
        session: NewSession,
        now: DateTime<Utc>,
    ) -> Result<Option<User>, StoreError>;
}

/// Who an e-mail asked for goes to, which of the login's one-time tokens it is about, and the name its
/// session's authentication will have.
pub(crate) struct Recipient {
    pub user: User,
    pub kind: LinkKind,
    pub email_kind: EmailKind,
    pub authentication_method: &'static str,
    pub now: DateTime<Utc>,
}

/// What every way to sign in by e-mail does before it sends one: finds the login (sign-up is closed),
/// and holds the address to its interval and all addresses to the hour's allowance. None when nothing
/// is sent, with the reason on the trail: whoever asked is never told which.
pub(crate) async fn recipient(
    core: &Core,
    request: &StartRequest,
    trail: &mut Trail,
) -> Result<Option<Recipient>, AuthError> {
    let now = core.clock.now();
    let found = core
        .store
        .user_by_email(&request.email, &core.config.audience)
        .await
        .map_err(|error| AuthError::from_store(error, "Database error finding user"))?;
    let confirmation = request.verification_type == "signup";
    trail.who = match &found {
        Some(user) => Who::Login(user.id),
        None => Who::Address(request.email.clone()),
    };
    let user = match found {
        // A confirmation is resent only to a login still waiting for one.
        Some(user) if confirmation && !user.is_confirmed() => user,
        _ if confirmation => return trail.refuse("nothing_to_confirm", Ok(None)),
        Some(user) if user.is_confirmed() => user,
        // Sign-up is closed: no login is made for an address without one, or with one never confirmed.
        Some(_) => return trail.refuse("not_confirmed", Ok(None)),
        None => return trail.refuse("no_login", Ok(None)),
    };
    let (kind, email_kind, sent_at, authentication_method) = if confirmation {
        (
            LinkKind::Confirmation,
            EmailKind::Confirmation,
            user.confirmation_sent_at,
            "email/signup",
        )
    } else {
        (
            LinkKind::Recovery,
            EmailKind::MagicLink,
            user.recovery_sent_at,
            "magiclink",
        )
    };
    // One e-mail to an address in the interval, then the hour's allowance for all addresses.
    if sent_at.is_some_and(|sent| now < sent + core.config.email_interval) {
        return trail.refuse("too_soon", Ok(None));
    }
    if !core.email_limiter.allow(now) {
        tracing::warn!("the hourly e-mail limit is reached");
        return trail.refuse("hourly_limit", Ok(None));
    }
    Ok(Some(Recipient {
        user,
        kind,
        email_kind,
        authentication_method,
        now,
    }))
}
