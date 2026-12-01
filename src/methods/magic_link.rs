//! Signing in by a link e-mailed to the login's address (a magic link): the link carries a
//! one-time token; opened, it lands on the app with a code (PKCE) the app trades for a session.

use async_trait::async_trait;
use rand::TryRng;
use rand::rngs::SysRng;
use uuid::Uuid;

use super::email_code::new_code;
use super::{Checked, Proof, SignInMethod, StartRequest, recipient};
use crate::audit::{Trail, Who};
use crate::error::AuthError;
use crate::model::User;
use crate::ports::{LinkKind, NewFlow, SignInEmail};
use crate::redirect::action_link;
use crate::secret::Secret;
use crate::service::Core;

/// What marks a link's token as one whose opening gives a code, not a session.
pub const PKCE_PREFIX: &str = "pkce_";
const EXPIRED: &str = "Email link is invalid or has expired";

/// Links: e-mailed when this is the way to sign in by e-mail (`emails`), and made for an admin
/// either way.
#[derive(Debug, Clone, Copy)]
pub struct MagicLink {
    pub emails: bool,
}

/// A link made for an admin, and sent to nobody.
#[derive(Debug, Clone)]
pub struct GeneratedLink {
    pub action_link: Secret<String>,
    pub email_otp: Secret<String>,
    pub hashed_token: Secret<String>,
    pub redirect_to: String,
}

/// A link's token: 224 bits from the operating system's generator, in hex. Whoever posts it is given
/// a session, so it is nothing a client could work out: not from the address, and not from the six
/// digits a template may show beside the link.
fn new_token() -> Result<Secret<String>, AuthError> {
    let mut bytes = [0u8; 28];
    SysRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| AuthError::internal("Error generating a link"))?;
    Ok(Secret::new(bytes.iter().map(|byte| format!("{byte:02x}")).collect()))
}

fn kind_of(verification_type: &str) -> Option<LinkKind> {
    match verification_type {
        "magiclink" | "recovery" => Some(LinkKind::Recovery),
        "signup" | "invite" => Some(LinkKind::Confirmation),
        _ => None,
    }
}

impl MagicLink {
    /// A link for a login, as an admin asks for one: saved like an e-mailed one, and returned instead.
    pub async fn generate(&self, core: &Core, user: &User, redirect_to: String) -> Result<GeneratedLink, AuthError> {
        let hashed_token = new_token()?;
        core.store
            .save_link_token(user, LinkKind::Recovery, &hashed_token, None, core.clock.now())
            .await
            .map_err(|error| AuthError::from_store(error, "Database error updating user for recovery"))?;
        let link = action_link(&core.config.issuer, hashed_token.expose(), "magiclink", &redirect_to);
        Ok(GeneratedLink {
            action_link: Secret::new(link),
            email_otp: new_code()?,
            hashed_token,
            redirect_to,
        })
    }
}

#[async_trait]
impl SignInMethod for MagicLink {
    fn sends_email(&self) -> bool {
        self.emails
    }

    fn handles(&self, proof: &Proof) -> bool {
        matches!(proof, Proof::LinkToken { .. })
    }

    #[tracing::instrument(name = "magic_link.start", skip_all, fields(verification_type = request.verification_type))]
    async fn start(&self, core: &Core, request: StartRequest, trail: &mut Trail) -> Result<(), AuthError> {
        trail.set("method", "email_link");
        let Some(to) = recipient(core, &request, trail).await? else {
            return Ok(());
        };
        let flow = request.code_challenge.map(|code_challenge| NewFlow {
            id: Uuid::new_v4(),
            auth_code: Secret::new(Uuid::new_v4().to_string()),
            code_challenge,
            authentication_method: to.authentication_method.to_owned(),
        });
        let token = new_token()?;
        let token = if flow.is_some() {
            Secret::new(format!("{PKCE_PREFIX}{}", token.expose()))
        } else {
            token
        };
        core.store
            .save_link_token(&to.user, to.kind, &token, flow, to.now)
            .await
            .map_err(|error| AuthError::from_store(error, "Error sending magic link email"))?;
        let link = action_link(
            &core.config.issuer,
            token.expose(),
            request.verification_type,
            &request.redirect_to,
        );
        let email = SignInEmail {
            kind: to.email_kind,
            to: to.user.email.clone(),
            link: Secret::new(link),
            // Six digits a template may show: they open nothing.
            otp: new_code()?,
            token_hash: token,
            site_url: core.config.site_url.clone(),
            redirect_to: request.redirect_to,
            lifetime: core.config.link_lifetime,
        };
        if let Err(error) = core.mailer.send(email).await {
            tracing::error!(user_id = %to.user.id, error, "sending a link failed");
            return trail.refuse("send_failed", Ok(()));
        }
        tracing::info!(user_id = %to.user.id, "link sent");
        Ok(())
    }

    async fn check(&self, core: &Core, proof: &Proof, trail: &mut Trail) -> Result<Checked, AuthError> {
        let Proof::LinkToken {
            verification_type,
            token_hash,
        } = proof
        else {
            return Err(AuthError::validation("Verify requires a token hash"));
        };
        let kind =
            kind_of(verification_type).ok_or_else(|| AuthError::validation("Invalid email verification type"))?;
        let now = core.clock.now();
        let user = core
            .store
            .user_by_link_token(kind, token_hash)
            .await
            .map_err(|error| AuthError::from_store(error, "Database error finding user from email link"))?
            .ok_or_else(|| trail.refuse("unknown_or_used", AuthError::forbidden("otp_expired", EXPIRED)))?;
        trail.who = Who::Login(user.id);
        if user.is_banned(now) {
            return Err(trail.refuse("banned", AuthError::forbidden("user_banned", "User is banned")));
        }
        let sent_at = match kind {
            LinkKind::Recovery => user.recovery_sent_at,
            LinkKind::Confirmation => user.confirmation_sent_at,
        };
        if sent_at.is_none_or(|sent| now > sent + core.config.link_lifetime) {
            return Err(trail.refuse("expired", AuthError::forbidden("otp_expired", EXPIRED)));
        }
        let confirms = kind == LinkKind::Confirmation || !user.is_confirmed();
        Ok(Checked {
            user,
            kind,
            token: token_hash.clone(),
            confirms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_s_token_is_random_and_has_its_shape() {
        let token = new_token().unwrap();
        assert_eq!(token.expose().len(), 56);
        assert!(token.expose().chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(token, new_token().unwrap());
    }
}
