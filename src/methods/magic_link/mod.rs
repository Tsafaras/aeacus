//! Signing in by a link e-mailed to the login's address (a magic link): the link carries a
//! one-time token; opened, it lands on the app with a code (PKCE) the app trades for a session.

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use rand::TryRng;
use rand::rngs::SysRng;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::email_code::{CODE_PREFIX, new_code};
use super::{Checked, LinkKind, Proof, SignInMethod, StartRequest, recipient};
use crate::core::audit::{Trail, Who};
use crate::core::config::AuthConfig;
use crate::core::error::{AuthError, StoreError};
use crate::core::model::{Session, User};
use crate::core::ports::SignInEmail;
use crate::core::redirect::action_link;
use crate::core::secret::Secret;
use crate::core::service::Core;
use crate::store::NewSession;

pub mod store;

use store::{AfterLink, MagicLinkStore, NewFlow, Redeemed};

/// What marks a link's token as one whose opening gives a code, not a session.
pub const PKCE_PREFIX: &str = "pkce_";
const EXPIRED: &str = "Email link is invalid or has expired";
const NO_FLOW: &str = "invalid flow state, no valid flow state found";

/// Links: e-mailed, and opened, when this is the way to sign in by e-mail (`emails`); made for an
/// admin, and posted to `/verify`, either way.
#[derive(Clone)]
pub struct MagicLink {
    pub emails: bool,
    pub store: Arc<dyn MagicLinkStore>,
}

/// What an opened link gives: a code for the app to trade (a PKCE link), or the session itself.
pub enum Opened {
    Session(Box<Session>),
    Code(Secret<String>),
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

/// The name for how a session opened by a PKCE link of this type was authenticated.
fn flow_method(verification_type: &str) -> String {
    if verification_type.ends_with("signup") {
        "email/signup".to_owned()
    } else {
        verification_type.to_owned()
    }
}

impl MagicLink {
    /// A link for a login, as an admin asks for one: saved like an e-mailed one, and returned instead.
    pub async fn generate(&self, core: &Core, user: &User, redirect_to: String) -> Result<GeneratedLink, AuthError> {
        let hashed_token = new_token()?;
        self.store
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

    /// A link opened in a browser (`GET /verify`): checked, then its one-time token used up as it makes
    /// what it is for: a code for the app to trade (a PKCE link), or the session itself. Where sign-in
    /// is by e-mailed code, no link is opened. A link names no role.
    pub async fn open(
        &self,
        core: &Core,
        verification_type: &str,
        token: Secret<String>,
        trail: &mut Trail,
    ) -> Result<Opened, AuthError> {
        if !self.emails {
            return Err(trail.refuse(
                "links_off",
                AuthError::forbidden("otp_disabled", "Sign-in by e-mailed link is not enabled"),
            ));
        }
        let pkce = token.expose().starts_with(PKCE_PREFIX);
        let checked = self.check_token(core, verification_type, &token, trail).await?;
        if !pkce {
            let session = core.sign_in(self, checked, None, trail).await?;
            return Ok(Opened::Session(Box::new(session)));
        }
        let now = core.clock.now();
        let then = AfterLink::AuthCode {
            authentication_method: flow_method(verification_type),
        };
        let redeemed = self
            .store
            .redeem_link_token(checked.kind, &checked.token, checked.confirms, then, now)
            .await;
        let redeemed = redeemed.map_err(|error| AuthError::from_store(error, "Database error updating user"))?;
        match redeemed {
            Some(Redeemed::AuthCode(code)) => Ok(Opened::Code(code)),
            Some(Redeemed::NoFlow) => Err(trail.refuse(
                "no_flow",
                AuthError::bad_request(
                    "flow_state_not_found",
                    "No associated flow state found. 422: No valid flow state found for user.",
                ),
            )),
            // Another request used it up between the check and here.
            _ => Err(trail.refuse("unknown_or_used", AuthError::forbidden("otp_expired", EXPIRED))),
        }
    }

    /// A link's code and the verifier of its challenge (`POST /token?grant_type=pkce`), for a session.
    pub async fn trade_code(
        &self,
        core: &Core,
        code: Secret<String>,
        verifier: Secret<String>,
        account_role: Option<String>,
        trail: &mut Trail,
    ) -> Result<Session, AuthError> {
        let now = core.clock.now();
        let failed = |doing| move |error| AuthError::from_store(error, doing);
        let no_flow = || AuthError::not_found("flow_state_not_found", NO_FLOW);
        let flow = self
            .store
            .flow_by_auth_code(&code)
            .await
            .map_err(failed("Database error finding flow state"))?;
        let flow = flow.ok_or_else(|| trail.refuse("no_flow", no_flow()))?;
        if let Some(user_id) = flow.user_id {
            trail.who = Who::Login(user_id);
        }
        // A code is good from when its link was opened, and never before.
        let (Some(user_id), Some(challenge), Some(issued_at)) =
            (flow.user_id, &flow.code_challenge, flow.auth_code_issued_at)
        else {
            return Err(trail.refuse("link_not_opened", no_flow()));
        };
        if now > issued_at + core.config.code_lifetime {
            return Err(trail.refuse(
                "flow_expired",
                AuthError::unprocessable("flow_state_expired", "invalid flow state, flow state has expired"),
            ));
        }
        let user = core
            .store
            .user_by_id(user_id)
            .await
            .map_err(failed("Database error finding user"))?;
        let user = user.ok_or_else(no_flow)?;
        let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.expose().as_bytes()));
        if !bool::from(digest.as_bytes().ct_eq(challenge.expose().as_bytes())) {
            return Err(trail.refuse(
                "wrong_verifier",
                AuthError::bad_request(
                    "bad_code_verifier",
                    "code challenge does not match previously saved code verifier",
                ),
            ));
        }
        if user.is_banned(now) {
            return Err(trail.refuse("banned", AuthError::forbidden("user_banned", "User is banned")));
        }
        if let Some(role) = &account_role {
            trail.set("account_role", role.as_str());
        }
        let prepared = core.prepare_session(&user, &flow.authentication_method, account_role, now);
        let (access_token, expires_at, session) = prepared.await?;
        trail.set("session_id", session.id.to_string());
        trail.set("method", flow.authentication_method.as_str());
        let refresh_token = session.refresh_token.clone();
        let redeemed = self.store.redeem_auth_code(&code, session, now).await;
        let user = redeemed
            .map_err(failed("Database error granting user"))?
            .ok_or_else(no_flow)?;
        tracing::info!(user_id = %user.id, method = %flow.authentication_method, "signed in");
        Ok(core.session(access_token, expires_at, refresh_token, user, now))
    }

    /// Checks a link's token without using it up.
    async fn check_token(
        &self,
        core: &Core,
        verification_type: &str,
        token_hash: &Secret<String>,
        trail: &mut Trail,
    ) -> Result<Checked, AuthError> {
        let kind =
            kind_of(verification_type).ok_or_else(|| AuthError::validation("Invalid email verification type"))?;
        let now = core.clock.now();
        let user = self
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

#[async_trait]
impl SignInMethod for MagicLink {
    fn sends_email(&self) -> bool {
        self.emails
    }

    /// How long a link is good for, and the wait before another to the same address.
    fn email_terms(&self, config: &AuthConfig) -> Value {
        json!({"lifetime": config.link_lifetime.num_seconds(), "interval": config.email_interval.num_seconds()})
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
        self.store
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

    /// A link's token posted to `/verify`: an admin's link's, never a PKCE link's.
    async fn check(&self, core: &Core, proof: &Proof, trail: &mut Trail) -> Result<Checked, AuthError> {
        let Proof::LinkToken {
            verification_type,
            token_hash,
        } = proof
        else {
            return Err(AuthError::validation("Verify requires a token hash"));
        };
        // The token of a PKCE link gives a code to the browser that opens it, and a session only to
        // the app that holds the verifier: never a session to whoever posts it here. Nor is a code's
        // hash a link's token: a code is tried a few times, a hash could be tried for ever.
        let token = token_hash.expose();
        if token.starts_with(PKCE_PREFIX) || token.starts_with(CODE_PREFIX) {
            return Err(trail.refuse("link_token_posted", AuthError::forbidden("otp_expired", EXPIRED)));
        }
        self.check_token(core, verification_type, token_hash, trail).await
    }

    async fn redeem(
        &self,
        checked: &Checked,
        session: NewSession,
        now: DateTime<Utc>,
    ) -> Result<Option<User>, StoreError> {
        let then = AfterLink::Session(session);
        let redeemed = self
            .store
            .redeem_link_token(checked.kind, &checked.token, checked.confirms, then, now)
            .await?;
        Ok(match redeemed {
            Some(Redeemed::Session(user)) => Some(*user),
            _ => None,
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
