//! For a host's tests alone, with the `testing` feature: a session for an address, with no e-mail and no
//! provider, to test the host's own guards and pages. A server built without the feature has none of it.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;
use uuid::Uuid;

use crate::core::audit::{Origin, Trail};
use crate::core::config::AuthConfig;
use crate::core::error::{AuthError, StoreError};
use crate::core::input;
use crate::core::model::{Ban, EMAIL, Json, Session, SignedIn, User};
use crate::core::service::AuthService;
use crate::methods::{Proof, SignInMethod};
use crate::store::{Grant, Link, NewUser, Store};

/// A session for `email`, made as any sign-in's is ([`crate::core::service::Core::sign_in`]: the ban
/// check, the claims hook, the tokens, the audit entry), by a method named `testing`. The address's user
/// is made first if it has none, confirmed, as an admin makes one. Refused for a user banned, and for one
/// with a second step, which a test signs in through its routes.
pub async fn sign_in(service: &AuthService, email: &str) -> Result<Session, AuthError> {
    let email = input::email(email)?;
    let core = service.core();
    let failed = |error: StoreError| AuthError::from_store(error, "Database error finding the test's user");
    let found = core.store.user_by_email(&email).await.map_err(failed)?;
    let user = match found {
        Some(user) => user,
        None => {
            let new = NewUser {
                id: Uuid::new_v4(),
                email: email.clone(),
                confirmed: true,
                user_metadata: Json::new(),
                app_metadata: Json::new(),
                ban: Ban::None,
                signed_up: false,
            };
            let trail = Trail::of(new.id).with("by", "testing");
            let entry = core.entry(Origin::default(), "user_created", trail);
            let made = core.store.create_user(new, core.clock.now(), entry).await;
            let made = made.map_err(failed)?;
            // Made by another test at the same moment: that one.
            match made {
                Some(user) => user,
                None => core
                    .store
                    .user_by_email(&email)
                    .await
                    .map_err(failed)?
                    .ok_or_else(gone)?,
            }
        }
    };
    let trail = Trail::of(user.id);
    let proof = Ok(Vouched {
        user,
        store: core.store.clone(),
    });
    match core
        .sign_in(Origin::default(), &Testing, proof, None, None, trail)
        .await?
    {
        SignedIn::Session(session) => Ok(*session),
        _ => Err(AuthError::internal(
            "The test's user has a second step: sign in through its routes",
        )),
    }
}

fn gone() -> AuthError {
    AuthError::internal("The test's user is gone")
}

/// The method of a test's sign-ins: no route, no settings, never named to the service.
struct Testing;

#[async_trait]
impl SignInMethod for Testing {
    fn name(&self) -> &'static str {
        "testing"
    }

    /// RFC 8176 section 2 has no value for "a test said so": `otp`, as the e-mailed code it stands in for.
    fn amr(&self) -> &'static str {
        "otp"
    }

    fn settings(&self, _: &AuthConfig) -> Value {
        Value::Null
    }

    #[cfg(feature = "axum")]
    fn routes(self: Arc<Self>, _: Arc<crate::core::service::Core>) -> Vec<(&'static str, axum::routing::MethodRouter)> {
        Vec::new()
    }
}

/// The test's word for whose the session is.
struct Vouched {
    user: User,
    store: Arc<dyn Store>,
}

#[async_trait]
impl Proof for Vouched {
    fn user(&self) -> &User {
        &self.user
    }

    /// Makes the grant in the store's linking step, by a way in that is the user's already, its
    /// address: nothing is linked, and nothing if the user no longer has it.
    async fn redeem(&self, grant: Grant, now: DateTime<Utc>) -> Result<Option<User>, StoreError> {
        let link = Link {
            kind: EMAIL.to_owned(),
            subject: self.user.email.clone(),
            email: None,
            sign_up: None,
        };
        let linked = self.store.link_identity(link, grant, now).await?;
        Ok(linked.map(|linked| linked.user))
    }

    fn used_up(&self) -> AuthError {
        gone()
    }
}
