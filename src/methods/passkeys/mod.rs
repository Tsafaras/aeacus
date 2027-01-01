//! Signing in with a passkey: WebAuthn Level 3 (W3C Recommendation, 25 August 2026). A key pair made on the
//! user's device and bound to the site: nothing typed, nothing to phish, and nothing secret on the server. Its
//! routes: `POST /passkeys/challenge` and `POST /passkeys/verify` (signing in, with no address),
//! `POST /passkeys/register` and `POST /passkeys` (one added, signed in, after a fresh proof), `GET /passkeys`
//! and `PATCH /passkeys/{id}`. A passkey is a way in, removed as any is (`DELETE /me/identities/{id}`).
//!
//! What holds:
//! - a challenge is 32 random bytes, made by the server (section 13.4.3), good once and for
//!   [`PasskeySettings::lifetime`], kept by the store and used up in the step that makes the session;
//! - the user is verified by the device, not only present: a passkey is two factors by itself
//!   ([`Factor::Both`]), and one that did not verify its user is refused;
//! - an answer for another origin or another site's id is refused (sections 13.4.9 and 7.2 step 15), and one
//!   made in a frame of another origin, unless it is a sign-in and the page is named (steps 13 and 14);
//! - a counter that goes backwards is refused, the audit log saying `counter_backwards` (section 6.1.1);
//! - a sign-in names no user: the device offers the site's discoverable credentials, and the answer's
//!   user handle names the user, checked against the passkey's owner (section 7.2 step 6);
//! - every refusal of a sign-in is the same, to the byte, after the same store calls and as many
//!   signatures checked, whatever is stored for its credential, or if nothing is (section 14.6.2).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use rand::TryRng;
use rand::rngs::SysRng;
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use super::{Proof, SignInMethod};
use crate::core::audit::{Origin, Trail, Who};
use crate::core::config::{AuthConfig, seconds, within};
use crate::core::error::{AuthError, StoreError};
use crate::core::expiry::in_batches;
use crate::core::input::{self, text};
use crate::core::model::{Factor, SignedIn, User};
use crate::core::secret::Secret;
use crate::core::service::{Authenticated, Core};
use crate::store::Grant;

mod cbor;
mod ceremonies;
mod data;
#[cfg(feature = "axum")]
mod http;
mod key;
pub mod store;

use ceremonies::Site;
pub use ceremonies::{Assertion, Attestation, Base64Url, Credential};
use data::BACKED_UP;
use store::{Listed, NewPasskey, PasskeyStore, Use};

/// Its name: in a session's steps, the audit log, `GET /settings`, and the kind of its ways in.
pub const NAME: &str = "passkeys";
/// What a passkey's name may be, in characters.
const LONGEST_NAME: usize = 64;

/// The site's id and its origins, and how long a challenge is good for.
///
/// Read from a host's configuration as [`crate::AuthConfig`] is: `rp_id` and `origins` must be named,
/// and the others have the defaults of [`PasskeySettings::new`].
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeySettings {
    /// The RP ID (section 4): the site's domain, which every origin's is or ends with. A passkey is bound
    /// to it, and an answer made for another is refused.
    pub rp_id: String,
    /// The origins the site is served at, exactly (section 13.4.9: "exactly equal some element of a list
    /// of allowed origins"): `https://`, or `http://localhost` for development.
    pub origins: Vec<String>,
    /// The origins of the pages that may frame a sign-in, exactly, by the rules of `origins` but of any site
    /// (section 7.2 steps 13 and 14). None: an answer made in a frame of another origin is refused. A
    /// subdomain of the site's is another origin. A passkey is added in no such frame, whatever is named.
    ///
    /// The page that frames a sign-in decides what its user sees around it, so it can trick the user into
    /// approving one (clickjacking, section 13.4.2): name only pages you trust as your own. What else a
    /// frame needs to work is in the book's "Passkeys".
    #[serde(default)]
    pub framed_by: Vec<String>,
    /// What the device shows the site as when a passkey is made. None: its id.
    pub rp_name: Option<String>,
    /// How long a challenge is good for, and the ceremony's timeout: section 13.4.3 asks for "a duration
    /// similar to" section 15.1's, "300000 milliseconds to 600000 milliseconds".
    #[serde(default = "five_minutes", deserialize_with = "seconds")]
    pub lifetime: Duration,
}

/// Section 15.1's default.
fn five_minutes() -> Duration {
    Duration::from_secs(300)
}

/// An origin as a host names it: of a secure context, which WebAuthn is for alone (section 5.1), and with no
/// path.
fn origin_of(named: &str) -> Result<Url, String> {
    let url = Url::parse(named).map_err(|_| format!("the passkey origin {named:?} is no URL"))?;
    let secure = url.scheme() == "https" || (url.scheme() == "http" && url.host_str() == Some("localhost"));
    if !secure || url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(format!(
            "the passkey origin {named:?} must be https:// (or http://localhost), with no path"
        ));
    }
    Ok(url)
}

impl PasskeySettings {
    /// The site's id, its origins, its id as its name, and five minutes (section 15.1's default).
    pub fn new(rp_id: &str, origins: &[&str]) -> Self {
        Self {
            rp_id: rp_id.to_owned(),
            origins: origins.iter().map(|origin| (*origin).to_owned()).collect(),
            framed_by: Vec::new(),
            rp_name: None,
            lifetime: five_minutes(),
        }
    }

    /// The site the ceremonies are for, or why its settings aren't safe.
    fn site(&self) -> Result<Site, String> {
        within("passkey challenge's lifetime", self.lifetime, 300, 600)?;
        // As a browser writes an origin (RFC 6454 section 6.2), to be compared as it is.
        let written = |url: &Url| url.origin().ascii_serialization();
        let mut origins = Vec::new();
        for origin in &self.origins {
            let url = origin_of(origin)?;
            // Section 5.1.3: the RP ID is the origin's effective domain or a suffix of it, by whole labels.
            let above = url.domain().and_then(|domain| domain.strip_suffix(&self.rp_id));
            if self.rp_id.is_empty() || !above.is_some_and(|above| above.is_empty() || above.ends_with('.')) {
                return Err(format!(
                    "the passkey site's id {:?} is not {origin:?}'s domain or a suffix of it",
                    self.rp_id
                ));
            }
            origins.push(written(&url));
        }
        if origins.is_empty() {
            return Err("name at least one origin passkeys are used at".to_owned());
        }
        let name = self.rp_name.as_ref().unwrap_or(&self.rp_id).clone();
        if name.trim().is_empty() {
            return Err("the name a device shows the site as must be set".to_owned());
        }
        let framed_by = self
            .framed_by
            .iter()
            .map(|page| origin_of(page).map(|url| written(&url)));
        Ok(Site {
            rp_id: self.rp_id.clone(),
            name,
            origins,
            framed_by: framed_by.collect::<Result<_, _>>()?,
            timeout: self.lifetime.as_millis(),
        })
    }
}

/// Passkeys: their store, the ceremonies, and the settings.
pub struct Passkeys {
    store: Arc<dyn PasskeyStore>,
    site: Site,
    settings: PasskeySettings,
}

/// `POST /passkeys/verify`: the answer to a sign-in's challenge.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct VerifyRequest {
    /// The challenge answered.
    pub challenge_id: Option<Uuid>,
    /// What `navigator.credentials.get()` gave, as `PublicKeyCredential.toJSON()` makes it.
    pub credential: Option<Credential<Assertion>>,
    /// The role the session is for.
    pub account_role: Option<String>,
}

/// `POST /passkeys`: the answer to a registration's challenge, and the passkey's name.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct AddRequest {
    /// The challenge answered.
    pub challenge_id: Option<Uuid>,
    /// What `navigator.credentials.create()` gave, as `PublicKeyCredential.toJSON()` makes it.
    pub credential: Option<Credential<Attestation>>,
    /// The name the user gives the passkey.
    pub name: Option<String>,
}

/// `PATCH /passkeys/{id}`.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RenameRequest {
    /// The passkey's name from now on.
    pub name: Option<String>,
}

/// The one refusal of a passkey's answer, whatever the cause.
fn refused() -> AuthError {
    AuthError::new(401, "passkey_invalid", "The passkey's answer is wrong or has run out")
}

fn store_failed(error: StoreError) -> AuthError {
    AuthError::from_store(error, "Database error with a passkey")
}

/// A passkey's name as its user gave it: trimmed, one to 64 characters, none a control.
fn name_of(name: Option<String>) -> Result<String, AuthError> {
    let name = text(name).trim().to_owned();
    let length = name.chars().count();
    if !(1..=LONGEST_NAME).contains(&length) || name.chars().any(char::is_control) {
        return Err(AuthError::validation(
            "A passkey's name is 1 to 64 characters, none a control character",
        ));
    }
    Ok(name)
}

/// What a client is shown of a passkey.
fn shown(passkey: &Listed) -> Value {
    json!({"id": passkey.id, "name": passkey.name, "created_at": passkey.created_at.to_string()})
}

impl Passkeys {
    /// The method, with its store and its settings, which are refused if they aren't safe.
    pub fn new(store: Arc<dyn PasskeyStore>, settings: PasskeySettings) -> Result<Self, String> {
        Ok(Self {
            store,
            site: settings.site()?,
            settings,
        })
    }

    /// Makes a ceremony's challenge and keeps it, for its user or for a sign-in: its id, and its 32 random bytes
    /// (section 13.4.3: "at least 16 bytes long").
    async fn ask(&self, user_id: Option<Uuid>, now: Timestamp) -> Result<(Uuid, [u8; 32]), AuthError> {
        let (id, mut challenge) = (Uuid::new_v4(), [0; 32]);
        let filled = SysRng.try_fill_bytes(&mut challenge);
        filled.map_err(|_| AuthError::internal("Error making a challenge"))?;
        let kept = self.store.save_challenge(id, user_id, &challenge, now).await;
        kept.map_err(store_failed)?;
        Ok((id, challenge))
    }

    /// `POST /passkeys/challenge`: a sign-in's challenge, for anyone, naming nobody and asking for a
    /// discoverable credential (`allowCredentials` empty). The answer is the same for everyone but its
    /// random values; the store is asked only to keep the challenge.
    #[tracing::instrument(skip_all)]
    pub async fn challenge(&self, now: Timestamp) -> Result<Value, AuthError> {
        let (id, challenge) = self.ask(None, now).await?;
        Ok(json!({"challenge_id": id, "options": self.site.request(&challenge)}))
    }

    /// `POST /passkeys/verify`: a session for the answer to a sign-in's challenge. With `bearer`, the
    /// token of a user signed in, the passkey proves the user again ([`Core::sign_in`]).
    #[tracing::instrument(skip_all)]
    pub async fn verify(
        &self,
        core: &Core,
        origin: Origin,
        request: VerifyRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<SignedIn, AuthError> {
        let mut trail = Trail::default();
        let (proof, account_role) = match input::role(request.account_role) {
            Ok(role) => {
                let proof = match (request.challenge_id, &request.credential) {
                    (Some(id), Some(credential)) => self.check(core, id, credential, &mut trail).await,
                    _ => Err(AuthError::validation("A challenge_id and a credential are required")),
                };
                (proof, role)
            }
            Err(refused) => (Err(refused), None),
        };
        core.sign_in(origin, self, proof, account_role, bearer, trail).await
    }

    /// Checks a sign-in's answer without using its challenge up: [`Core::sign_in`] does that as the
    /// session is made.
    async fn check(
        &self,
        core: &Core,
        challenge_id: Uuid,
        credential: &Credential<Assertion>,
        trail: &mut Trail,
    ) -> Result<PasskeyProof, AuthError> {
        let credential_id = URL_SAFE_NO_PAD.encode(&credential.id);
        // Both are asked, whatever the cause of a refusal.
        let challenge = self.store.challenge(challenge_id).await.map_err(store_failed)?;
        let found = self.store.passkey(&credential_id).await.map_err(store_failed)?;
        if let Some(found) = &found {
            trail.who = Who::User(found.user.id);
        }
        let Some(challenge) = challenge else {
            return Err(trail.refuse("no_challenge", refused()));
        };
        if challenge.created_at < core.clock.now() - self.settings.lifetime {
            return Err(trail.refuse("expired", refused()));
        }
        // An answer for a credential nobody has is checked all the same, and is that, whatever else is wrong
        // with it.
        let checked = self.site.signed_in(credential, &challenge.challenge, found.as_ref());
        let Some(found) = found else {
            return Err(trail.refuse("unknown_credential", refused()));
        };
        let said = checked.map_err(|why| {
            if why == "counter_backwards" {
                // Section 6.1.1: "a cloned authenticator may exist".
                tracing::warn!(user_id = %found.user.id, "a passkey's counter went backwards: it may be copied");
            }
            trail.refuse(why, refused())
        })?;
        let used = Use {
            challenge_id,
            user_id: found.user.id,
            credential_id,
            sign_count: said.sign_count,
            backup_state: said.has(BACKED_UP),
        };
        Ok(PasskeyProof {
            store: self.store.clone(),
            user: found.user,
            used,
        })
    }

    /// `POST /passkeys/register`: a registration's challenge for the caller, after a fresh proof
    /// ([`Core::require_fresh_proof`]). It asks for a discoverable credential, which the device keeps and
    /// offers at a sign-in that names nobody, and for the user to be verified; the caller's passkeys are
    /// excluded, so one device is not added twice.
    #[tracing::instrument(skip_all)]
    pub async fn register(
        &self,
        core: &Core,
        origin: Origin,
        bearer: Option<&Secret<String>>,
    ) -> Result<Value, AuthError> {
        let caller = core.authenticate(bearer).await?;
        let started = self.start(core, &caller).await;
        let trail = Trail::of(caller.user.id).with("by", "user").with("kind", NAME);
        core.refused(origin, "identity_add_refused", trail, &started).await;
        started
    }

    async fn start(&self, core: &Core, caller: &Authenticated) -> Result<Value, AuthError> {
        core.require_fresh_proof(caller)?;
        let user = &caller.user;
        let held = self.store.passkeys(user.id).await.map_err(store_failed)?;
        let (id, challenge) = self.ask(Some(user.id), core.clock.now()).await?;
        Ok(json!({"challenge_id": id, "options": self.site.creation(user, &held, &challenge)}))
    }

    /// `POST /passkeys`: the passkey a registration's answer made, added to the caller as a way in with
    /// its name ([`Core::add_identity_with`]: a fresh proof, an audit entry and the notice). The
    /// challenge is used up as it is read, whatever becomes of the answer.
    #[tracing::instrument(skip_all)]
    pub async fn add(
        &self,
        core: &Core,
        origin: Origin,
        request: AddRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<Value, AuthError> {
        let caller = core.authenticate(bearer).await?;
        let mut trail = Trail::of(caller.user.id).with("by", "user").with("kind", NAME);
        let new = match self.made(core, &caller, request, &mut trail).await {
            Ok(new) => new,
            Err(refusal) => {
                let refused = Err(refusal);
                core.refused(origin, "identity_add_refused", trail, &refused).await;
                return refused;
            }
        };
        let now = core.clock.now();
        let add = |entry| self.store.add_passkey(caller.user.id, &new, now, entry);
        let identity = core
            .add_identity_with(origin, &caller, self, &new.credential_id, add)
            .await?;
        Ok(shown(&Listed {
            id: identity.id,
            credential_id: new.credential_id,
            name: new.name,
            created_at: identity.created_at,
        }))
    }

    /// The passkey a registration's answer made.
    async fn made(
        &self,
        core: &Core,
        caller: &Authenticated,
        request: AddRequest,
        trail: &mut Trail,
    ) -> Result<NewPasskey, AuthError> {
        let (Some(challenge_id), Some(credential)) = (request.challenge_id, request.credential) else {
            return Err(AuthError::validation("A challenge_id and a credential are required"));
        };
        let name = name_of(request.name)?;
        // Before the challenge is used up: a stale proof leaves it for after the user proves itself.
        core.require_fresh_proof(caller)?;
        let taken = self.store.take_challenge(challenge_id, caller.user.id).await;
        let Some(challenge) = taken.map_err(store_failed)? else {
            return Err(trail.refuse("no_challenge", refused()));
        };
        if challenge.created_at < core.clock.now() - self.settings.lifetime {
            return Err(trail.refuse("expired", refused()));
        }
        let made = self.site.registered(&credential, &challenge.challenge);
        Ok(NewPasskey {
            credential_id: URL_SAFE_NO_PAD.encode(&credential.id),
            record: made.map_err(|why| trail.refuse(why, refused()))?,
            name,
        })
    }

    /// `GET /passkeys`: the caller's passkeys, oldest first: `{"passkeys": [{"id", "name", "created_at"}]}`.
    #[tracing::instrument(skip_all)]
    pub async fn list(&self, core: &Core, bearer: Option<&Secret<String>>) -> Result<Value, AuthError> {
        let caller = core.authenticate(bearer).await?;
        let held = self.store.passkeys(caller.user.id).await.map_err(store_failed)?;
        Ok(json!({ "passkeys": held.iter().map(shown).collect::<Vec<_>>() }))
    }

    /// `PATCH /passkeys/{id}`: one of the caller's passkeys named again. No fresh proof: a name changes
    /// no way in.
    #[tracing::instrument(skip_all)]
    pub async fn rename(
        &self,
        core: &Core,
        origin: Origin,
        id: &str,
        request: RenameRequest,
        bearer: Option<&Secret<String>>,
    ) -> Result<(), AuthError> {
        let caller = core.authenticate(bearer).await?;
        let name = name_of(request.name)?;
        let no_passkey = || AuthError::not_found("identity_not_found", "No such way in");
        let trail = Trail::of(caller.user.id).with("identity_id", id);
        let entry = core.entry(origin, "passkey_renamed", trail.clone());
        let renamed = async {
            let id: Uuid = id.parse().map_err(|_| no_passkey())?;
            let renamed = self.store.rename_passkey(caller.user.id, id, &name, entry).await;
            if renamed.map_err(store_failed)? {
                Ok(())
            } else {
                Err(no_passkey())
            }
        };
        let renamed = renamed.await;
        core.refused(origin, "passkey_rename_refused", trail, &renamed).await;
        renamed
    }
}

/// A sign-in's answer, checked, its challenge not yet used up.
struct PasskeyProof {
    store: Arc<dyn PasskeyStore>,
    user: User,
    used: Use,
}

#[async_trait]
impl Proof for PasskeyProof {
    fn user(&self) -> &User {
        &self.user
    }

    /// Something the user has and something it is or knows, the device's check: no second step after.
    fn factor(&self) -> Factor {
        Factor::Both
    }

    async fn redeem(&self, grant: Grant, now: Timestamp) -> Result<Option<User>, StoreError> {
        self.store.redeem(self.used.clone(), grant, now).await
    }

    fn used_up(&self) -> AuthError {
        refused()
    }
}

#[async_trait]
impl SignInMethod for Passkeys {
    fn name(&self) -> &'static str {
        NAME
    }

    fn title_of(&self, _: &str) -> &str {
        "Passkey"
    }

    /// `pop`: "Proof-of-possession of a key", registered by OpenID Connect EAP ACR Values 1.0 section 3
    /// for a key that may be hardware- or software-secured, which a passkey (a synced one too) is. Not
    /// `hwk` or `swk` (RFC 8176 section 2): the server can't tell which, with no attestation; not `user`,
    /// a presence test, which is less than the device's verification; not `pin` or `fpt`, which the
    /// device does not say.
    fn amr(&self) -> &'static str {
        "pop"
    }

    /// How long a challenge is good for: the same for everyone.
    fn settings(&self, _: &AuthConfig) -> Value {
        json!({ "lifetime": self.settings.lifetime.as_secs() })
    }

    /// A challenge goes `kept` after it ran out; a used one went as it was used.
    async fn delete_expired(&self, now: Timestamp, kept: Duration) -> Result<u64, StoreError> {
        let made_before = now - self.settings.lifetime - kept;
        in_batches(|limit| self.store.delete_expired_challenges(made_before, limit)).await
    }

    #[cfg(feature = "axum")]
    fn routes(self: Arc<Self>, core: Arc<Core>) -> Vec<(&'static str, axum::routing::MethodRouter)> {
        http::routes(self, core)
    }
}

#[cfg(test)]
#[path = "../tests/passkeys.rs"]
mod tests;
