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
use crate::core::model::{AmrEntry, Json, Session, User};
use crate::core::ports::{Background, ClaimsHook, Clock, HookInput, Keys, VerifiedToken};
use crate::core::rate::EmailLimiter;
use crate::core::redirect::is_allowed;
use crate::core::secret::{Secret, random_hex, sha256_hex};
use crate::methods::{Proof, SignInMethod};
use crate::store::{Expired, NewSession, NewUser, Rotation, SignOutScope, Store, UserChange};

/// What the service and its sign-in methods work with.
pub struct Core {
    pub config: AuthConfig,
    pub store: Arc<dyn Store>,
    pub clock: Arc<dyn Clock>,
    pub keys: Arc<dyn Keys>,
    pub hook: Arc<dyn ClaimsHook>,
    pub email_limiter: EmailLimiter,
    background: Arc<dyn Background>,
}

/// The caller of a route that needs a session: the user and the session its token names.
#[derive(Debug, Clone)]
pub struct Authenticated {
    pub user: User,
    pub session_id: Uuid,
}

const BANNED: &str = "The user is banned";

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
    /// entry, `signed_in` or `sign_in_refused`, whatever became of it.
    pub async fn sign_in<P: Proof>(
        &self,
        origin: Origin,
        method: &dyn SignInMethod,
        proof: Result<P, AuthError>,
        account_role: Option<String>,
        mut trail: Trail,
    ) -> Result<Session, AuthError> {
        trail.set("method", method.name());
        let signed_in = match proof {
            Ok(proof) => self.make_session(method, &proof, account_role, &mut trail).await,
            Err(refused) => Err(refused),
        };
        self.outcome(origin, "signed_in", "sign_in_refused", trail, &signed_in)
            .await;
        signed_in
    }

    async fn make_session(
        &self,
        method: &dyn SignInMethod,
        proof: &dyn Proof,
        account_role: Option<String>,
        trail: &mut Trail,
    ) -> Result<Session, AuthError> {
        let mut user = proof.user().clone();
        trail.who = Who::User(user.id);
        self.refuse_banned(&user, trail)?;
        let now = self.clock.now();
        if proof.confirms() {
            // As the token will find it once the proof is used up.
            user.confirmed_at = Some(now);
            user.user_metadata.insert("email_verified".to_owned(), true.into());
        }
        if let Some(role) = &account_role {
            trail.set("account_role", role.as_str());
        }
        let refresh_token = new_refresh_token()?;
        let session = NewSession {
            id: Uuid::new_v4(),
            user_id: user.id,
            refresh_token_hash: sha256_hex(&refresh_token),
            step: AmrEntry {
                method: method.name().to_owned(),
                amr: method.amr().to_owned(),
                at: now.timestamp(),
            },
            account_role,
        };
        let steps = [session.step.clone()];
        let method = method.name();
        let minted = self.mint(&user, session.id, &steps, method, session.account_role.as_deref(), now);
        let (access_token, expires_at) = minted.await?;
        trail.set("session_id", session.id.to_string());
        let redeemed = proof.redeem(session, now).await;
        match redeemed.map_err(store_failed("Database error granting user"))? {
            Some(user) => {
                tracing::info!(user_id = %user.id, method, "signed in");
                Ok(self.session(access_token, expires_at, refresh_token, user, now))
            }
            // Another request used it up between the check and here.
            None => Err(trail.refuse("unknown_or_used", proof.used_up())),
        }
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
        // RFC 8176 values, each once: the claim says which methods, the store which steps and when.
        let mut amr: Vec<&str> = Vec::new();
        for step in steps {
            if !amr.contains(&step.amr.as_str()) {
                amr.push(&step.amr);
            }
        }
        let claims = json!({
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
            // The host's own, for its services alone (RFC 9068 section 2.2.2).
            "app_metadata": user.app_metadata,
            "user_metadata": user.user_metadata,
        });
        let Value::Object(claims) = claims else {
            return Err(AuthError::internal("error generating jwt token"));
        };
        let input = HookInput {
            user_id: user.id,
            claims: claims.clone(),
            authentication_method: method.to_owned(),
            account_role: account_role.map(str::to_owned),
            at: now,
        };
        let customized = self.hook.customize(input).await?;
        let kept = |name: &str| customized.get(name) == claims.get(name);
        // `typ` is the header's (RFC 9068 section 2.1): a claim of that name is refused, not signed.
        let protected = ["sub", "iss", "exp", "iat", "jti", "sid", "amr", "auth_time", "typ"];
        // The hook may name more audiences, but ours stays among them: the bearer check holds to it.
        let audience = customized.get("aud");
        let ours = audience.is_some_and(|aud| Some(aud) == claims.get("aud"))
            || audience
                .and_then(Value::as_array)
                .is_some_and(|all| all.iter().any(|aud| aud == &self.config.audience));
        if !protected.into_iter().all(kept) || !ours || !customized.contains_key("client_id") {
            tracing::error!(user_id = %user.id, "the claims hook removed or changed a claim it must keep");
            return Err(AuthError::internal(
                "output claims do not conform to the expected schema",
            ));
        }
        Ok((customized, expires_at))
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
        let session = self
            .store
            .session_amr(session_id)
            .await
            .map_err(store_failed("Database error loading session"))?;
        if session.is_none() {
            return Err(AuthError::new(401, "session_ended", "The token's session has ended"));
        }
        if user.is_banned(self.clock.now()) {
            return Err(AuthError::forbidden("user_banned", BANNED));
        }
        Ok(Authenticated { user, session_id })
    }

    /// Whether a bearer is an admin's: an admin key, signed with the shared secret, whose `role` is an
    /// admin role. A user's access token never is, whatever claims its hook gave it (RFC 8725 section
    /// 3.12: the two kinds are told apart by their keys). A caller who is not one leaves an audit entry,
    /// with the user if the bearer was a user's token.
    pub async fn authorize_admin(&self, origin: Origin, bearer: Option<&Secret<String>>) -> Result<(), AuthError> {
        let mut trail = Trail::default();
        let allowed = self.bearer_claims(bearer).and_then(|verified| {
            let claim = |name: &str| verified.claims.get(name).and_then(Value::as_str).unwrap_or_default();
            if verified.symmetric && self.config.admin_roles.iter().any(|admin| admin == claim("role")) {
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
}

fn token_invalid(why: &str) -> AuthError {
    AuthError::new(401, "token_invalid", format!("The bearer token is invalid: {why}"))
}

pub struct AuthService {
    core: Arc<Core>,
    methods: Vec<Arc<dyn SignInMethod>>,
}

// --- what clients send. A field that is absent or `null` is not set; one the server doesn't know is
// ignored. ---------------------------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct RefreshRequest {
    pub refresh_token: Option<Secret<String>>,
    /// The role the session is for from now on: unset, the one it holds.
    pub account_role: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct UpdateMeRequest {
    pub user_metadata: Option<Json>,
    /// Read only to be refused: a user's address, phone and password are not the client's to set.
    pub email: Option<String>,
    pub phone: Option<String>,
    pub password: Option<Secret<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct AdminUserRequest {
    pub email: Option<String>,
    /// Whether the address is confirmed: made so, or confirmed now.
    pub confirmed: Option<bool>,
    pub user_metadata: Option<Json>,
    pub app_metadata: Option<Json>,
    /// How long the user is banned for, as `1h30m`; `none` lifts a ban.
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

/// The trail of what an admin did to a user.
fn by_admin(user: Uuid) -> Trail {
    Trail::of(user).with("by", "admin")
}

impl AuthService {
    /// The service over its ports, with the sign-in methods the host names, each made with its own store,
    /// mailer and settings. Refuses a configuration that isn't safe, no method at all, and two methods of
    /// one name. `background` runs what a request for an e-mail leaves to do once it is answered.
    pub fn new(
        config: AuthConfig,
        store: Arc<dyn Store>,
        methods: Vec<Arc<dyn SignInMethod>>,
        clock: Arc<dyn Clock>,
        keys: Arc<dyn Keys>,
        hook: Arc<dyn ClaimsHook>,
        background: Arc<dyn Background>,
    ) -> Result<Self, String> {
        config.validate()?;
        if methods.is_empty() {
            return Err("name at least one way to sign in".to_owned());
        }
        let mut names = HashSet::new();
        if let Some(twice) = methods.iter().find(|method| !names.insert(method.name())) {
            return Err(format!("two sign-in methods are named {}", twice.name()));
        }
        let core = Core {
            email_limiter: EmailLimiter::new(config.emails_per_hour),
            config,
            store,
            clock,
            keys,
            hook,
            background,
        };
        Ok(Self {
            core: Arc::new(core),
            methods,
        })
    }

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
        let steps = store
            .session_amr(session_id)
            .await
            .map_err(store_failed(failed))?
            .ok_or_else(no_session)?;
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
            Rotation::NotFound => Err(not_found()),
        }
    }

    /// Who a route's caller is ([`Core::authenticate`]).
    pub async fn authenticate(&self, bearer: Option<&Secret<String>>) -> Result<Authenticated, AuthError> {
        self.core.authenticate(bearer).await
    }

    /// Whether a bearer is an admin's ([`Core::authorize_admin`]).
    pub async fn authorize_admin(&self, origin: Origin, bearer: Option<&Secret<String>>) -> Result<(), AuthError> {
        self.core.authorize_admin(origin, bearer).await
    }

    /// `DELETE /session`: ends the caller's session (`this`), all its others (`others`), or all the
    /// user's (`all`, the default).
    #[tracing::instrument(skip_all, fields(user_id = %caller.user.id))]
    pub async fn sign_out(&self, origin: Origin, caller: &Authenticated, scope: Option<&str>) -> Result<(), AuthError> {
        let (scope, named) = match scope.unwrap_or_default() {
            "" | "all" => (SignOutScope::Global, "all"),
            "this" => (SignOutScope::Local, "this"),
            "others" => (SignOutScope::Others, "others"),
            other => {
                return Err(AuthError::validation(format!(
                    "scope {other:?} is none of this, others, all"
                )));
            }
        };
        let signed_out = self.core.store.sign_out(caller.user.id, caller.session_id, scope).await;
        signed_out.map_err(store_failed("Error signing out user"))?;
        let trail = Trail::of(caller.user.id)
            .with("session_id", caller.session_id.to_string())
            .with("scope", named);
        self.core.record(origin, "signed_out", trail).await;
        Ok(())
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
            .ok_or_else(|| AuthError::new(401, "user_not_found", "The token's user no longer exists"))?;
        let trail = Trail::of(user.id).with("keys", keys);
        self.core.record(origin, "user_metadata_changed", trail).await;
        Ok(user)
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
                Expired::SessionsWithoutRefreshToken => &mut deleted.sessions,
                Expired::AuditEntries { .. } => &mut deleted.audit_entries,
            };
            let store = &self.core.store;
            *count += expiry::in_batches(|limit| store.delete_expired(rule, limit)).await?;
        }
        // Each method by its own rules, in its own tables.
        for method in &self.methods {
            let gone = method.delete_expired(now, config.expired_retention).await?;
            if gone > 0 {
                deleted.methods.insert(method.name(), gone);
            }
        }
        Ok(deleted)
    }

    // --- what anyone may read -------------------------------------------------------------------------

    pub fn jwks(&self) -> Value {
        self.core.keys.jwks()
    }

    /// `GET /settings`: the ways to sign in that are on, each with its terms.
    pub fn settings(&self) -> Value {
        let methods: Json = self
            .methods
            .iter()
            .map(|method| (method.name().to_owned(), method.settings(&self.core.config)))
            .collect();
        json!({ "methods": methods })
    }

    pub fn health(&self) -> Value {
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "name": env!("CARGO_PKG_NAME"),
            "description": env!("CARGO_PKG_DESCRIPTION"),
        })
    }

    // --- the admin's calls ----------------------------------------------------------------------------

    fn ban(&self, duration: Option<&str>) -> Result<Option<Option<DateTime<Utc>>>, AuthError> {
        match duration.filter(|duration| !duration.is_empty()) {
            None => Ok(None),
            Some("none") => Ok(Some(None)),
            Some(duration) => match parse_duration(duration) {
                Some(length) if length.is_zero() => Ok(Some(None)),
                // Checked: a length past the calendar's end is refused, not a panic.
                Some(length) => match self.core.clock.now().checked_add_signed(length) {
                    Some(until) => Ok(Some(Some(until))),
                    None => Err(AuthError::validation(format!("ban_duration {duration:?} is too long"))),
                },
                None => Err(AuthError::validation(format!(
                    "ban_duration {duration:?} is not a duration such as 1h30m"
                ))),
            },
        }
    }

    /// `POST /admin/users`: a user for an address, confirmed if the admin says so.
    #[tracing::instrument(skip_all)]
    pub async fn admin_create_user(&self, origin: Origin, request: AdminUserRequest) -> Result<User, AuthError> {
        let mut app_metadata = request.app_metadata.unwrap_or_default();
        app_metadata.insert("provider".to_owned(), "email".into());
        app_metadata.insert("providers".to_owned(), json!(["email"]));
        let new = NewUser {
            id: Uuid::new_v4(),
            email: input::email(&text(request.email))?,
            confirmed: request.confirmed.unwrap_or(false),
            user_metadata: request.user_metadata.unwrap_or_default(),
            app_metadata,
            banned_until: self.ban(request.ban_duration.as_deref())?.flatten(),
        };
        let created = self.core.store.create_user(new, self.core.clock.now()).await;
        let user = created
            .map_err(store_failed("Database error creating new user"))?
            .ok_or_else(|| AuthError::new(409, "email_taken", "A user has this address already"))?;
        tracing::info!(user_id = %user.id, "user created");
        self.core.record(origin, "user_created", by_admin(user.id)).await;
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

    /// `PATCH /admin/users/{id}`: metadata saved over the keys held, a ban set or lifted, an address confirmed.
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_update_user(
        &self,
        origin: Origin,
        id: &str,
        request: AdminUserRequest,
    ) -> Result<User, AuthError> {
        let id = Self::user_id(id)?;
        if request.email.as_deref().is_some_and(|email| !email.is_empty()) {
            return Err(AuthError::validation("A user's email cannot be changed"));
        }
        let change = UserChange {
            user_metadata: request.user_metadata,
            app_metadata: request.app_metadata,
            confirm: request.confirmed.unwrap_or(false),
            banned_until: self.ban(request.ban_duration.as_deref())?,
        };
        // What was changed, by name: never the values.
        let changed: Vec<Value> = [
            ("user_metadata", change.user_metadata.is_some()),
            ("app_metadata", change.app_metadata.is_some()),
            ("confirmed", change.confirm),
            ("banned", matches!(change.banned_until, Some(Some(_)))),
            ("ban_lifted", matches!(change.banned_until, Some(None))),
        ]
        .into_iter()
        .filter(|(_, changed)| *changed)
        .map(|(name, _)| name.into())
        .collect();
        let updated = self.core.store.update_user(id, change, self.core.clock.now()).await;
        let user = updated
            .map_err(store_failed("Error updating user"))?
            .ok_or_else(Self::no_user)?;
        let trail = by_admin(id).with("changed", changed);
        self.core.record(origin, "user_changed", trail).await;
        Ok(user)
    }

    /// `DELETE /admin/users/{id}`: the user and everything of it, unless the database holds on to it.
    #[tracing::instrument(skip_all, fields(user_id = id))]
    pub async fn admin_delete_user(&self, origin: Origin, id: &str) -> Result<(), AuthError> {
        let id = Self::user_id(id)?;
        let deleted = self
            .core
            .store
            .delete_user(id)
            .await
            .map_err(store_failed("Database error deleting user"))?;
        if !deleted {
            return Err(Self::no_user());
        }
        self.core.record(origin, "user_deleted", by_admin(id)).await;
        Ok(())
    }

    /// `GET /admin/users`: a page of users, newest first.
    pub async fn admin_list_users(&self, page: Option<&str>, per_page: Option<&str>) -> Result<Value, AuthError> {
        let number = |value: Option<&str>, default: u64| match value.filter(|value| !value.is_empty()) {
            None => Ok(default),
            Some(value) => value
                .parse::<u64>()
                .map_err(|_| AuthError::validation(format!("{value:?} is not a page number"))),
        };
        let (page, per_page) = (number(page, 1)?.max(1), number(per_page, 50)?.min(1000));
        let users = self.core.store.list_users(page, per_page).await;
        Ok(json!({ "users": users.map_err(store_failed("Database error finding users"))? }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ban_s_length_is_a_duration() {
        assert_eq!(parse_duration("1h"), Some(Duration::hours(1)));
        assert_eq!(parse_duration("1h30m"), Some(Duration::minutes(90)));
        assert_eq!(parse_duration("2.5s"), Some(Duration::milliseconds(2500)));
        assert_eq!(parse_duration("0s"), Some(Duration::zero()));
        for bad in ["", "1", "h", "1d", "forever", "1h-"] {
            assert_eq!(parse_duration(bad), None, "{bad:?}");
        }
        // Parsed, but past the calendar's end from now: the ban refuses it.
        assert!(parse_duration("100000000000h").is_some());
    }

    #[test]
    fn a_refresh_token_is_256_random_bits_and_only_its_hash_is_kept() {
        let token = new_refresh_token().unwrap();
        assert_eq!(token.expose().len(), 64);
        assert!(token.expose().chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(token, new_refresh_token().unwrap());
        // SHA-256 of "abc", as `sha256sum` gives it.
        let hashed = sha256_hex(&Secret::new("abc".to_owned()));
        assert_eq!(
            hashed.expose(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
