//! The harness that holds every route to the rules of `aeacus::methods` (no answer tells
//! whoever has not proved who they are whether an address has a user). It walks the routes the server
//! registered, the core's and each method's, and fails for one without a declared probe. Each probe is
//! sent once in each [`Situation`] of the address it names, with each kind of sign-up, each time on a
//! fresh server whose store
//! records the name of every store call; the answers (status, headers, body) and the calls must be the
//! same in all of them, and what the probe's [`Rule`] asks besides.
//!
//! A method supplies its [`Part`]: the method, made on the harness's store and mailer; a probe for each
//! of its routes; and what of its own it keeps in each situation. The crate's methods' parts are here; a
//! method of a test's own brings its own (`tests/each/methods.rs`).

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aeacus::core::audit::AuditEntry;
use aeacus::core::error::StoreError;
use aeacus::core::model::{Ban, Identity, Json, Ticket, User as Account};
use aeacus::core::ports::{Invitations, Mailer};
use aeacus::core::secret::sha256_hex;
use aeacus::core::service::Required;
use aeacus::core::template::EmailTemplate;
use aeacus::methods::email_code::store::{EmailCodeStore, Tried};
use aeacus::methods::magic_link::store::{AfterLink, CodeTry, LinkToken, MagicLinkStore, NewFlow, Redeemed};
use aeacus::methods::{NotUsed, email_code, magic_link};
use aeacus::store::{
    AuditLog, Changed, EmailClaim, Ended, Expired, Expiry, Grant, Identities, Kept, Link, Linked, NewUser, Outlived,
    RefreshTokenOwner, Removal, Rotation, Sessions, SignOutScope, UserAfter, UserChange, Users,
};
use aeacus::{
    AuthConfig, AuthService, EmailCode, EmailCodeSettings, JwkKeys, MagicLink, MagicLinkSettings, SecondStep, Secret,
    SignInMethod, SignUp,
};
use async_trait::async_trait;
use axum::body::Body;
use axum::http::{HeaderValue, Request};
use jiff::Timestamp;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use super::{AUDIENCE, Backend, Db, ISSUER, JWKS, Later, Outbox, SITE, TestStore, entry, notice};

/// What the address a probe names is, or what is true of the server, when the probe is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Situation {
    NoUser,
    User,
    Unconfirmed,
    /// Banned until a time.
    Banned,
    /// Banned until an admin lifts it.
    BannedNoEnd,
    /// The user's proof has had all its tries (for a method that counts them).
    OutOfTries,
    /// An e-mail went to the address within its interval.
    InInterval,
    /// The hour's e-mail allowance is spent.
    AllowanceSpent,
    MailerFailing,
}

pub const SITUATIONS: [Situation; 9] = [
    Situation::NoUser,
    Situation::User,
    Situation::Unconfirmed,
    Situation::Banned,
    Situation::BannedNoEnd,
    Situation::OutOfTries,
    Situation::InInterval,
    Situation::AllowanceSpent,
    Situation::MailerFailing,
];

/// The rule a route is held to, besides the same answer after the same store calls in every situation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// Rule 1: answered from the request's shape and the settings, before the store is asked.
    Shape,
    /// Rule 2: a proof checked: whatever the cause, the same refusal, after the same store calls.
    Proof,
    /// Needs a user's bearer token: without one, refused (401) before the store is asked.
    Bearer,
    /// Needs the admin key: without one, refused (401), the store asked only to record the refusal.
    Admin,
    /// Rule 1 for a challenge given to anyone: answered from the shape and the settings, its random
    /// values aside (the probe's `varies`), and the store asked only to keep it (the call named).
    Challenge(&'static str),
}

/// A request to a route, as someone unknown sends it.
pub struct Probe {
    /// The route as registered (`/admin/users/{id}`).
    pub route: &'static str,
    pub rule: Rule,
    pub method: &'static str,
    /// What is requested (`/admin/users/0000…`).
    pub uri: String,
    pub body: Option<Value>,
    /// A form sent instead of `body`, as `application/x-www-form-urlencoded`.
    pub form: Option<String>,
    /// Where the answer's JSON has random values (JSON pointers): blanked before answers are compared.
    pub varies: &'static [&'static str],
    /// Headers whose values are random (a redirect's `location`, a cookie): blanked before answers are
    /// compared, and the body with them, a redirect's note that repeats its `location`.
    pub vary_headers: &'static [&'static str],
}

impl Probe {
    pub fn new(rule: Rule, method: &'static str, route: &'static str, body: Option<Value>) -> Self {
        Self {
            route,
            rule,
            method,
            uri: route.to_owned(),
            body,
            form: None,
            varies: &[],
            vary_headers: &[],
        }
    }

    pub fn varying(self, varies: &'static [&'static str]) -> Self {
        Self { varies, ..self }
    }

    pub fn varying_headers(self, vary_headers: &'static [&'static str]) -> Self {
        Self { vary_headers, ..self }
    }

    pub fn form(rule: Rule, method: &'static str, route: &'static str, form: String) -> Self {
        Self {
            form: Some(form),
            ..Self::new(rule, method, route, None)
        }
    }

    pub fn at(self, uri: impl Into<String>) -> Self {
        Self {
            uri: uri.into(),
            ..self
        }
    }
}

/// What a method gives the harness.
#[async_trait]
pub trait Part: Send + Sync {
    /// The method, on the harness's store and mailer.
    fn method(&self, store: &Arc<Recording>, mailer: Arc<dyn Mailer>) -> Arc<dyn SignInMethod>;
    /// The second step, if the part is one's: asked after the part's method.
    fn second_step(&self, _store: &Arc<Recording>) -> Option<Arc<dyn SecondStep>> {
        None
    }
    /// A probe of each of its routes, for `email`. A route without one fails the harness.
    fn probes(&self, email: &str) -> Vec<Probe>;
    /// Puts what it keeps into `situation`, for the address's user if it has one; the harness has made
    /// the user, its interval, the allowance and the mailer what the situation says.
    async fn prepare(&self, _situation: Situation, _user: Option<&Account>, _store: &TestStore) {}
}

/// The store, which records the name of each store call before making it.
pub struct Recording {
    pub inner: TestStore,
    calls: Mutex<Vec<&'static str>>,
}

impl Recording {
    pub fn new(inner: TestStore) -> Self {
        Self {
            inner,
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Notes a call: for a store trait of a test's own, implemented on `Recording`.
    pub fn note(&self, call: &'static str) {
        self.calls.lock().unwrap().push(call);
    }

    /// The calls since the last time.
    pub fn take(&self) -> Vec<&'static str> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

/// What says who is invited, noted as a store call is: the host too is asked only after the answer.
#[async_trait]
impl Invitations for Recording {
    async fn invited(&self, _: &str) -> Result<bool, StoreError> {
        self.note("invited");
        Ok(false)
    }
}

/// Each method of a store trait, noted, then passed on to the backend's store (which [`TestStore`] is
/// given the trait for too): the traits' methods are listed as `fn name(arg: Type) -> Answer;`.
#[macro_export]
macro_rules! recorded {
    ($($store:path { $(fn $name:ident($($arg:ident: $ty:ty),*) -> $answer:ty;)* })*) => {$(
        $crate::stored! { $store { $(fn $name($($arg: $ty),*) -> $answer;)* } }
        #[async_trait::async_trait]
        impl $store for $crate::common::leaks::Recording {
            $(async fn $name(&self, $($arg: $ty),*) -> $answer {
                self.note(stringify!($name));
                self.inner.$name($($arg),*).await
            })*
        }
    )*};
}

recorded! {
    Users {
        fn user_by_id(id: Uuid) -> Result<Option<Account>, StoreError>;
        fn user_by_email(email: &str) -> Result<Option<Account>, StoreError>;
        fn list_users(email: &str, after: Option<UserAfter>, limit: u64) -> Result<(Vec<Account>, u64), StoreError>;
        fn create_user(new: NewUser, now: Timestamp, entry: AuditEntry) -> Result<Option<Account>, StoreError>;
        fn update_user(
            id: Uuid,
            change: UserChange,
            most: u32,
            now: Timestamp,
            entry: AuditEntry
        ) -> Result<Changed, StoreError>;
        fn delete_user(id: Uuid, entry: AuditEntry) -> Result<bool, StoreError>;
        fn claim_email(
            id: Uuid,
            now: Timestamp,
            interval: Duration,
            allowed: &(dyn Fn() -> bool + Sync)
        ) -> Result<EmailClaim, StoreError>;
    }
    Identities {
        fn user_by_identity(kind: &str, subject: &str) -> Result<Option<Account>, StoreError>;
        fn identities(user_id: Uuid) -> Result<Vec<Identity>, StoreError>;
        fn add_identity(
            user_id: Uuid,
            kind: &str,
            subject: &str,
            now: Timestamp,
            entry: AuditEntry
        ) -> Result<Option<Identity>, StoreError>;
        fn remove_identity(user_id: Uuid, id: Uuid, entry: AuditEntry) -> Result<Removal, StoreError>;
        fn link_identity(link: Link, grant: Grant, now: Timestamp) -> Result<Option<Linked>, StoreError>;
    }
    Sessions {
        fn session(session_id: Uuid) -> Result<Option<Kept>, StoreError>;
        fn sessions(user_id: Uuid) -> Result<Vec<Kept>, StoreError>;
        fn ticket(token_hash: &Secret<String>) -> Result<Option<Ticket>, StoreError>;
        fn refresh_token_owner(token_hash: &Secret<String>) -> Result<Option<RefreshTokenOwner>, StoreError>;
        fn rotate_refresh_token(
            token_hash: &Secret<String>,
            replacement_hash: &Secret<String>,
            account_role: Option<&str>,
            seen: &aeacus::store::Seen,
            reuse_interval: Duration,
            outlived: Outlived,
            now: Timestamp,
            entry: AuditEntry
        ) -> Result<Rotation, StoreError>;
        fn sign_out(
            user_id: Uuid,
            session_id: Uuid,
            scope: SignOutScope,
            entry: AuditEntry
        ) -> Result<u64, StoreError>;
        fn signed_in_users(made_by: Timestamp, limit: u32) -> Result<Vec<Uuid>, StoreError>;
        fn claim_ended(now: Timestamp, claimed_before: Timestamp, limit: u32) -> Result<Vec<Ended>, StoreError>;
        fn forget_ended(session_ids: &[Uuid]) -> Result<(), StoreError>;
    }
    AuditLog {
        fn record_audit(entry: AuditEntry) -> Result<(), StoreError>;
    }
    Expiry {
        fn delete_expired(expired: Expired, limit: u32) -> Result<u64, StoreError>;
    }
    EmailCodeStore {
        fn save_code(
            request_hash: &Secret<String>,
            user: &Account,
            code_hash: &Secret<String>,
            again: Option<Uuid>,
            now: Timestamp
        ) -> Result<(), StoreError>;
        fn code_attempt(
            request_hash: &Secret<String>,
            session: Option<Uuid>,
            now: Timestamp,
            quiet_before: Timestamp
        ) -> Result<Tried, StoreError>;
        fn redeem_code(
            request_hash: &Secret<String>,
            code_hash: &Secret<String>,
            confirm: bool,
            grant: Grant,
            now: Timestamp
        ) -> Result<Result<Account, NotUsed>, StoreError>;
        fn delete_expired_codes(
            saved_before: Timestamp,
            tried_before: Timestamp,
            limit: u32
        ) -> Result<u64, StoreError>;
    }
    MagicLinkStore {
        fn save_link_token(
            user: &Account,
            confirmation: bool,
            token_hash: &Secret<String>,
            flow: Option<NewFlow>,
            again: Option<Uuid>,
            now: Timestamp,
            entry: Option<AuditEntry>
        ) -> Result<(), StoreError>;
        fn link_token(confirmation: bool, token_hash: &Secret<String>) -> Result<Option<LinkToken>, StoreError>;
        fn redeem_link_token(
            confirmation: bool,
            token_hash: &Secret<String>,
            confirm: bool,
            then: AfterLink,
            now: Timestamp
        ) -> Result<Option<Redeemed>, StoreError>;
        fn try_auth_code(
            auth_code_hash: &Secret<String>,
            verifies: &(dyn Fn(Secret<String>) -> bool + Sync),
            now: Timestamp
        ) -> Result<Option<CodeTry>, StoreError>;
        fn redeem_auth_code(
            auth_code_hash: &Secret<String>,
            grant: Grant,
            now: Timestamp
        ) -> Result<Result<Account, NotUsed>, StoreError>;
        fn delete_expired_links(saved_before: Timestamp, limit: u32) -> Result<u64, StoreError>;
        fn delete_expired_flows(
            unopened_before: Timestamp,
            code_issued_before: Timestamp,
            limit: u32
        ) -> Result<u64, StoreError>;
    }
}

/// What a route answered in a situation, and the store calls made before it answered.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    status: u16,
    /// Every header, none ignored: the router adds none that varies by itself (no `date`, which a
    /// server adds as it writes the answer).
    headers: Vec<(String, HeaderValue)>,
    body: String,
    calls: Vec<&'static str>,
}

/// The core's routes, which the harness walks with the methods'.
fn core_probes() -> Vec<Probe> {
    let user = "/admin/users/00000000-0000-4000-8000-000000000000";
    let identity = "00000000-0000-4000-8000-000000000001";
    let refresh = json!({"refresh_token": "ab".repeat(32)});
    vec![
        Probe::new(Rule::Shape, "GET", "/health", None),
        Probe::new(Rule::Shape, "GET", "/settings", None),
        Probe::new(Rule::Shape, "GET", "/.well-known/jwks.json", None),
        Probe::new(Rule::Proof, "POST", "/session/refresh", Some(refresh)),
        // A token nobody has, of a refresh token's shape and of an access token's.
        Probe::form(
            Rule::Proof,
            "POST",
            "/session/revoke",
            format!("token={}", "ab".repeat(32)),
        ),
        Probe::form(
            Rule::Proof,
            "POST",
            "/session/revoke",
            "token=eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln&token_type_hint=access_token".to_owned(),
        ),
        Probe::new(Rule::Bearer, "DELETE", "/session", None),
        Probe::new(Rule::Bearer, "PATCH", "/me", Some(json!({"user_metadata": {}}))),
        Probe::new(Rule::Admin, "GET", "/admin/users", None),
        Probe::new(
            Rule::Admin,
            "POST",
            "/admin/users",
            Some(json!({"email": "x@example.test"})),
        ),
        Probe::new(Rule::Admin, "GET", "/admin/users/{id}", None).at(user),
        Probe::new(Rule::Admin, "PATCH", "/admin/users/{id}", Some(json!({}))).at(user),
        Probe::new(Rule::Admin, "DELETE", "/admin/users/{id}", None).at(user),
        Probe::new(Rule::Bearer, "GET", "/session", None),
        Probe::new(Rule::Bearer, "DELETE", "/session/{id}", None).at(format!("/session/{identity}")),
        Probe::new(Rule::Bearer, "GET", "/me/identities", None),
        Probe::new(Rule::Bearer, "DELETE", "/me/identities/{id}", None).at(format!("/me/identities/{identity}")),
        Probe::new(Rule::Admin, "GET", "/admin/users/{id}/identities", None).at(format!("{user}/identities")),
        Probe::new(Rule::Admin, "DELETE", "/admin/users/{id}/identities/{identity}", None)
            .at(format!("{user}/identities/{identity}")),
        Probe::new(Rule::Admin, "GET", "/admin/users/{id}/sessions", None).at(format!("{user}/sessions")),
        Probe::new(Rule::Admin, "DELETE", "/admin/users/{id}/sessions", None).at(format!("{user}/sessions")),
        Probe::new(Rule::Admin, "DELETE", "/admin/users/{id}/sessions/{session}", None)
            .at(format!("{user}/sessions/{identity}")),
        Probe::new(Rule::Admin, "DELETE", "/admin/sessions", None),
    ]
}

/// Holds every route of the parts' methods, and the core's, to the rules: what broke them, if any.
/// None when the run has no database of the backend.
pub async fn check(backend: Backend, parts: &[&dyn Part]) -> Option<Result<(), String>> {
    let db = Db::open(backend).await?;
    let email = format!("leak-{}@example.test", Uuid::new_v4().simple());
    let probes: Vec<Probe> = core_probes()
        .into_iter()
        .chain(parts.iter().flat_map(|part| part.probes(&email)))
        .collect();
    let mut failures = Vec::new();

    // Every route registered has a probe, and every probe a route.
    let store = Arc::new(Recording::new(db.store()));
    let registered: BTreeSet<&str> = aeacus::http::routes(server(&store, parts, Situation::NoUser, SignUp::Public))
        .into_iter()
        .map(|(route, _)| route)
        .collect();
    for route in &registered {
        if !probes.iter().any(|probe| probe.route == *route) {
            failures.push(format!("{route}: no probe declared, so it is not checked"));
        }
    }
    for probe in &probes {
        if !registered.contains(probe.route) {
            failures.push(format!("{}: probed, but no such route", probe.route));
        }
    }

    // Sign-up changes what is done after the answer, never the answer: held to it with each kind.
    let kinds = [SignUp::Public, SignUp::Invitation, SignUp::Off];
    for (probe, sign_up) in probes.iter().flat_map(|probe| kinds.map(|kind| (probe, kind))) {
        let name = format!("{} {} (sign-up {sign_up:?})", probe.method, probe.uri);
        let mut seen = Vec::new();
        for situation in SITUATIONS {
            seen.push((situation, send(&db, parts, probe, situation, &email, sign_up).await));
        }
        let (first, answer) = &seen[0];
        for (situation, other) in &seen[1..] {
            let (one, two) = (
                (other.status, &other.headers, &other.body),
                (answer.status, &answer.headers, &answer.body),
            );
            if one != two {
                failures.push(format!(
                    "{name}: answered {one:?} with {situation:?}, {two:?} with {first:?}"
                ));
            }
            if other.calls != answer.calls {
                let (one, two) = (&other.calls, &answer.calls);
                failures.push(format!(
                    "{name}: store calls {one:?} with {situation:?}, {two:?} with {first:?}"
                ));
            }
        }
        for (situation, seen) in &seen {
            let allowed: &[&str] = match &probe.rule {
                Rule::Proof => continue,
                Rule::Shape | Rule::Bearer => &[],
                Rule::Admin => &["record_audit"],
                Rule::Challenge(call) => std::slice::from_ref(call),
            };
            if seen.calls != allowed {
                failures.push(format!(
                    "{name}: the store was asked {:?} before answering, with {situation:?}",
                    seen.calls
                ));
            }
            if matches!(probe.rule, Rule::Bearer | Rule::Admin) && seen.status != 401 {
                failures.push(format!(
                    "{name}: answered {} without a token, with {situation:?}",
                    seen.status
                ));
            }
        }
    }
    Some(if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    })
}

/// A server on `store` with the parts' methods, the mailer failing in that situation.
fn server(store: &Arc<Recording>, parts: &[&dyn Part], situation: Situation, sign_up: SignUp) -> Arc<AuthService> {
    let outbox = Outbox::default();
    outbox
        .broken
        .store(situation == Situation::MailerFailing, Ordering::SeqCst);
    let mailer: Arc<dyn Mailer> = Arc::new(outbox);
    let keys = JwkKeys::from_json(&Secret::new(JWKS.to_owned()), Some(&super::admin_public())).unwrap();
    let mut config = AuthConfig::new(ISSUER, SITE, AUDIENCE);
    config.sign_up = sign_up;
    let required = Required {
        store: store.clone(),
        keys: Arc::new(keys),
        // What the request leaves to do is never run: it comes after the answer, which is all that is judged.
        background: Arc::new(Later::default()),
        notice: notice(mailer.clone()),
    };
    let mut builder = AuthService::builder(config, required);
    if sign_up == SignUp::Invitation {
        builder = builder.invitations(store.clone());
    }
    if let Some(second) = parts.iter().find_map(|part| part.second_step(store)) {
        builder = builder.second_step(second);
    }
    let service = builder
        .methods(parts.iter().map(|part| part.method(store, mailer.clone())))
        .build();
    Arc::new(service.unwrap())
}

/// The probe sent in a situation, on a server of its own.
async fn send(db: &Db, parts: &[&dyn Part], probe: &Probe, situation: Situation, email: &str, sign_up: SignUp) -> Seen {
    let store = Arc::new(Recording::new(db.store()));
    let base = &store.inner;
    if let Some(before) = base.user_by_email(email).await.unwrap() {
        base.delete_user(before.id, entry("probed")).await.unwrap();
    }
    let now = Timestamp::now();
    let user = match situation {
        Situation::NoUser => None,
        _ => {
            let new = NewUser {
                id: Uuid::new_v4(),
                email: email.to_owned(),
                confirmed: situation != Situation::Unconfirmed,
                user_metadata: Json::new(),
                app_metadata: Json::new(),
                ban: match situation {
                    Situation::Banned => Ban::Until(now + Duration::from_hours(1)),
                    Situation::BannedNoEnd => Ban::NoEnd,
                    _ => Ban::None,
                },
                signed_up: false,
            };
            base.create_user(new, now, entry("probed")).await.unwrap()
        }
    };
    if let (Situation::InInterval, Some(user)) = (situation, &user) {
        let claim = base.claim_email(user.id, now, Duration::from_secs(60), &|| true).await;
        assert_eq!(claim.unwrap(), EmailClaim::Claimed);
    }
    for part in parts {
        part.prepare(situation, user.as_ref(), base).await;
    }
    let service = server(&store, parts, situation, sign_up);
    if situation == Situation::AllowanceSpent {
        while service.core().email_limiter.allow(now) {}
    }

    let mut request = Request::builder().method(probe.method).uri(&probe.uri);
    let mut body = probe
        .body
        .as_ref()
        .map_or_else(Body::empty, |body| Body::from(body.to_string()));
    if let Some(form) = &probe.form {
        request = request.header("content-type", "application/x-www-form-urlencoded");
        body = Body::from(form.clone());
    }
    let response = aeacus::http::router(service)
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let calls = store.take();
    let status = response.status().as_u16();
    let mut headers: Vec<(String, HeaderValue)> = response
        .headers()
        .iter()
        .map(|(name, value)| {
            let random = probe.vary_headers.contains(&name.as_str());
            (
                name.to_string(),
                if random {
                    HeaderValue::from_static("")
                } else {
                    value.clone()
                },
            )
        })
        .collect();
    headers.sort_by(|one, two| one.0.cmp(&two.0));
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let mut body = String::from_utf8_lossy(&bytes).into_owned();
    if !probe.vary_headers.is_empty() {
        body.clear();
    }
    if let (false, Ok(mut json)) = (probe.varies.is_empty(), serde_json::from_str::<Value>(&body)) {
        for pointer in probe.varies {
            if let Some(value) = json.pointer_mut(pointer) {
                *value = Value::Null;
            }
        }
        body = json.to_string();
    }
    Seen {
        status,
        headers,
        body,
        calls,
    }
}

// --- the crate's methods' parts -----------------------------------------------------------------------

pub struct EmailCodePart;

/// The request the probes come with.
const REQUEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[async_trait]
impl Part for EmailCodePart {
    fn method(&self, store: &Arc<Recording>, mailer: Arc<dyn Mailer>) -> Arc<dyn SignInMethod> {
        let template = EmailTemplate::new("Your code", "{{ code }}", email_code::VARIABLES).unwrap();
        Arc::new(EmailCode::new(store.clone(), mailer, template, EmailCodeSettings::default()).unwrap())
    }

    fn probes(&self, email: &str) -> Vec<Probe> {
        let (first, again) = (json!({"email": email}), json!({"email": email, "request": REQUEST}));
        let verify = json!({"request": REQUEST, "code": "000000"});
        let mut probes = vec![Probe::new(Rule::Proof, "POST", "/email-code/verify", Some(verify))];
        for route in ["/email-code", "/email-code/resend"] {
            probes.push(Probe::new(Rule::Shape, "POST", route, Some(first.clone())).varying(&["/request"]));
            probes.push(Probe::new(Rule::Shape, "POST", route, Some(again.clone())));
        }
        probes
    }

    /// A user has a code waiting, which the probe's is not; out of tries, it has had them all. Where no
    /// e-mail is sent, the code waits at another's request, and the probe's has none.
    async fn prepare(&self, situation: Situation, user: Option<&Account>, store: &TestStore) {
        let Some(user) = user else { return };
        let unsent = matches!(situation, Situation::InInterval | Situation::AllowanceSpent);
        let request = sha256_hex(&Secret::new(if unsent { "another's" } else { REQUEST }.to_owned()));
        let now = Timestamp::now();
        let hash = Secret::new("0".repeat(64));
        store.save_code(&request, user, &hash, None, now).await.unwrap();
        if situation == Situation::OutOfTries {
            for _ in 0..EmailCodeSettings::default().attempts {
                store.code_attempt(&request, None, now, now).await.unwrap();
            }
        }
    }
}

pub struct MagicLinkPart;

/// A link's token nobody was given, and a PKCE challenge.
const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef01234567";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[async_trait]
impl Part for MagicLinkPart {
    fn method(&self, store: &Arc<Recording>, mailer: Arc<dyn Mailer>) -> Arc<dyn SignInMethod> {
        let template = |subject| EmailTemplate::new(subject, "{{ link }}", magic_link::VARIABLES).unwrap();
        let (sign_in, confirmation) = (template("Sign in"), template("Confirm your address"));
        let settings = MagicLinkSettings::default();
        Arc::new(MagicLink::new(store.clone(), mailer, sign_in, confirmation, settings).unwrap())
    }

    fn probes(&self, email: &str) -> Vec<Probe> {
        let asked =
            json!({"email": email, "code_challenge": CHALLENGE, "code_challenge_method": "S256", "redirect_to": SITE});
        let open = "/magic-link/open";
        let session = json!({"code": "0".repeat(64), "code_verifier": "v".repeat(43)});
        vec![
            Probe::new(Rule::Shape, "POST", "/magic-link", Some(asked.clone())),
            Probe::new(Rule::Shape, "POST", "/magic-link/resend", Some(asked)),
            Probe::new(Rule::Proof, "GET", open, None).at(format!("{open}?token={TOKEN}")),
            Probe::new(Rule::Proof, "GET", open, None).at(format!("{open}?token=pkce_{TOKEN}")),
            Probe::new(Rule::Proof, "POST", "/magic-link/session", Some(session)),
            Probe::new(Rule::Proof, "POST", "/magic-link/verify", Some(json!({"token": TOKEN}))),
            Probe::new(Rule::Admin, "POST", "/admin/magic-links", Some(json!({"email": email}))),
        ]
    }
}
