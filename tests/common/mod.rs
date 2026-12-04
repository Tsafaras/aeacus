//! What the API's tests share: a database of the run's own with the `auth` schema and a host
//! application's ties, a server on it with the ways to sign in a test names, an outbox for its e-mail,
//! a clock to move, and its callers.

#![allow(dead_code)] // each test binary uses its own part of this

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use aeacus::core::ports::{Background, ClaimsHook, Clock, Email, Mailer, NoHook, Work};
use aeacus::core::redirect::Pattern;
use aeacus::core::service::{NOTICE_VARIABLES, Notice};
use aeacus::core::template::EmailTemplate;
use aeacus::methods::{email_code, magic_link};
use aeacus::store::postgres::{self, PgFunctionHook, PgStore};
use aeacus::{
    AuthConfig, AuthService, EmailCode, EmailCodeSettings, JwkKeys, MagicLink, MagicLinkSettings, SecondStep, Secret,
    SignInMethod,
};
use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{AssertSqlSafe, PgPool};
use tower::ServiceExt;
use uuid::Uuid;

pub mod leaks;
#[cfg(feature = "oidc")]
pub mod provider;
#[cfg(feature = "totp")]
pub mod totp;

// Keys made for these tests alone.
pub const JWKS: &str = r#"[{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","ext":true,
    "key_ops":["sign","verify"],"kid":"test-key",
    "x":"HCkVNR7H6BAdImSpnd73A1TFPisSYhrgQPwwVN8nR-g","y":"AGOWOW9RctX_7OvRkQ1xESoGauEwa9dVuC8M8br1910",
    "d":"pXfD-pIgKMJ-Gk8LFNLVaD5h1FN2URD2Muie43OC5is"}]"#;
pub const PRIVATE_PART: &str = "pXfD-pIgKMJ-Gk8LFNLVaD5h1FN2URD2Muie43OC5is";
/// Someone else's key, under the same name.
pub const STRANGER_JWKS: &str = r#"[{"kty":"EC","crv":"P-256","alg":"ES256","key_ops":["sign"],"kid":"test-key",
    "x":"DPU9aAv_WagO-i9PYJkZkkAGe7mN_hgOSFACamj-2is","y":"A1SwoRdwSDeyHhZxDH6MPFwK1vdFlFfVKyzgnZBWawE",
    "d":"ONSDjAM98yh2A6uSmgELHQVbMLun9cbdb0Dx2WDnku8"}]"#;
pub const ADMIN_SECRET: &str = "the-admin-secret-of-these-tests-0123456789";
pub const ISSUER: &str = "https://auth.example.test/auth/v1";
pub const SITE: &str = "http://localhost:8080";
/// What the host's services call themselves: the tokens' `aud`.
pub const AUDIENCE: &str = "https://api.example.test";
pub const LANDING: &str = "http://localhost:8080/auth/callback";

/// What a host application ties to the auth schema: accounts that go with their user
/// (cascade) or hold on to it (restrict), a trigger on the names in user metadata, and the hook, which
/// keeps names out of tokens, names the user's account of the role its session is for, and refuses a
/// role the user has no account of.
pub const HOST_APPLICATION: &str = r#"
CREATE TABLE public.accounts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    auth_user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
    role text NOT NULL
);
CREATE TABLE public.keepers (auth_user_id uuid NOT NULL REFERENCES auth.users ON DELETE RESTRICT);
CREATE FUNCTION public.names_fit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF length(NEW.user_metadata ->> 'first_name') > 200 THEN
        RAISE EXCEPTION 'a name is 200 characters at most';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER names_fit BEFORE INSERT OR UPDATE OF user_metadata ON auth.users
FOR EACH ROW EXECUTE FUNCTION public.names_fit();
CREATE FUNCTION public.token_hook(event jsonb) RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE
    claims jsonb := event -> 'claims';
    chosen text := event ->> 'account_role';
    account uuid;
BEGIN
    SELECT id INTO account FROM public.accounts WHERE auth_user_id = (event ->> 'user_id')::uuid AND role = chosen;
    IF chosen IS NOT NULL AND account IS NULL THEN
        RETURN jsonb_build_object('error', jsonb_build_object('http_code', 403, 'message', 'No account of this role'));
    END IF;
    claims := claims #- '{user_metadata,first_name}';
    IF account IS NOT NULL THEN
        claims := claims || jsonb_build_object('account_id', account, 'account_role', chosen);
    END IF;
    RETURN jsonb_set(event, '{claims}', claims);
END $$;
-- Hooks that misbehave. This one writes over the claim the user's app_metadata names as `take`, `sub`
-- if none.
CREATE FUNCTION public.hook_takes_over(event jsonb) RETURNS jsonb LANGUAGE sql AS $$
    SELECT jsonb_set(event, ARRAY['claims', coalesce(event #>> '{claims,app_metadata,take}', 'sub')],
        '"00000000-0000-4000-8000-000000000001"') $$;
CREATE FUNCTION public.hook_says_nothing(event jsonb) RETURNS jsonb LANGUAGE sql AS $$ SELECT '{}'::jsonb $$;
CREATE FUNCTION public.hook_breaks(event jsonb) RETURNS jsonb LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'the hook broke'; END $$;
"#;

/// The run's database, made once: its URL, or None when the run has no PostgreSQL.
pub fn database_url() -> Option<&'static str> {
    static URL: OnceLock<Option<String>> = OnceLock::new();
    URL.get_or_init(|| {
        let server = std::env::var("AUTH_TEST_DATABASE_URL")
            .ok()
            .filter(|url| !url.is_empty())?;
        // On a thread and a runtime of its own: tests each have theirs, and this outlives them.
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let admin = PgPool::connect(&server)
                    .await
                    .expect("AUTH_TEST_DATABASE_URL names no reachable server");
                let name = format!("aeacus_test_{}", Uuid::new_v4().simple());
                let stale: Vec<String> =
                    sqlx::query_scalar("SELECT datname FROM pg_database WHERE datname LIKE 'aeacus_test_%'")
                        .fetch_all(&admin)
                        .await
                        .unwrap();
                for old in stale {
                    // An earlier run's, unless it is still running: then it is in use and stays.
                    let _ = sqlx::raw_sql(AssertSqlSafe(format!("DROP DATABASE IF EXISTS {old}")))
                        .execute(&admin)
                        .await;
                }
                sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {name}")))
                    .execute(&admin)
                    .await
                    .unwrap();
                let (base, _) = server.rsplit_once('/').unwrap();
                let url = format!("{base}/{name}");
                let pool = postgres::connect(&url, 2).await.unwrap();
                // An empty database: migrate makes the schema, the core's tables and both methods'.
                let methods = [
                    postgres::EMAIL_CODE,
                    postgres::MAGIC_LINK,
                    #[cfg(feature = "totp")]
                    postgres::TOTP,
                    #[cfg(feature = "passkeys")]
                    postgres::PASSKEYS,
                    #[cfg(feature = "oidc")]
                    postgres::OIDC,
                ];
                assert!(postgres::migrate(&pool, &methods).await.unwrap() >= 3);
                sqlx::raw_sql(HOST_APPLICATION).execute(&pool).await.unwrap();
                url
            })
        })
        .join()
        .ok()
    })
    .as_deref()
}

/// A database of the caller's own, empty, on the run's server: dropped at the next run with the rest.
pub async fn empty_database() -> Option<PgPool> {
    let url = database_url()?;
    let admin = PgPool::connect(url).await.unwrap();
    let name = format!("aeacus_test_{}", Uuid::new_v4().simple());
    sqlx::raw_sql(AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&admin)
        .await
        .unwrap();
    let (base, _) = url.rsplit_once('/').unwrap();
    Some(postgres::connect(&format!("{base}/{name}"), 4).await.unwrap())
}

pub struct TestClock(pub Mutex<DateTime<Utc>>);

impl Clock for TestClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap()
    }
}

#[derive(Default)]
pub struct Outbox {
    pub sent: Mutex<Vec<Email>>,
    pub broken: AtomicBool,
}

#[async_trait]
impl Mailer for Outbox {
    async fn send(&self, email: Email) -> Result<(), String> {
        if self.broken.load(Ordering::SeqCst) {
            return Err("the mail server is away".to_owned());
        }
        self.sent.lock().unwrap().push(email);
        Ok(())
    }
}

/// What requests leave to do once answered, kept for the test to run: after each call, unless `held`.
#[derive(Default)]
pub struct Later {
    pub work: Mutex<Vec<Work>>,
    pub held: AtomicBool,
}

impl Background for Later {
    fn run(&self, work: Work) {
        self.work.lock().unwrap().push(work);
    }
}

/// What asking for a link answers, whoever asks: the settings' defaults.
pub fn link_terms() -> Value {
    json!({"lifetime": 600, "interval": 60})
}

/// What asking for a code answers, whoever asks: the settings' defaults.
pub fn code_terms() -> Value {
    json!({"lifetime": 600, "max_attempts": 5, "interval": 60})
}

pub struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub text: String,
    pub body: Value,
}

impl Answer {
    /// A refusal: an RFC 9457 problem with this status and code, its title the status phrase. Its detail.
    pub fn refused(&self, status: u16, code: &str) -> &str {
        assert_eq!(self.status.as_u16(), status, "{}", self.text);
        assert_eq!(self.body["code"], code, "{}", self.text);
        assert_eq!(self.body["status"], status);
        assert_eq!(self.body["type"], "about:blank");
        assert_eq!(
            self.body["title"],
            self.status.canonical_reason().unwrap(),
            "{}",
            self.text
        );
        assert_eq!(self.headers["content-type"], "application/problem+json");
        self.body["detail"].as_str().unwrap()
    }

    /// Whether the answer says it is never to be cached (RFC 6749 section 5.1).
    pub fn not_stored(&self) -> bool {
        self.headers
            .get("cache-control")
            .is_some_and(|value| value == "no-store")
            && self.headers.get("pragma").is_some_and(|value| value == "no-cache")
    }

    pub fn ok(&self) -> &Value {
        assert_eq!(self.status, StatusCode::OK, "{}", self.text);
        assert_eq!(self.headers["content-type"], "application/json");
        &self.body
    }

    /// Where a redirect lands: the page, its query's parameters and its fragment's.
    pub fn landing(&self) -> (String, HashMap<String, String>, HashMap<String, String>) {
        assert_eq!(self.status, StatusCode::SEE_OTHER, "{}", self.text);
        let location = self.headers["location"].to_str().unwrap();
        let (rest, fragment) = location.split_once('#').unwrap_or((location, ""));
        let (page, query) = rest.split_once('?').unwrap_or((rest, ""));
        let pairs = |text: &str| url::form_urlencoded::parse(text.as_bytes()).into_owned().collect();
        (page.to_owned(), pairs(query), pairs(fragment))
    }
}

pub struct Harness {
    pub app: Router,
    pub service: Arc<AuthService>,
    pub code: Option<Arc<EmailCode>>,
    pub link: Option<Arc<MagicLink>>,
    pub clock: Arc<TestClock>,
    pub outbox: Arc<Outbox>,
    pub later: Arc<Later>,
    pub pool: PgPool,
    pub keys: Arc<JwkKeys>,
}

pub struct User {
    pub id: String,
    pub email: String,
}

pub fn pkce() -> (String, String) {
    let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

pub fn claims_of(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

pub fn hs256(secret: &str, claims: &Value) -> String {
    jsonwebtoken::encode(
        &Header::new(Algorithm::HS256),
        claims,
        &EncodingKey::from_secret(secret.as_bytes()).unwrap(),
    )
    .unwrap()
}

/// The ways to sign in a test's server has.
pub struct Methods {
    pub code: bool,
    pub link: bool,
    /// Methods of the test's own, made on the server's store.
    pub others: fn(&Arc<PgStore>) -> Vec<Arc<dyn SignInMethod>>,
    /// The second step, if the server has one.
    pub second: fn(&Arc<PgStore>) -> Option<Arc<dyn SecondStep>>,
}

impl Methods {
    pub const BOTH: Self = Self {
        code: true,
        link: true,
        others: |_| Vec::new(),
        second: |_| None,
    };
    pub const CODE: Self = Self {
        code: true,
        link: false,
        others: |_| Vec::new(),
        second: |_| None,
    };
    pub const LINK: Self = Self {
        code: false,
        link: true,
        others: |_| Vec::new(),
        second: |_| None,
    };
}

/// The test templates: each e-mail is its code, or its link, alone.
pub const CODE_SUBJECT: &str = "Your code";
pub const LINK_SUBJECT: &str = "Sign in";
pub const CONFIRMATION_SUBJECT: &str = "Confirm your address";
/// The notice of a way in added or removed: its kind and the change, as `passkey added`.
pub const NOTICE_SUBJECT: &str = "Your ways in";

pub fn notice(mailer: Arc<dyn Mailer>) -> Notice {
    let template = EmailTemplate::new(NOTICE_SUBJECT, "{{ kind }} {{ change }}", NOTICE_VARIABLES).unwrap();
    Notice { mailer, template }
}

impl Harness {
    /// A server with both ways to sign in by e-mail.
    pub async fn new() -> Option<Self> {
        Self::with(|_| {}, Some("public.token_hook")).await
    }

    pub async fn with(configure: impl FnOnce(&mut AuthConfig), hook: Option<&str>) -> Option<Self> {
        Self::with_methods(configure, hook, Methods::BOTH).await
    }

    /// A server of the test's own on the run's database, or None when there is none to test against.
    pub async fn with_methods(
        configure: impl FnOnce(&mut AuthConfig),
        hook: Option<&str>,
        methods: Methods,
    ) -> Option<Self> {
        let Some(url) = database_url() else {
            eprintln!("skipped: AUTH_TEST_DATABASE_URL is not set");
            return None;
        };
        let pool = postgres::connect(url, 5).await.unwrap();
        let mut config = AuthConfig::new(ISSUER, SITE, AUDIENCE);
        config.redirect_allow_list = vec![Pattern::new("https://app.example.test/**").unwrap()];
        config.emails_per_hour = 1000;
        // Off unless a test turns it on: with it off, only an admin makes users.
        config.sign_up = false;
        configure(&mut config);
        let clock = Arc::new(TestClock(Mutex::new(Utc::now())));
        let outbox = Arc::new(Outbox::default());
        let keys = Arc::new(
            JwkKeys::from_json(
                &Secret::new(JWKS.to_owned()),
                Some(&Secret::new(ADMIN_SECRET.to_owned())),
            )
            .unwrap(),
        );
        let hook: Arc<dyn ClaimsHook> = match hook {
            Some(function) => Arc::new(PgFunctionHook::new(pool.clone(), function).unwrap()),
            None => Arc::new(NoHook),
        };
        let store = Arc::new(PgStore::new(pool.clone()));
        let later = Arc::new(Later::default());
        let mailer: Arc<dyn Mailer> = outbox.clone();
        let code = methods.code.then(|| {
            let template = EmailTemplate::new(CODE_SUBJECT, "{{ code }}", email_code::VARIABLES).unwrap();
            let settings = EmailCodeSettings::default();
            Arc::new(EmailCode::new(store.clone(), mailer.clone(), template, settings).unwrap())
        });
        let link = methods.link.then(|| {
            let template = |subject| EmailTemplate::new(subject, "{{ link }}", magic_link::VARIABLES).unwrap();
            let (sign_in, confirmation) = (template(LINK_SUBJECT), template(CONFIRMATION_SUBJECT));
            let settings = MagicLinkSettings::default();
            Arc::new(MagicLink::new(store.clone(), mailer.clone(), sign_in, confirmation, settings).unwrap())
        });
        let mut named: Vec<Arc<dyn SignInMethod>> = Vec::new();
        if let Some(code) = &code {
            named.push(code.clone());
        }
        if let Some(link) = &link {
            named.push(link.clone());
        }
        named.extend((methods.others)(&store));
        let time = clock.clone();
        let notice = notice(mailer.clone());
        let mut builder = AuthService::builder(config);
        if let Some(second) = (methods.second)(&store) {
            builder = builder.second_step(second);
        }
        let service = builder
            .store(store)
            .methods(named)
            .clock(time)
            .keys(keys.clone())
            .hook(hook)
            .background(later.clone())
            .notice(notice)
            .build()
            .unwrap();
        let service = Arc::new(service);
        Some(Self {
            app: aeacus::http::router(service.clone()),
            service,
            code,
            link,
            clock,
            outbox,
            later,
            pool,
            keys,
        })
    }

    /// Runs what the requests so far left to do.
    pub async fn finish_work(&self) {
        let work = std::mem::take(&mut *self.later.work.lock().unwrap());
        for work in work {
            work.await;
        }
    }

    pub fn advance(&self, seconds: i64) {
        *self.clock.0.lock().unwrap() += Duration::seconds(seconds);
    }

    pub fn admin_key(&self) -> String {
        hs256(
            ADMIN_SECRET,
            &json!({"role": "service_role", "exp": self.clock.now().timestamp() + 86_400}),
        )
    }

    pub async fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Option<&str>) -> Answer {
        let mut request = Request::builder().method(method).uri(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request
            .body(body.map_or_else(Body::empty, |body| Body::from(body.to_owned())))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let (status, headers) = (response.status(), response.headers().clone());
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        if !self.later.held.load(Ordering::SeqCst) {
            self.finish_work().await;
        }
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let body = serde_json::from_str(&text).unwrap_or(Value::Null);
        Answer {
            status,
            headers,
            text,
            body,
        }
    }

    pub async fn call(&self, method: &str, path: &str, body: Value) -> Answer {
        self.send(method, path, &[], Some(&body.to_string())).await
    }

    pub async fn as_user(&self, token: &str, method: &str, path: &str, body: Value) -> Answer {
        self.send(
            method,
            path,
            &[("authorization", &format!("Bearer {token}"))],
            Some(&body.to_string()),
        )
        .await
    }

    pub async fn admin(&self, method: &str, path: &str, body: Value) -> Answer {
        self.as_user(&self.admin_key(), method, path, body).await
    }

    pub async fn user(&self, attributes: Value) -> User {
        let email = format!("test-{}@example.test", Uuid::new_v4().simple());
        let mut body = json!({"email": email, "confirmed": true});
        body.as_object_mut()
            .unwrap()
            .extend(attributes.as_object().cloned().unwrap_or_default());
        let created = self.admin("POST", "/admin/users", body).await;
        User {
            id: created.ok()["id"].as_str().unwrap().to_owned(),
            email,
        }
    }

    /// An admin's link for a user, e-mailed to nobody.
    pub async fn generate(&self, user: &User) -> Value {
        self.admin("POST", "/admin/magic-links", json!({"email": user.email}))
            .await
            .ok()
            .clone()
    }

    /// An admin's link's token posted for a session.
    pub async fn verify_link(&self, token: &Value) -> Answer {
        self.call("POST", "/magic-link/verify", json!({"token": token})).await
    }

    /// A session without an e-mail: an admin's link, verified by its token.
    pub async fn sign_in(&self, user: &User) -> Value {
        let link = self.generate(user).await;
        self.verify_link(&link["token"]).await.ok().clone()
    }

    /// The same, for a role: the session, or the hook's refusal.
    pub async fn sign_in_as(&self, user: &User, role: &str) -> Answer {
        let link = self.generate(user).await;
        let body = json!({"token": link["token"], "account_role": role});
        self.call("POST", "/magic-link/verify", body).await
    }

    /// A session renewed for a role, which it is for from then on.
    pub async fn refresh_as(&self, refresh_token: &Value, role: &str) -> Answer {
        self.call(
            "POST",
            "/session/refresh",
            json!({"refresh_token": refresh_token, "account_role": role}),
        )
        .await
    }

    pub async fn refresh(&self, refresh_token: &Value) -> Answer {
        self.call("POST", "/session/refresh", json!({"refresh_token": refresh_token}))
            .await
    }

    /// `POST /session/revoke` with this form (RFC 7009 section 2.1).
    pub async fn revoke(&self, form: &str) -> Answer {
        let form_type = ("content-type", "application/x-www-form-urlencoded");
        self.send("POST", "/session/revoke", &[form_type], Some(form)).await
    }

    /// Asks for a link as an app does: with PKCE, to land at its page.
    pub async fn ask_link(&self, email: &str, challenge: &str) -> Answer {
        let body = json!({"email": email, "code_challenge": challenge, "code_challenge_method": "S256", "redirect_to": LANDING});
        self.call("POST", "/magic-link", body).await
    }

    /// Asks for a code as the app does.
    pub async fn ask_code(&self, email: &str) -> Answer {
        self.call("POST", "/email-code", json!({"email": email})).await
    }

    /// The last e-mail to an address.
    pub fn last_to(&self, email: &str) -> Email {
        let sent = self.outbox.sent.lock().unwrap();
        let message = sent.iter().rev().find(|message| message.to == email);
        message.expect("no e-mail").clone()
    }

    /// The code of the last e-mail to an address (the test template is the code alone).
    pub fn code_to(&self, email: &str) -> String {
        let message = self.last_to(email);
        assert_eq!(message.subject, CODE_SUBJECT);
        message.html.expose().clone()
    }

    /// A code typed, as the app sends it.
    pub async fn verify_code(&self, email: &str, code: &str) -> Answer {
        self.call("POST", "/email-code/verify", json!({"email": email, "code": code}))
            .await
    }

    /// The path and query of the last link e-mailed to an address (the test template is the link alone,
    /// HTML-escaped).
    pub fn link_to(&self, email: &str) -> String {
        let message = self.last_to(email);
        assert_ne!(message.subject, CODE_SUBJECT);
        let link = message.html.expose().replace("&amp;", "&");
        link.strip_prefix(ISSUER)
            .expect("a link starts at the issuer")
            .to_owned()
    }

    pub fn emails_to(&self, email: &str) -> usize {
        self.outbox
            .sent
            .lock()
            .unwrap()
            .iter()
            .filter(|message| message.to == email)
            .count()
    }

    pub async fn open(&self, link: &str) -> Answer {
        self.send("GET", link, &[], None).await
    }

    pub async fn exchange(&self, code: &str, verifier: &str) -> Answer {
        self.call(
            "POST",
            "/magic-link/session",
            json!({"code": code, "code_verifier": verifier}),
        )
        .await
    }

    /// A link asked for and opened: the code it landed with, and the verifier.
    pub async fn opened_link(&self, user: &User) -> (String, String) {
        let (verifier, challenge) = pkce();
        assert_eq!(self.ask_link(&user.email, &challenge).await.ok(), &link_terms());
        let (_, query, _) = self.open(&self.link_to(&user.email)).await.landing();
        (query["code"].clone(), verifier)
    }

    /// The audit entries about a user (by its id) or about an address no user has: each entry's
    /// payload, with the address it was recorded from as `ip`.
    pub async fn audit(&self, who: &str) -> Vec<Value> {
        sqlx::query_scalar(
            "SELECT payload::jsonb || jsonb_build_object('ip', ip_address) FROM audit_log_entries \
             WHERE payload ->> 'user_id' = $1 OR payload ->> 'email' = $1 ORDER BY created_at",
        )
        .bind(who)
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }

    /// What the entries about a user say happened: each action, with its reason after a colon.
    pub async fn audited(&self, who: &str) -> Vec<String> {
        let mut said: Vec<String> = self
            .audit(who)
            .await
            .iter()
            .map(|entry| match entry["reason"].as_str() {
                Some(reason) => format!("{}:{reason}", entry["action"].as_str().unwrap()),
                None => entry["action"].as_str().unwrap().to_owned(),
            })
            .collect();
        said.sort();
        said
    }

    /// The same, but for the user's creation by the admin.
    pub async fn told(&self, who: &str) -> Vec<String> {
        let mut said = self.audited(who).await;
        said.retain(|said| said != "user_created");
        said
    }

    pub async fn add_account(&self, user: &User, role: &str) -> String {
        let id: Uuid =
            sqlx::query_scalar("INSERT INTO public.accounts (auth_user_id, role) VALUES ($1::uuid, $2) RETURNING id")
                .bind(&user.id)
                .bind(role)
                .fetch_one(&self.pool)
                .await
                .unwrap();
        id.to_string()
    }
}

#[macro_export]
macro_rules! harness {
    () => {
        match $crate::common::Harness::new().await {
            Some(harness) => harness,
            None => return,
        }
    };
    ($configure:expr, $hook:expr) => {
        match $crate::common::Harness::with($configure, $hook).await {
            Some(harness) => harness,
            None => return,
        }
    };
    ($configure:expr, $hook:expr, $methods:expr) => {
        match $crate::common::Harness::with_methods($configure, $hook, $methods).await {
            Some(harness) => harness,
            None => return,
        }
    };
}
