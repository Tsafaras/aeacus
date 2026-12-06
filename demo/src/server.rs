//! The server: aeacus's API under `/auth/v1`, the pages and their server functions, on one axum
//! router and so one origin. The server functions call the API as a client would, through its
//! router, in the process.

use std::sync::Arc;

use aeacus::core::model::SignedIn;
use aeacus::core::ports::{Background, Mailer, Work};
use aeacus::core::service::{NOTICE_VARIABLES, Notice};
use aeacus::core::template::EmailTemplate;
use aeacus::methods::oidc::Landing;
use aeacus::methods::{email_code, magic_link};
use aeacus::smtp::SmtpMailer;
use aeacus::store::postgres::{self, PgStore};
use aeacus::{
    AuthConfig, AuthError, AuthService, EmailCode, EmailCodeSettings, JwkKeys, MagicLink, MagicLinkSettings, Oidc,
    OidcSettings, PasskeySettings, Passkeys, Provider, Secret, Totp, TotpKeys, TotpSettings,
};
use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, RETRY_AFTER, SET_COOKIE};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Request};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use leptos::prelude::*;
use leptos_axum::{LeptosRoutes, ResponseOptions, generate_route_list};
use rand::TryRng;
use rand::rngs::SysRng;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::app::{App, shell};
use crate::pages;

/// Where the API is mounted.
pub const API: &str = "/auth/v1";
const ACCESS_COOKIE: &str = "demo_access";
const REFRESH_COOKIE: &str = "demo_refresh";
/// The ticket of a first step, while the second waits.
pub const TICKET_COOKIE: &str = "demo_ticket";
/// How long the browser keeps the refresh token: the session itself lasts until it is revoked.
const REFRESH_COOKIE_AGE: i64 = 30 * 86_400;

const CODE_EMAIL: &str = "<p>Your code for {{ site_url }}: <strong>{{ code }}</strong>. \
    It is good for {{ lifetime_minutes }} minutes.</p>";
const LINK_EMAIL: &str = "<p><a href=\"{{ link }}\">Sign in to {{ site_url }}</a>. \
    The link is good for {{ lifetime_minutes }} minutes.</p>";
const CONFIRM_EMAIL: &str = "<p><a href=\"{{ link }}\">Confirm {{ email }}</a> for {{ site_url }}. \
    The link is good for {{ lifetime_minutes }} minutes.</p>";
const NOTICE_EMAIL: &str = "<p>A way in to {{ site_url }} ({{ kind }}) was {{ change }} for {{ email }}.</p>";

/// aeacus's API as the server functions call it, and the site it serves.
#[derive(Clone)]
pub struct Api {
    router: Router,
    pub site: String,
}

impl Api {
    /// POSTs to the API: the answer's JSON (null for no body), or the refusal's `detail` and `code`.
    pub async fn post(&self, path: &str, content_type: &str, body: String) -> Result<Value, String> {
        self.send("POST", path, None, content_type, body).await
    }

    /// Calls the API as the user signed in, with the access token of the request's cookie.
    pub async fn as_user(&self, method: &str, path: &str, body: &Value) -> Result<Value, String> {
        let token = access_token().ok_or("Not signed in.")?;
        self.send(method, path, Some(&token), "application/json", body.to_string())
            .await
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        bearer: Option<&str>,
        content_type: &str,
        body: String,
    ) -> Result<Value, String> {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(CONTENT_TYPE, content_type);
        if let Some(token) = bearer {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        let request = request.body(Body::from(body)).map_err(|error| error.to_string())?;
        let Ok(response) = self.router.clone().oneshot(request).await;
        let ok = response.status().is_success();
        // A 429's wait (RFC 9110 section 10.2.3: seconds here), for the page to show.
        let wait = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .map(|seconds| format!("; try again in {seconds} seconds"))
            .unwrap_or_default();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .map_err(|error| error.to_string())?;
        let answer = if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).map_err(|_| "the answer is not JSON")?
        };
        if ok {
            Ok(answer)
        } else {
            // A refusal is an RFC 9457 problem; a client switches on its `code`.
            let field = |name: &str| answer[name].as_str().unwrap_or_default().to_owned();
            Err(format!("{} ({}){wait}", field("detail"), field("code")))
        }
    }

    pub async fn post_json(&self, path: &str, body: &Value) -> Result<Value, String> {
        self.post(path, "application/json", body.to_string()).await
    }

    /// A cookie for this site: `HttpOnly`, so no script reads a token; `SameSite=Lax`, sent along
    /// when an e-mailed link is opened, not with another site's POST.
    pub fn cookie(&self, name: &str, value: &str, max_age: i64) -> String {
        site_cookie(&self.site, name, value, max_age)
    }

    /// The cookies that keep a session the API answered.
    pub fn session_cookies(&self, session: &Value) -> Vec<String> {
        let token = |name: &str| session[name].as_str().unwrap_or_default().to_owned();
        let lifetime = session["expires_in"].as_i64().unwrap_or_default();
        vec![
            self.cookie(ACCESS_COOKIE, &token("access_token"), lifetime),
            self.cookie(REFRESH_COOKIE, &token("refresh_token"), REFRESH_COOKIE_AGE),
        ]
    }

    /// The cookies a first step's answer is kept in, and the page to go to: the session's, or, for a
    /// user with a second step, the ticket and the page that trades it with a code.
    pub fn after_first_step(&self, answer: &Value) -> (Vec<String>, &'static str) {
        first_step(&self.site, answer)
    }
}

fn site_cookie(site: &str, name: &str, value: &str, max_age: i64) -> String {
    let secure = if site.starts_with("https:") { "; Secure" } else { "" };
    format!("{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}")
}

/// [`Api::after_first_step`], for the site: what the provider's landing needs before there is an `Api`.
fn first_step(site: &str, answer: &Value) -> (Vec<String>, &'static str) {
    let cookie = |name, value: &str, max_age| site_cookie(site, name, value, max_age);
    let lifetime = answer["expires_in"].as_i64().unwrap_or_default();
    match answer["ticket"].as_str() {
        Some(ticket) => (vec![cookie(TICKET_COOKIE, ticket, lifetime)], "/totp"),
        None => {
            let token = |name: &str| answer[name].as_str().unwrap_or_default().to_owned();
            let access = cookie(ACCESS_COOKIE, &token("access_token"), lifetime);
            let refresh = cookie(REFRESH_COOKIE, &token("refresh_token"), REFRESH_COOKIE_AGE);
            (vec![access, refresh], "/session")
        }
    }
}

/// The demo's answer to a browser back from a provider (`GET /oidc/{provider}/landing`): all a host
/// writes to sign in with one, beside the link. A session is kept in the demo's cookies, as every other
/// way in's is, and a refusal is shown on the provider's page.
struct Landed {
    site: String,
}

#[async_trait::async_trait]
impl Landing for Landed {
    async fn landed(&self, outcome: Result<SignedIn, AuthError>, _redirect_to: &str) -> Response {
        match outcome {
            Ok(signed_in) => {
                // The demo's pages after a first step, whatever page the sign-in was started on.
                let (cookies, next) = first_step(&self.site, &signed_in.to_json());
                see_other(next, &cookies)
            }
            Err(error) => {
                let said = format!("{} ({})", error.message, error.code.unwrap_or("refused"));
                see_other(&format!("/google?error={}", encode(&said)), &[])
            }
        }
    }
}

/// The API, in a server function.
pub fn api() -> Result<Api, ServerFnError> {
    use_context::<Api>().ok_or_else(|| ServerFnError::new("the API is not provided"))
}

/// A cookie of the request a server function answers.
pub fn request_cookie(name: &str) -> Option<String> {
    cookie(&use_context::<Parts>()?.headers, name)
}

pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
}

/// Sets a cookie on the answer of a server function.
pub fn set_cookie(cookie: &str) {
    if let (Some(response), Ok(value)) = (use_context::<ResponseOptions>(), HeaderValue::from_str(cookie)) {
        response.append_header(SET_COOKIE, value);
    }
}

pub fn keep_session(api: &Api, session: &Value) {
    for cookie in api.session_cookies(session) {
        set_cookie(&cookie);
    }
}

pub fn forget_session(api: &Api) {
    set_cookie(&api.cookie(ACCESS_COOKIE, "", 0));
    set_cookie(&api.cookie(REFRESH_COOKIE, "", 0));
}

pub fn access_token() -> Option<String> {
    request_cookie(ACCESS_COOKIE).filter(|token| !token.is_empty())
}

pub fn refresh_token() -> Option<String> {
    request_cookie(REFRESH_COOKIE).filter(|token| !token.is_empty())
}

/// An access token's claims, its payload read and not verified: the API verifies it where it is used.
pub fn claims(token: &str) -> Option<Value> {
    let payload = token.split('.').nth(1)?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()
}

/// `n` random octets from the operating system, in base64url.
pub fn random(n: usize) -> Result<String, String> {
    let mut bytes = vec![0u8; n];
    SysRng.try_fill_bytes(&mut bytes).map_err(|_| "no randomness")?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// A query parameter's value, encoded.
pub fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// A 303 to `to`, setting `cookies`.
pub fn see_other(to: &str, cookies: &[String]) -> Response {
    let mut response = Redirect::to(to).into_response();
    for cookie in cookies {
        if let Ok(value) = HeaderValue::from_str(cookie) {
            response.headers_mut().append(SET_COOKIE, value);
        }
    }
    response
}

/// The work a request leaves once answered, on the server's runtime.
struct Tasks;

impl Background for Tasks {
    fn run(&self, work: Work) {
        tokio::spawn(work);
    }
}

pub async fn run() -> Result<(), String> {
    let options = get_configuration(None)
        .map_err(|error| error.to_string())?
        .leptos_options;
    let address = options.site_addr;
    // `localhost` rather than the address bound: the origin the browser, and WebAuthn, see.
    let site = format!("http://localhost:{}", address.port());
    let api = Api {
        router: aeacus::http::router(Arc::new(auth_service(&site).await?)),
        site: site.clone(),
    };
    let app = Router::new()
        .leptos_routes_with_context(
            &options,
            generate_route_list(App),
            {
                let api = api.clone();
                move || provide_context(api.clone())
            },
            {
                let options = options.clone();
                move || shell(options.clone())
            },
        )
        .fallback(leptos_axum::file_and_error_handler(shell))
        .with_state(options)
        .merge(pages::magic_link::routes(api.clone()))
        .nest(API, api.router);
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .map_err(|error| format!("{address}: {error}"))?;
    println!("aeacus demo on {site}");
    axum::serve(listener, app).await.map_err(|error| error.to_string())
}

/// aeacus's ways to sign in (a code, a link, a passkey, and Google if it is set up), and the second step offered, on PostgreSQL,
/// e-mailing through SMTP (Mailpit, locally).
async fn auth_service(site: &str) -> Result<AuthService, String> {
    let pool = postgres::connect(&setting("DATABASE_URL")?, 5)
        .await
        .map_err(|error| format!("PostgreSQL: {error}"))?;
    postgres::migrate(
        &pool,
        &[
            postgres::EMAIL_CODE,
            postgres::MAGIC_LINK,
            postgres::TOTP,
            postgres::PASSKEYS,
            postgres::OIDC,
        ],
    )
    .await
    .map_err(|error| format!("migrations: {error}"))?;
    let store = Arc::new(PgStore::new(pool));
    let mailer: Arc<dyn Mailer> = Arc::new(SmtpMailer::new(&setting("SMTP_URL")?, &setting("MAIL_FROM")?)?);
    let code = EmailCode::new(
        store.clone(),
        mailer.clone(),
        EmailTemplate::new("Your code", CODE_EMAIL, email_code::VARIABLES)?,
        EmailCodeSettings::default(),
    )?;
    let link = MagicLink::new(
        store.clone(),
        mailer.clone(),
        EmailTemplate::new("Sign in", LINK_EMAIL, magic_link::VARIABLES)?,
        EmailTemplate::new("Confirm your address", CONFIRM_EMAIL, magic_link::VARIABLES)?,
        MagicLinkSettings::default(),
    )?;
    // WebAuthn Level 3 section 4 (RP ID): an origin "whose host is localhost and its scheme is http"
    // is allowed, so the RP ID `localhost` works without TLS.
    let mut passkey_settings = PasskeySettings::new("localhost", &[site]);
    passkey_settings.rp_name = "aeacus demo".to_owned();
    let passkeys = Passkeys::new(store.clone(), passkey_settings)?;
    let keys = TotpKeys::new(vec![("demo".to_owned(), totp_key()?)])?;
    let totp = Totp::new(store.clone(), keys, TotpSettings::new("aeacus demo"))?;
    let config = AuthConfig::new(&format!("{site}{API}"), site, &format!("{site}/resources"));
    let mut builder = AuthService::builder(config);
    // Google, when the host has a client of its own there (`demo/.env.example`): registered with the
    // redirection URI `{site}/auth/v1/oidc/google/callback`.
    if let (Some(id), Some(secret)) = (optional("GOOGLE_CLIENT_ID"), optional("GOOGLE_CLIENT_SECRET")) {
        let providers = vec![Provider::google(&id, Secret::new(secret))];
        let landed = Landed { site: site.to_owned() };
        let google = Oidc::new(store.clone(), OidcSettings::new(providers))?.landing(Arc::new(landed));
        builder = builder.method(Arc::new(google));
    }
    builder
        .second_step(Arc::new(totp))
        .store(store)
        .method(Arc::new(code))
        .method(Arc::new(link))
        .method(Arc::new(passkeys))
        .keys(Arc::new(JwkKeys::from_json(&new_signing_key()?, None)?))
        .background(Arc::new(Tasks))
        .notice(Notice {
            mailer,
            template: EmailTemplate::new("Your ways in", NOTICE_EMAIL, NOTICE_VARIABLES)?,
        })
        .build()
}

/// An ES256 key made at each start, as a JWKS: no key is kept in the repository, and an access token
/// of an earlier run is refused (its refresh token still renews).
fn new_signing_key() -> Result<Secret<String>, String> {
    let mut d = [0u8; 32];
    SysRng.try_fill_bytes(&mut d).map_err(|_| "no randomness")?;
    // Out of the curve's range one time in 2^128: told, not retried.
    let key = p256::SecretKey::from_slice(&d).map_err(|_| "the random key is out of range: start again")?;
    // Uncompressed: 0x04, then x and y.
    let point = key.public_key().to_sec1_bytes();
    let (Some(x), Some(y)) = (point.get(1..33), point.get(33..65)) else {
        return Err("the public key is not an uncompressed point".to_owned());
    };
    let jwk = json!({
        "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "key_ops": ["sign", "verify"], "kid": "demo",
        "x": URL_SAFE_NO_PAD.encode(x), "y": URL_SAFE_NO_PAD.encode(y), "d": URL_SAFE_NO_PAD.encode(d),
    });
    Ok(Secret::new(json!([jwk]).to_string()))
}

/// The key the second step's secrets are encrypted under: made at the first start and kept in
/// `demo/target/totp.key` (ignored by git), unlike the signing key, so that an authenticator app's entry
/// outlives a restart. Gone with `cargo clean`: then `docker compose down -v` too.
fn totp_key() -> Result<Secret<[u8; 32]>, String> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/target/totp.key");
    let hex = |byte: &u8| format!("{byte:02x}");
    let kept = std::fs::read_to_string(path).ok().and_then(|text| {
        let bytes = text.trim().as_bytes().chunks(2).map(|pair| {
            let pair = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(pair, 16).ok()
        });
        bytes.collect::<Option<Vec<u8>>>()?.try_into().ok()
    });
    if let Some(key) = kept {
        return Ok(Secret::new(key));
    }
    let mut key = [0u8; 32];
    SysRng.try_fill_bytes(&mut key).map_err(|_| "no randomness")?;
    let text: String = key.iter().map(hex).collect();
    std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/target"))
        .and_then(|()| std::fs::write(path, text))
        .map_err(|error| format!("{path}: {error}"))?;
    Ok(Secret::new(key))
}

/// A setting: the environment's, else the one in `demo/.env`.
fn setting(name: &str) -> Result<String, String> {
    optional(name).ok_or_else(|| format!("{name} is not set: copy demo/.env.example to demo/.env"))
}

/// A setting the demo runs without: None when it is not set, or set to nothing.
fn optional(name: &str) -> Option<String> {
    let set = std::env::var(name).ok().or_else(|| {
        let file = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/.env")).ok()?;
        file.lines()
            .filter_map(|line| line.split_once('='))
            .find(|(key, _)| key.trim() == name)
            .map(|(_, value)| value.trim().to_owned())
    });
    set.filter(|value| !value.is_empty())
}
