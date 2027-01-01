//! The server: aeacus's API under `/auth/v1`, the pages and their server functions, on one axum
//! router and so one origin. The server functions call the API as a client would, through its
//! router, in the process, but for a proof: its method is called itself, and says what it got in a
//! type and not in JSON. The session is kept in aeacus's cookies (`SessionCookies`): its layer
//! is in front of the pages, renews the session and hands a request its access token.

use std::sync::Arc;

use aeacus::cookies::SessionCookies;
use aeacus::core::audit::Origin;
use aeacus::core::error::StoreError;
use aeacus::core::model::{Identity, SignedIn};
use aeacus::core::ports::{Invitations, Mailer};
use aeacus::core::service::{ATTEMPT_VARIABLES, Core, NOTICE_VARIABLES, Notice, Required};
use aeacus::core::template::EmailTemplate;
use aeacus::methods::email_code::VerifyCodeRequest;
use aeacus::methods::oidc::Landing;
use aeacus::methods::{email_code, magic_link};
use aeacus::runtime::Spawn;
use aeacus::smtp::SmtpMailer;
use aeacus::store::postgres::{self, PgStore};
use aeacus::{
    AuthConfig, AuthError, AuthService, EmailCode, EmailCodeSettings, JwkKeys, MagicLink, MagicLinkSettings, Oidc,
    OidcSettings, PasskeySettings, Passkeys, Provider, Secret, SignUp, Totp, TotpKeys, TotpSettings,
};
use axum::Router;
use axum::body::Body;
use axum::handler::Handler;
use std::net::SocketAddr;

use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER, SET_COOKIE, USER_AGENT};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use leptos::prelude::*;
use leptos_axum::{LeptosRoutes, ResponseOptions, generate_route_list};
use rand::TryRng;
use rand::rngs::SysRng;
use serde_json::Value;
use tower::ServiceExt;

use crate::app::{App, shell};
use crate::pages;

/// Where the API is mounted.
pub const API: &str = "/auth/v1";
/// The header the demo writes the connection's address into, as a proxy in front of it would: the one
/// aeacus is told to trust (`AuthConfig::client_address_header`).
const CLIENT_ADDRESS: &str = "x-demo-client-address";
/// The request a code was asked for by: the code is tried with it, and it is sent when asking again.
const CODE_REQUEST_COOKIE: &str = "demo_code_request";

const CODE_EMAIL: &str = "<p>Your code for {{ site_url }}: <strong>{{ code }}</strong>. \
    It is good for {{ lifetime_minutes }} minutes.</p>";
const LINK_EMAIL: &str = "<p><a href=\"{{ link }}\">Sign in to {{ site_url }}</a>. \
    The link is good for {{ lifetime_minutes }} minutes.</p>";
const CONFIRM_EMAIL: &str = "<p><a href=\"{{ link }}\">Confirm {{ email }}</a> for {{ site_url }}. \
    The link is good for {{ lifetime_minutes }} minutes.</p>";
const NOTICE_EMAIL: &str = "<p>How {{ email }} signs in to {{ site_url }} has changed: {{ kind }} was {{ change }}. \
    If this was not you, end your sessions and check your ways in.</p>";
const ATTEMPT_EMAIL: &str = "<p>There was a sign-in attempt at {{ site_url }} for {{ email }}. {{ event }} \
    Method: {{ method }}.</p><p>If this was you, there is nothing to do. If it was not, end your sessions and check \
    your ways in.</p>";

/// aeacus's API as the server functions call it, and the site it serves.
#[derive(Clone)]
pub struct Api {
    router: Router,
    pub site: String,
    pub service: Arc<AuthService>,
    pub methods: Methods,
    /// The session's cookies, and a second step's ticket's: aeacus's, with its own names and attributes.
    pub cookies: SessionCookies,
}

/// The ways in whose proofs the demo takes itself, and the second step.
#[derive(Clone)]
pub struct Methods {
    code: Arc<EmailCode>,
    pub link: Arc<MagicLink>,
    pub passkeys: Arc<Passkeys>,
    pub totp: Arc<Totp>,
}

/// What a browser's request says of where it comes from, which the API keeps with a session: its
/// `User-Agent`, and the address the demo wrote. The API is called in the process, so they are passed on.
fn seen(headers: &HeaderMap) -> HeaderMap {
    let passed_on = [USER_AGENT.as_str(), CLIENT_ADDRESS].into_iter();
    passed_on
        .filter_map(|name| Some((HeaderName::from_static(name), headers.get(name)?.clone())))
        .collect()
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
        for (name, value) in &seen(&headers()) {
            request = request.header(name, value);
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

    /// Asks for a code to be e-mailed, as the user signed in or as anyone, and keeps the `request` it
    /// belongs to in a cookie, never in an address. The browser's earlier one is sent, so that a code sent
    /// again replaces the last, and one not sent (too soon) leaves it.
    pub async fn ask_code(&self, email: &str, signed_in: bool) -> Result<(), String> {
        let body = serde_json::json!({ "email": email, "request": request_cookie(CODE_REQUEST_COOKIE) });
        let answer = if signed_in {
            self.as_user("POST", "/email-code", &body).await?
        } else {
            self.post_json("/email-code", &body).await?
        };
        let request = answer["request"].as_str().unwrap_or_default();
        set_cookie(&self.cookie(CODE_REQUEST_COOKIE, request, 600));
        Ok(())
    }

    /// Where the request a server function answers came from, for the audit log and the session.
    pub fn origin(&self) -> Origin {
        aeacus::http::origin(self.service.config(), &headers())
    }

    /// What a code typed got, with the request the browser asked for it by: for the user signed in, who
    /// proves itself again, or for anyone.
    pub async fn typed_code(&self, code: &str, signed_in: bool) -> Result<SignedIn, String> {
        let asked_by = request_cookie(CODE_REQUEST_COOKIE).ok_or("Ask for a code in this browser first.")?;
        let request = VerifyCodeRequest {
            request: Some(Secret::new(asked_by)),
            code: Some(Secret::new(code.trim().to_owned())),
            account_role: None,
        };
        let (core, bearer) = (self.service.core(), bearer(signed_in)?);
        let proved = self.methods.code.verify(core, self.origin(), request, bearer.as_ref());
        proved.await.map_err(said)
    }

    /// A cookie of the demo's own (a verifier, what a page shows once), never the session's: `HttpOnly`,
    /// so no script reads it; `SameSite=Lax`, sent along when an e-mailed link is opened, not with
    /// another site's POST.
    pub fn cookie(&self, name: &str, value: &str, max_age: i64) -> String {
        let secure = if self.site.starts_with("https:") {
            "; Secure"
        } else {
            ""
        };
        format!("{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}")
    }

    /// What a proof got, kept by aeacus in the cookies of a server function's answer: the page to go to.
    pub async fn keep(&self, signed_in: &SignedIn) -> &'static str {
        let (request, mut kept) = (headers(), HeaderMap::new());
        let keeping = self.cookies.keep(self.service.core(), &request, signed_in, &mut kept);
        keeping.await;
        pass_on(kept);
        page_after(signed_in)
    }
}

/// The demo's page after a proof: the one that asks for the second step, or the session's.
pub fn page_after(signed_in: &SignedIn) -> &'static str {
    match signed_in {
        SignedIn::SecondStep { .. } => "/totp",
        SignedIn::Session(_) | SignedIn::Step { .. } => "/session",
    }
}

/// The cookies aeacus wrote, on the answer of a server function.
fn pass_on(written: HeaderMap) {
    if let Some(response) = use_context::<ResponseOptions>() {
        for cookie in written.get_all(SET_COOKIE) {
            response.append_header(SET_COOKIE, cookie.clone());
        }
    }
}

/// A refusal as the pages show it.
pub fn said(refusal: AuthError) -> String {
    format!("{} ({})", refusal.message, refusal.code.unwrap_or("refused"))
}

/// The demo's answer to a browser back from a provider (`GET /oidc/{provider}/landing`): all a host
/// writes to sign in with one, beside the link. What the sign-in got is kept in aeacus's cookies, as
/// every other way in's is, and a refusal is shown on the provider's page. Who is signed in on the
/// browser is the trait's own to say: the API's routes take the cookies.
struct Landed(SessionCookies);

#[async_trait::async_trait]
impl Landing for Landed {
    async fn landed(
        &self,
        core: &Core,
        headers: &HeaderMap,
        outcome: Result<SignedIn, AuthError>,
        _redirect_to: &str,
    ) -> Response {
        match outcome {
            Ok(signed_in) => {
                // The demo's pages after a first step, whatever page the sign-in was started on.
                let mut response = see_other(page_after(&signed_in), &[]);
                self.0.keep(core, headers, &signed_in, response.headers_mut()).await;
                response
            }
            Err(error) => see_other(&format!("/providers?error={}", encode(&said(error))), &[]),
        }
    }

    async fn linked(
        &self,
        core: &Core,
        headers: &HeaderMap,
        outcome: Result<Identity, AuthError>,
        redirect_to: &str,
    ) -> Response {
        match outcome {
            // The session's page says so, above the user's ways in.
            Ok(added) => {
                let provider = core.provider_of(&added).unwrap_or(&added.kind);
                see_other(&format!("/session?linked={}", encode(provider)), &[])
            }
            Err(error) => self.landed(core, headers, Err(error), redirect_to).await,
        }
    }
}

/// What the demo answers when aeacus asks whether an address may sign up: whether it is in `INVITED`, read
/// again each time, so that one is invited, or no more, without a restart.
struct Invited;

#[async_trait::async_trait]
impl Invitations for Invited {
    async fn invited(&self, email: &str) -> Result<bool, StoreError> {
        let invited = optional("INVITED").unwrap_or_default();
        Ok(invited
            .split(',')
            .any(|address| address.trim().eq_ignore_ascii_case(email)))
    }
}

/// The API, in a server function.
pub fn api() -> Result<Api, ServerFnError> {
    use_context::<Api>().ok_or_else(|| ServerFnError::new("the API is not provided"))
}

/// The headers of the request a server function answers.
pub fn headers() -> HeaderMap {
    use_context::<Parts>().map(|parts| parts.headers).unwrap_or_default()
}

/// A cookie of the demo's own, of the request a server function answers.
pub fn request_cookie(name: &str) -> Option<String> {
    cookie(&headers(), name)
}

pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    aeacus::http::cookie(headers, name).map(Secret::into_inner)
}

/// Sets a cookie on the answer of a server function.
pub fn set_cookie(cookie: &str) {
    if let (Some(response), Ok(value)) = (use_context::<ResponseOptions>(), HeaderValue::from_str(cookie)) {
        response.append_header(SET_COOKIE, value);
    }
}

/// Signs the browser out: its session ended and its cookies cleared, by aeacus. A refusal (a
/// 500) keeps the cookies: the session may still be there, and signing out is tried again.
pub async fn sign_out(api: &Api) -> Result<(), String> {
    let (request, mut cleared) = (headers(), HeaderMap::new());
    let signed_out = api.cookies.sign_out(&api.service, &request, &mut cleared);
    signed_out.await.map_err(|error| error.message)?;
    pass_on(cleared);
    Ok(())
}

/// The access token of the user signed in, which the cookies' layer handed the request as its
/// bearer, renewed if it had run out.
pub fn access_token() -> Option<String> {
    aeacus::http::bearer(&headers()).map(Secret::into_inner)
}

/// The bearer of a proof: the user's token when it proves itself again, none for a sign-in.
pub fn bearer(signed_in: bool) -> Result<Option<Secret<String>>, String> {
    let token = signed_in.then(|| access_token().ok_or("Not signed in.")).transpose()?;
    Ok(token.map(Secret::new))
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

pub async fn run() -> Result<(), String> {
    let options = get_configuration(None)
        .map_err(|error| error.to_string())?
        .leptos_options;
    let address = options.site_addr;
    // `localhost` rather than the address bound: the origin the browser, and WebAuthn, see.
    let site = format!("http://localhost:{}", address.port());
    let cookies = SessionCookies::new(&auth_config(&site));
    let (service, methods) = auth_service(&site, &cookies).await?;
    let service = Arc::new(service);
    let api = Api {
        router: aeacus::http::router(service.clone()),
        site: site.clone(),
        service: service.clone(),
        methods,
        cookies: cookies.clone(),
    };
    let pages = Router::new()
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
        .with_state(options.clone())
        .merge(pages::magic_link::routes(api.clone()));
    // The pages are anyone's: the layer says who is signed in, renews the session and holds a
    // form's POST to the site's own pages. The API takes the cookies too, beside a bearer.
    let app = cookies
        .open(service.clone(), pages)
        .nest(API, cookies.api(service))
        .fallback_service(leptos_axum::file_and_error_handler(shell).with_state(options))
        .layer(axum::middleware::from_fn(client_address));
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .map_err(|error| format!("{address}: {error}"))?;
    println!("aeacus demo on {site}");
    let app = app.into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app).await.map_err(|error| error.to_string())
}

/// What a proxy in front of a host does, since the demo has none: the connection's address written
/// into the header aeacus trusts, in place of whatever the client sent under that name.
async fn client_address(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    if let Ok(address) = HeaderValue::from_str(&peer.ip().to_string()) {
        request.headers_mut().insert(CLIENT_ADDRESS, address);
    }
    next.run(request).await
}

/// aeacus's ways to sign in (a code, a link, a passkey, and the providers set up), and the second step offered, on PostgreSQL,
/// e-mailing through SMTP (Mailpit, locally).
async fn auth_service(site: &str, cookies: &SessionCookies) -> Result<(AuthService, Methods), String> {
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
    passkey_settings.rp_name = Some("aeacus demo".to_owned());
    let passkeys = Passkeys::new(store.clone(), passkey_settings)?;
    let keys = TotpKeys::new(vec![("demo".to_owned(), totp_key()?)])?;
    let totp = Totp::new(store.clone(), keys, TotpSettings::new("aeacus demo"))?;
    let required = Required {
        store: store.clone(),
        // A key made at each start: none is kept in the repository, and an access token of an earlier
        // run is refused (its refresh token still renews).
        keys: Arc::new(JwkKeys::from_json(&JwkKeys::generate()?, None)?),
        // The work a request leaves once answered, on the server's runtime.
        background: Arc::new(Spawn::default()),
        notice: Notice {
            mailer: mailer.clone(),
            template: EmailTemplate::new("Your ways in", NOTICE_EMAIL, NOTICE_VARIABLES)?,
            attempt: EmailTemplate::new("A sign-in attempt", ATTEMPT_EMAIL, ATTEMPT_VARIABLES)?,
        },
    };
    let mut config = auth_config(site);
    let by_invitation = optional("INVITED").is_some();
    if by_invitation {
        config.sign_up = SignUp::Invitation;
    }
    let mut builder = AuthService::builder(config, required);
    if by_invitation {
        builder = builder.invitations(Arc::new(Invited));
    }
    // Each provider the host has a client of its own at (`demo/.env.example`): registered there with
    // the redirection URI `{site}/auth/v1/oidc/{name}/callback`.
    let client = |name: &str| {
        let id = optional(&format!("{name}_CLIENT_ID"))?;
        Some((id, Secret::new(optional(&format!("{name}_CLIENT_SECRET"))?)))
    };
    let mut providers = Vec::new();
    providers.extend(client("GOOGLE").map(|(id, secret)| Provider::google(&id, secret)));
    providers.extend(client("GITLAB").map(|(id, secret)| Provider::gitlab(&id, secret)));
    // GitHub has no ID token: the demo takes its weaker proof again, to show it.
    providers.extend(client("GITHUB").map(|(id, secret)| Provider {
        weak_proof_again: true,
        ..Provider::github(&id, secret)
    }));
    if !providers.is_empty() {
        let landed = Arc::new(Landed(cookies.clone()));
        let oidc = Oidc::new(store.clone(), OidcSettings::new(providers))?.landing(landed);
        builder = builder.method(Arc::new(oidc));
    }
    let methods = Methods {
        code: Arc::new(code),
        link: Arc::new(link),
        passkeys: Arc::new(passkeys),
        totp: Arc::new(totp),
    };
    let service = builder
        .second_step(methods.totp.clone())
        .method(methods.code.clone())
        .method(methods.link.clone())
        .method(methods.passkeys.clone())
        .build()?;
    Ok((service, methods))
}

/// The settings: the defaults, and a session kept with its device's name and its address, for the
/// session page to tell sessions apart.
fn auth_config(site: &str) -> AuthConfig {
    AuthConfig {
        client_address_header: Some(CLIENT_ADDRESS.to_owned()),
        session_device_name: true,
        session_address: true,
        ..AuthConfig::new(&format!("{site}{API}"), site, &format!("{site}/resources"))
    }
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
