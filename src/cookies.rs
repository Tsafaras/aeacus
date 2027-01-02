//! A session kept in the browser's cookies, for a host that renders its pages on the server or whose
//! pages' script must never hold a token: the cookies, what a proof got kept in them, a layer in front
//! of the host's routes, the crate's own routes taking the cookies beside a bearer, and signing out. A
//! host that keeps tokens its own way names none of it, and nothing here runs.
//!
//! The cookies' attributes are RFC 6265's (`HttpOnly`, `Secure`, `Path`, `Max-Age`) and, for
//! `SameSite` and the `__Host-` prefix, those of the draft that is to replace it
//! (draft-ietf-httpbis-rfc6265bis-22, in the RFC Editor's queue), which browsers follow.

use std::collections::HashMap;
use std::fmt::Display;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use jiff::Timestamp;
use tokio::sync::OnceCell;

use crate::core::audit::Origin;
use crate::core::config::AuthConfig;
use crate::core::error::AuthError;
use crate::core::model::{AmrEntry, Session, SignedIn};
use crate::core::secret::{Secret, sha256_hex};
use crate::core::service::{AuthService, Authenticated, Core, RefreshRequest};
use crate::http::{bearer, cookie, from_the_host, no_store, origin, refuse};

/// What a browser takes for one cookie, name and value together (RFC 6265 section 6.1: "at least
/// 4096 bytes per cookie"; OWASP ASVS 5.0, 3.3.5, as guidance).
const LARGEST: usize = 4096;

/// How long the pair a refresh token was renewed for is handed to the requests that come with that
/// same token: long enough for the requests one page makes at once to arrive, and no longer. The
/// crate's own figure: no standard names one.
const AT_ONCE: u64 = 2;

/// The cookie of the way in last used, and how long it is kept: a year, in seconds. The crate's own
/// figure, under the 400 days the cookie draft has browsers stop at (section 5.5).
const LAST_USED: &str = "aeacus_last_used";
const REMEMBERED: u64 = 365 * 86_400;

/// One renewal, and when it was started: what every request that came with its refresh token is given.
struct Renewal {
    started: Timestamp,
    renewed: OnceCell<Result<Session, AuthError>>,
}

/// The session's two cookies, and the one a second step's ticket waits in, as a host names them once and
/// uses them everywhere.
///
/// All are `HttpOnly` (RFC 6265 section 4.1.2.6: no script reads them), `SameSite=Lax` (draft
/// section 4.1.2.7: sent with the host's own requests and with a navigation from elsewhere, as a
/// provider's redirect back is, never with another site's `POST`), and host-only with `Path=/`.
/// Over `https` they are `Secure` and named with the `__Host-` prefix (draft section 4.1.3.2: a
/// browser then takes them only with `Secure`, `Path=/` and no `Domain`, so no other host and no
/// page in the clear sets them). An issuer in the clear is this machine's (the settings allow no
/// other): there they are neither, since a browser may refuse a `Secure` cookie from `http`
/// (section 4.1.2.5: what is secure "is defined by the user agent").
///
/// The access token's cookie and the ticket's last as what they hold does, the refresh token's as long as
/// a session may go unrenewed ([`AuthConfig::session_inactivity`]).
#[derive(Clone)]
pub struct SessionCookies {
    access: String,
    refresh: String,
    ticket: String,
    /// The cookie of the way in last used, for a host that turned it on.
    last_used: Option<String>,
    secure: bool,
    refresh_age: u64,
    refusal: Arc<dyn Fn(AuthError) -> Response + Send + Sync>,
    /// The renewals of the last moments, by the hash of the refresh token each came with.
    renewals: Arc<Mutex<HashMap<String, Arc<Renewal>>>>,
}

/// What a layer does with a request nobody is signed in on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The host's routes for users signed in: refused.
    Guard,
    /// The host's routes for anyone: passed, with nobody named.
    Open,
    /// The crate's routes: passed as it came, for the route to judge.
    Api,
}

type Layered = State<(SessionCookies, Arc<AuthService>, Mode)>;

impl SessionCookies {
    /// The cookies of a service with these settings, named `aeacus_access`, `aeacus_refresh` and
    /// `aeacus_ticket` (`__Host-aeacus_access` and so on over `https`). Made from the settings, not the
    /// service, so that a method's hook ([`crate::methods::oidc::Landing`]) holds them before the
    /// service is built.
    pub fn new(config: &AuthConfig) -> Self {
        let secure = !config.issuer.starts_with("http:");
        let name = |name: &str| {
            if secure {
                format!("__Host-{name}")
            } else {
                name.to_owned()
            }
        };
        Self {
            access: name("aeacus_access"),
            refresh: name("aeacus_refresh"),
            ticket: name("aeacus_ticket"),
            last_used: None,
            secure,
            refresh_age: config.session_inactivity.as_secs(),
            refusal: Arc::new(refuse),
            renewals: Arc::default(),
        }
    }

    /// The same, named by the host: three different names of letters, digits, `-` and `_`. The prefix
    /// is still added over `https`.
    pub fn named(mut self, access: &str, refresh: &str, ticket: &str) -> Result<Self, String> {
        let name = |name: &str| {
            let fits = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            // A prefix of the host's own would promise what these cookies may not have.
            if !fits || name.starts_with("__") {
                return Err(format!("{name:?} is not a cookie's name"));
            }
            Ok(if self.secure {
                format!("__Host-{name}")
            } else {
                name.to_owned()
            })
        };
        if access == refresh || ticket == access || ticket == refresh || [access, refresh, ticket].contains(&LAST_USED)
        {
            return Err("the cookies must have different names".to_owned());
        }
        (self.access, self.refresh, self.ticket) = (name(access)?, name(refresh)?, name(ticket)?);
        Ok(self)
    }

    /// Has [`SessionCookies::keep`] remember the way in each sign-in used, in a cookie of its own
    /// (`aeacus_last_used`), for the sign-in page to mark ([`SessionCookies::last_used`]). Off by
    /// default: it stays for a year and outlives signing out, so whoever opens the browser next sees
    /// which way in was used there, and the host may have to tell its users of it, or ask them.
    pub fn remembering_last_used(mut self) -> Self {
        let prefix = if self.secure { "__Host-" } else { "" };
        self.last_used = Some(format!("{prefix}{LAST_USED}"));
        self
    }

    /// The way in this browser last signed in with, if the host has it remembered
    /// ([`SessionCookies::remembering_last_used`]): a method's name (`email_code`, `magic_link`,
    /// `passkeys`), or `oidc:{provider}`. Only a hint of what to show first. It is what the browser sent,
    /// so any text at all: compare it with the ways in the page offers, and decide nothing else by it.
    pub fn last_used(&self, request: &HeaderMap) -> Option<String> {
        kept(request, self.last_used.as_ref()?).map(Secret::into_inner)
    }

    /// How [`SessionCookies::guard`] refuses a request with nobody signed in: by default the problem
    /// a bearer's route answers (a 401), for an API; for pages, a redirect to the host's sign-in
    /// page. It is never asked when the store could not be asked: that is no sign-out.
    pub fn refusing(mut self, refusal: impl Fn(AuthError) -> Response + Send + Sync + 'static) -> Self {
        self.refusal = Arc::new(refusal);
        self
    }

    /// Sets one of the cookies with an answer, or clears it: nothing, for no time (RFC 6265 section
    /// 5.2.2: a `Max-Age` of zero is a time already past).
    fn put(&self, answer: &mut HeaderMap, name: &str, value: &str, max_age: impl Display) {
        if name.len() + value.len() > LARGEST {
            tracing::warn!(
                name,
                "a session's cookie is larger than a browser takes: it will not be kept"
            );
        }
        let secure = if self.secure { "; Secure" } else { "" };
        let cookie = format!("{name}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}");
        if let Ok(mut cookie) = HeaderValue::from_str(&cookie) {
            cookie.set_sensitive(true);
            answer.append(SET_COOKIE, cookie);
        }
    }

    fn set(&self, answer: &mut HeaderMap, session: &Session) {
        self.put(answer, &self.access, session.access_token.expose(), session.expires_in);
        self.put(answer, &self.refresh, session.refresh_token.expose(), self.refresh_age);
    }

    /// Clears the session's two cookies, never the ticket's: a user may be between its two steps with the
    /// cookies of a session that ended.
    fn clear(&self, answer: &mut HeaderMap) {
        self.put(answer, &self.access, "", 0);
        self.put(answer, &self.refresh, "", 0);
    }

    /// The token that names the session a request's cookies hold: the refresh token, which outlives the
    /// access token and names its session whether it was renewed since or not.
    fn held(&self, request: &HeaderMap) -> Option<Secret<String>> {
        kept(request, &self.refresh).or_else(|| kept(request, &self.access))
    }

    /// Keeps in the browser what a proof got, by whichever way in: for a host's own sign-in routes, and
    /// for [`crate::methods::oidc::Landing::landed`]. `request` is the headers of the request that brought
    /// the proof.
    ///
    /// - **A session**: its cookies are set, and the session the request's own cookies hold is ended,
    ///   whoever's it is: the browser holds one (OWASP ASVS 5.0, 7.2.4, as guidance: a sign-in
    ///   "terminates the current session token"). The ticket's cookie is cleared, and the way in is
    ///   remembered if the host asked for it ([`SessionCookies::remembering_last_used`]).
    /// - **A second step to make**: the ticket is kept for as long as it is good, for
    ///   [`SessionCookies::ticket`]. Nobody is signed in yet, so the session there is, if any, stays.
    /// - **A step added to the session there is**: its cookies stay as they are, and the ticket's is
    ///   cleared.
    ///
    /// The answer is the same whatever the request's cookies hold: a session, one that ended, a made-up
    /// token. It is the same too when the store fails to end the session: the sign-in is done by then, and
    /// stands. The failure is logged, and the session lives until it is ended otherwise, by
    /// [`AuthConfig::session_inactivity`] at the latest.
    pub async fn keep(&self, core: &Core, request: &HeaderMap, signed_in: &SignedIn, answer: &mut HeaderMap) {
        match signed_in {
            SignedIn::SecondStep { ticket, expires_in, .. } => {
                return self.put(answer, &self.ticket, ticket.expose(), expires_in);
            }
            SignedIn::Session(session) => {
                self.set(answer, session);
                // The oldest step: after a second step too, the way in is the first.
                if let (Some(name), Some(first)) = (&self.last_used, session.steps.last()) {
                    self.put(answer, name, way_in(first), REMEMBERED);
                }
                if let Some(token) = self.held(request) {
                    let from = origin(core, request);
                    if let Err(error) = core.revoke(from, &token, Some(session)).await {
                        tracing::error!(%error, "the session a sign-in took the place of could not be ended");
                    }
                }
            }
            SignedIn::Step { .. } => {}
        }
        self.put(answer, &self.ticket, "", 0);
    }

    /// The ticket a first step left in the browser ([`SessionCookies::keep`]), for the second step to send
    /// with its code.
    pub fn ticket(&self, request: &HeaderMap) -> Option<Secret<String>> {
        kept(request, &self.ticket)
    }

    /// Signs out the browser a request came from: its session ended as `POST /session/revoke` ends
    /// one (RFC 7009), and all the cookies cleared with the answer. When the session could not be
    /// ended the cookies are kept, for signing out to be tried again. For a route of the host's
    /// behind [`SessionCookies::guard`] or [`SessionCookies::open`], whose check of where a request
    /// came from it relies on.
    pub async fn sign_out(
        &self,
        service: &AuthService,
        request: &HeaderMap,
        answer: &mut HeaderMap,
    ) -> Result<(), AuthError> {
        if let Some(token) = self.held(request) {
            let from = origin(service.core(), request);
            service.revoke(from, &token).await?;
        }
        self.clear(answer);
        self.put(answer, &self.ticket, "", 0);
        Ok(())
    }

    /// The host's routes for users signed in. A request passes with its caller in its extensions
    /// ([`Authenticated`]) and its access token as its bearer (`Authorization`, for what the host
    /// calls with one); any other is refused ([`SessionCookies::refusing`]). See
    /// [`SessionCookies::open`] for the rules both share.
    pub fn guard<S>(&self, service: Arc<AuthService>, routes: Router<S>) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        routes.layer(from_fn_with_state((self.clone(), service, Mode::Guard), layer))
    }

    /// The host's routes for anyone: as [`SessionCookies::guard`], but a request with nobody signed
    /// in passes, with no [`Authenticated`] and no bearer. The rules of the three layers:
    ///
    /// - **A bearer comes first.** A request with an `Authorization` header is judged by it alone,
    ///   as it is without this layer: its cookies are not read, renewed or cleared.
    /// - **A request that changes something comes from the host's own pages.** One that carries a
    ///   session's cookie with a method that is not safe (RFC 9110 section 9.2.1: any but `GET`,
    ///   `HEAD`, `OPTIONS` and `TRACE`) and does not pass [`from_the_host`] is a 403
    ///   (`cross_site_request`), its cookies left as they are.
    /// - **A session is renewed when its access token ran out** (or its cookie did), as
    ///   `POST /session/refresh` renews one: the refresh token rotated, its reuse detected. The new
    ///   pair is set on the answer. Requests at once with one refresh token are renewed once, and
    ///   each given the same pair, for two seconds, by the instance they reach; past that, the
    ///   rules of reuse hold, as for any client.
    /// - **Cookies that are no good are cleared**, both: a forged token, a client's (`act`), a
    ///   session that ended, a refresh token reused or unknown, a user banned or gone.
    /// - **A request that could not be checked is refused**: when the store cannot be asked the
    ///   answer is the server's failure (a 503), the cookies kept, whichever layer.
    /// - **An answer to a caller its cookies named is not stored**: `Cache-Control: no-store`
    ///   unless the route says otherwise (RFC 9111 section 3.5 keeps a shared cache from reusing an
    ///   answer to a request with `Authorization`, and says nothing of a cookie).
    pub fn open<S>(&self, service: Arc<AuthService>, routes: Router<S>) -> Router<S>
    where
        S: Clone + Send + Sync + 'static,
    {
        routes.layer(from_fn_with_state((self.clone(), service, Mode::Open), layer))
    }

    /// The crate's routes ([`crate::http::router`]) taking the session's cookies beside a bearer,
    /// by the rules of [`SessionCookies::open`]: the cookie's access token is the request's bearer,
    /// and each route judges it as it judges any. With cookies that are no good the route is given
    /// the access token it came with, to say why, and the cookies are cleared.
    pub fn api(&self, service: Arc<AuthService>) -> Router {
        let routes = crate::http::router(service.clone());
        routes.layer(from_fn_with_state((self.clone(), service, Mode::Api), layer))
    }

    /// Who the cookies name: the caller, its access token, and the session when it was renewed.
    async fn caller(
        &self,
        service: &AuthService,
        from: Origin,
        access: Option<&Secret<String>>,
        refresh: Option<Secret<String>>,
    ) -> Result<(Authenticated, Secret<String>, Option<Session>), AuthError> {
        let refused = match (service.authenticate(access).await, access) {
            (Ok(caller), Some(token)) => return Ok((caller, token.clone(), None)),
            (Ok(_), None) => AuthError::internal("Nobody was authenticated"),
            (Err(refused), _) => refused,
        };
        // Renewed only for a token that is missing, has run out, or is not this server's: a
        // client's token, an ended session and a banned user stay refused.
        let renews = matches!(refused.code, Some("token_missing" | "token_invalid"));
        let (true, Some(refresh_token)) = (renews, refresh) else {
            return Err(refused);
        };
        let session = self.renew(service, from, refresh_token).await?;
        let caller = service.authenticate(Some(&session.access_token)).await?;
        Ok((caller, session.access_token.clone(), Some(session)))
    }
}

impl SessionCookies {
    /// Renews a session once for all the requests that come with one refresh token at once. A browser
    /// sends every request of a page with the same cookie, and a refresh token is good once (RFC 9700
    /// section 4.14.2): renewed one by one, all but the first would be reuse, and end the session. So
    /// the first renews, and the others, for [`AT_ONCE`] seconds, are given the pair it got: the same
    /// pair, so whichever answer the browser keeps last, it holds the one live token, and a thief who
    /// sent the cookie in that moment holds it too, and is found out at the next renewal. Kept in this
    /// instance's memory alone: requests at once that reach two instances are the store's to judge.
    async fn renew(&self, service: &AuthService, from: Origin, token: Secret<String>) -> Result<Session, AuthError> {
        let now = service.core().clock.now();
        let renewal = self.renewals.lock().ok().map(|mut renewals| {
            renewals.retain(|_, renewal| renewal.started > now - Duration::from_secs(AT_ONCE));
            let new = || Renewal {
                started: now,
                renewed: OnceCell::new(),
            };
            let key = sha256_hex(&token).into_inner();
            renewals.entry(key).or_insert_with(|| Arc::new(new())).clone()
        });
        let renew = || async {
            let request = RefreshRequest {
                refresh_token: Some(token.clone()),
                account_role: None,
            };
            match service.refresh(from, request).await {
                // Not checked: the next request asks again.
                Err(failed) if failed.is_failure() => Err(failed),
                renewed => Ok(renewed),
            }
        };
        match renewal {
            Some(renewal) => renewal.renewed.get_or_try_init(renew).await?.clone(),
            // The lock is poisoned: each request renews for itself.
            None => renew().await?,
        }
    }
}

/// What a sign-in page calls the way in a step was made by: its method, or the step's `amr` where that
/// says more than the method does (`oidc:google`).
fn way_in(step: &AmrEntry) -> &str {
    let more = step
        .amr
        .strip_prefix(&step.method)
        .is_some_and(|rest| rest.starts_with(':'));
    if more { &step.amr } else { &step.method }
}

/// What a cookie of the request keeps: nothing, for an empty one.
fn kept(request: &HeaderMap, name: &str) -> Option<Secret<String>> {
    cookie(request, name).filter(|value| !value.expose().is_empty())
}

/// `request` with `token` as its bearer.
fn with_bearer(request: &mut Request, token: &Secret<String>) {
    if let Ok(mut bearer) = HeaderValue::from_str(&format!("Bearer {}", token.expose())) {
        bearer.set_sensitive(true);
        request.headers_mut().insert(AUTHORIZATION, bearer);
    }
}

async fn layer(State((cookies, service, mode)): Layered, mut request: Request, next: Next) -> Response {
    let config = service.config();
    if request.headers().contains_key(AUTHORIZATION) {
        if mode == Mode::Api {
            return next.run(request).await;
        }
        return match service.authenticate(bearer(request.headers()).as_ref()).await {
            Ok(caller) => {
                request.extensions_mut().insert(caller);
                next.run(request).await
            }
            Err(failed) if failed.is_failure() => refuse(failed),
            Err(refused) if mode == Mode::Guard => (cookies.refusal)(refused),
            // Nobody's: the route is not handed a bearer that names no one.
            Err(_) => {
                request.headers_mut().remove(AUTHORIZATION);
                next.run(request).await
            }
        };
    }
    let headers = request.headers();
    let [access, refresh] = [&cookies.access, &cookies.refresh].map(|name| kept(headers, name));
    if access.is_none() && refresh.is_none() {
        return match service.authenticate(None).await {
            Err(nobody) if mode == Mode::Guard => (cookies.refusal)(nobody),
            _ => next.run(request).await,
        };
    }
    if !request.method().is_safe() && !from_the_host(config, request.headers()) {
        return refuse(AuthError::forbidden(
            "cross_site_request",
            "A request that changes something with the session's cookies comes from the site's own pages",
        ));
    }
    let from = origin(service.core(), request.headers());
    // What becomes of the cookies: left (None), set anew (a session), or cleared (no session).
    let (response, renewed) = match cookies.caller(&service, from, access.as_ref(), refresh).await {
        Ok((caller, token, renewed)) => {
            with_bearer(&mut request, &token);
            if mode != Mode::Api {
                request.extensions_mut().insert(caller);
            }
            (next.run(request).await, renewed.map(Some))
        }
        // Not checked: never passed, and never taken for a sign-out.
        Err(failed) if failed.is_failure() => return refuse(failed),
        Err(refused) if mode == Mode::Guard => ((cookies.refusal)(refused), Some(None)),
        Err(_) => {
            if let (Mode::Api, Some(token)) = (mode, &access) {
                with_bearer(&mut request, token);
            }
            (next.run(request).await, Some(None))
        }
    };
    let mut response = response;
    // What the route itself did with the cookies stands: a sign-in's new session, a sign-out.
    let named = format!("{}=", cookies.access);
    let set = |value: &HeaderValue| value.as_bytes().starts_with(named.as_bytes());
    if !response.headers().get_all(SET_COOKIE).iter().any(set) {
        match renewed {
            Some(Some(session)) => cookies.set(response.headers_mut(), &session),
            Some(None) => cookies.clear(response.headers_mut()),
            None => {}
        }
    }
    if response.headers().contains_key(CACHE_CONTROL) {
        response
    } else {
        no_store(response)
    }
}
