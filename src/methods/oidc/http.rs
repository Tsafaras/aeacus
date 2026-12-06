//! The routes of signing in with a provider.

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::Response;
use axum::routing::{MethodRouter, get, post};

use super::{Answer, AuthorizeRequest, COOKIE as NAME, Oidc, Started, VERIFIER_COOKIE, provider_refused};
use crate::core::error::AuthError;
use crate::core::model::SignedIn;
use crate::core::secret::Secret;
use crate::core::service::Core;
use crate::http::{bearer, no_store, origin, parameter, parse, referer, refuse, refuse_stale, respond, see_other};

type Of = State<(Arc<Oidc>, Arc<Core>)>;

/// The host's answer to a browser that signed in with a provider by `GET /oidc/{provider}/start` and
/// `GET /oidc/{provider}/landing` ([`Oidc::landing`]): the one thing a host that renders its pages on the
/// server writes.
#[async_trait]
pub trait Landing: Send + Sync {
    /// Answers the browser. For a session, typically the host's own cookies and a 303 to `redirect_to`;
    /// for a user with a second step, the ticket kept and the page that asks for the step
    /// ([`SignedIn::SecondStep`]); for a refusal, the host's own page. A refusal of the provider's answer
    /// is one error and a refusal of the code another, each the same whatever the cause.
    ///
    /// `redirect_to` is the page the sign-in was started for, held to the allow list: the site when none
    /// was allowed, or when the provider's answer was refused before its flow was known. The answer is
    /// never cached, and the verifier's cookie is cleared with it.
    async fn landed(&self, outcome: Result<SignedIn, AuthError>, redirect_to: &str) -> Response;
}

type Hosted = State<(Arc<Oidc>, Arc<Core>, Arc<dyn Landing>)>;

pub(super) fn routes(method: Arc<Oidc>, core: Arc<Core>) -> Vec<(&'static str, MethodRouter)> {
    let mut hosted = Vec::new();
    if let Some(landing) = method.landing.clone() {
        let state = (method.clone(), core.clone(), landing);
        hosted.push(("/oidc/{provider}/start", get(start).with_state(state.clone())));
        hosted.push(("/oidc/{provider}/landing", get(land).with_state(state)));
    }
    let state = (method, core);
    let mut routes = vec![
        ("/oidc/{provider}/authorize", get(authorize).with_state(state.clone())),
        ("/oidc/{provider}/callback", get(callback).with_state(state.clone())),
        ("/oidc/session", post(session).with_state(state.clone())),
        (
            "/oidc/{provider}/link",
            post(start_link).get(open_link).with_state(state.clone()),
        ),
        ("/oidc/link", post(finish_link).with_state(state)),
    ];
    routes.extend(hosted);
    routes
}

/// The 303 to the provider, with the cookie that holds the browser's key.
fn to_provider(method: &Oidc, core: &Core, started: Started) -> Response {
    let mut response = see_other(started.location.expose());
    let max_age = method.settings.lifetime.num_seconds();
    if let Some(cookie) = cookie(core, NAME, started.key.expose(), max_age) {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    response
}

/// A cookie of a flow's (the key that ties it to the browser, or the verifier kept for it): sent back
/// only to the providers' routes, only over HTTPS, never to a script, and with a navigation from another
/// site (`Lax`), as the provider's redirect is.
fn cookie(core: &Core, name: &str, value: &str, max_age: i64) -> Option<HeaderValue> {
    let path = Oidc::cookie_path(&core.config);
    let cookie = format!("{name}={value}; Path={path}; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax");
    HeaderValue::from_str(&cookie).ok()
}

/// The 303 to the provider carries the state, and the cookie the browser's key: never cached.
async fn authorize(
    State((method, core)): Of,
    Path(provider): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let request = AuthorizeRequest {
        code_challenge: parameter(&query, "code_challenge").map(Secret::new),
        code_challenge_method: parameter(&query, "code_challenge_method"),
        redirect_to: parameter(&query, "redirect_to"),
    };
    let started = method.authorize(&core, &provider, request, referer(&headers)).await;
    no_store(match started {
        Ok(started) => to_provider(&method, &core, started),
        Err(error) => refuse(error),
    })
}

/// The start token answered is good once: never cached.
async fn start_link(
    State((method, core)): Of,
    Path(provider): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let started = async {
        let (from, bearer) = (origin(&core.config, &headers), bearer(&headers));
        method
            .start_link(&core, from, &provider, parse(&body)?, bearer.as_ref())
            .await
    };
    no_store(match started.await {
        Ok(started) => respond(Ok(started)),
        Err(error) => refuse_stale(&core.config, error),
    })
}

/// As `authorize`: a 303 to the provider with the cookie, or to the site with the callback's refusal.
async fn open_link(
    State((method, core)): Of,
    Path(provider): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let start = parameter(&query, "start").map(Secret::new);
    let from = origin(&core.config, &headers);
    no_store(match method.open_link(&core, from, &provider, start).await {
        Ok(started) => to_provider(&method, &core, started),
        Err(refused) => cleared(&core, see_other(refused.expose())),
    })
}

/// The answer with the browser's key cleared.
fn cleared(core: &Core, response: Response) -> Response {
    without(core, NAME, response)
}

/// The answer with a cookie cleared, beside those it sets.
fn without(core: &Core, name: &str, mut response: Response) -> Response {
    if let Some(cookie) = cookie(core, name, "", 0) {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    response
}

async fn finish_link(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let added = async {
        let (from, bearer) = (origin(&core.config, &headers), bearer(&headers));
        method.finish_link(&core, from, parse(&body)?, bearer.as_ref()).await
    };
    no_store(match added.await {
        Ok(identity) => respond(Ok(serde_json::to_value(identity).unwrap_or_default())),
        Err(error) => refuse_stale(&core.config, error),
    })
}

/// The browser's key, from its cookie.
fn key(headers: &HeaderMap) -> Option<Secret<String>> {
    kept(headers, NAME)
}

/// What a cookie of the request keeps.
fn kept(headers: &HeaderMap, name: &str) -> Option<Secret<String>> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(name)?.strip_prefix('='))
        .map(|value| Secret::new(value.to_owned()))
}

/// The 303 to the landing page carries a code: never cached. The cookie is cleared, whatever the answer.
async fn callback(
    State((method, core)): Of,
    Path(provider): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let answer = Answer {
        code: parameter(&query, "code").map(Secret::new),
        state: parameter(&query, "state").map(Secret::new),
        iss: parameter(&query, "iss"),
        error: parameter(&query, "error"),
    };
    let from = origin(&core.config, &headers);
    let landed = method.answer_landing(&core, from, &provider, answer, key(&headers));
    let response = match (landed.await, &method.landing) {
        // Refused for a browser that started at `start`: the host's page, and no verifier left behind.
        (Err(_), Some(landing)) if kept(&headers, VERIFIER_COOKIE).is_some() => {
            let response = landing.landed(Err(provider_refused()), &core.config.site_url);
            without(&core, VERIFIER_COOKIE, response.await)
        }
        (Ok(location) | Err(location), _) => see_other(location.expose()),
    };
    no_store(cleared(&core, response))
}

/// As `authorize`, with the verifier made here and kept in a cookie of its own for the flow's lifetime.
/// A refusal (no such provider, or one that can't be reached) is the host's to show.
async fn start(
    State((method, core, landing)): Hosted,
    Path(provider): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let (redirect_to, referer) = (parameter(&query, "redirect_to"), referer(&headers));
    let role = parameter(&query, "account_role");
    let started = method.start(&core, &provider, redirect_to.as_deref(), referer, role);
    let started = started.await;
    no_store(match started {
        Ok((started, verifier)) => {
            let mut response = to_provider(&method, &core, started);
            let max_age = method.settings.lifetime.num_seconds();
            if let Some(cookie) = cookie(&core, VERIFIER_COOKIE, verifier.expose(), max_age) {
                response.headers_mut().append(SET_COOKIE, cookie);
            }
            response
        }
        Err(error) => {
            let page = core.landing_page(redirect_to.as_deref(), referer);
            landing.landed(Err(error), &page).await
        }
    })
}

/// The code traded with the verifier of the browser's cookie, and what it came to given to the host.
/// The cookie is cleared, whatever the answer, which is never cached: it sets a session's cookies.
async fn land(
    State((method, core, landing)): Hosted,
    Path(provider): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let code = parameter(&query, "code").map(Secret::new);
    let from = origin(&core.config, &headers);
    let verifier = kept(&headers, VERIFIER_COOKIE);
    let role = parameter(&query, "account_role");
    let outcome = method.land(&core, from, &provider, code, verifier, role).await;
    // Held to the allow list again: the query is the browser's to change.
    let page = core.landing_page(parameter(&query, "redirect_to").as_deref(), None);
    let response = landing.landed(outcome, &page).await;
    no_store(without(&core, VERIFIER_COOKIE, response))
}

async fn session(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let session = match parse(&body) {
        Ok(request) => {
            let (from, bearer) = (origin(&core.config, &headers), bearer(&headers));
            method.trade(&core, from, request, bearer.as_ref()).await
        }
        Err(error) => Err(error),
    };
    no_store(respond(session.map(|session| session.to_json())))
}
