//! The routes of signing in with a provider.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, HeaderValue};
use axum::response::Response;
use axum::routing::{MethodRouter, get, post};

use super::{Answer, AuthorizeRequest, COOKIE as NAME, Oidc, Started};
use crate::core::secret::Secret;
use crate::core::service::Core;
use crate::http::{bearer, no_store, origin, parameter, parse, referer, refuse, refuse_stale, respond, see_other};

type Of = State<(Arc<Oidc>, Arc<Core>)>;

pub(super) fn routes(method: Arc<Oidc>, core: Arc<Core>) -> Vec<(&'static str, MethodRouter)> {
    let state = (method, core);
    vec![
        ("/oidc/{provider}/authorize", get(authorize).with_state(state.clone())),
        ("/oidc/{provider}/callback", get(callback).with_state(state.clone())),
        ("/oidc/session", post(session).with_state(state.clone())),
        (
            "/oidc/{provider}/link",
            post(start_link).get(open_link).with_state(state.clone()),
        ),
        ("/oidc/link", post(finish_link).with_state(state)),
    ]
}

/// The 303 to the provider, with the cookie that holds the browser's key.
fn to_provider(method: &Oidc, core: &Core, started: Started) -> Response {
    let mut response = see_other(started.location.expose());
    let max_age = method.settings.lifetime.num_seconds();
    if let Some(cookie) = cookie(core, started.key.expose(), max_age) {
        response.headers_mut().insert(SET_COOKIE, cookie);
    }
    response
}

/// The cookie that ties the flow to the browser: sent back only to the providers' routes, only over
/// HTTPS, never to a script, and with a navigation from another site (`Lax`), as the provider's
/// redirect is.
fn cookie(core: &Core, value: &str, max_age: i64) -> Option<HeaderValue> {
    let path = Oidc::cookie_path(&core.config);
    let cookie = format!("{NAME}={value}; Path={path}; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax");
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

/// The answer with the cookie cleared.
fn cleared(core: &Core, mut response: Response) -> Response {
    if let Some(cookie) = cookie(core, "", 0) {
        response.headers_mut().insert(SET_COOKIE, cookie);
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
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(NAME)?.strip_prefix('='))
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
    let location = method.callback(&core, from, &provider, answer, key(&headers)).await;
    no_store(cleared(&core, see_other(location.expose())))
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
