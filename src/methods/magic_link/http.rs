//! The routes of magic links.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::header::{CONTENT_TYPE, LOCATION};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, get, post};

use super::MagicLink;
use crate::core::error::AuthError;
use crate::core::secret::Secret;
use crate::core::service::Core;
use crate::http::{bearer, no_store, origin, parameter, parse, referer, refuse, respond};

type Of = State<(Arc<MagicLink>, Arc<Core>)>;

pub(super) fn routes(method: Arc<MagicLink>, core: Arc<Core>) -> Vec<(&'static str, MethodRouter)> {
    let public = method.is_public();
    let state = (method, core);
    let mut routes = vec![
        ("/magic-link/verify", post(verify).with_state(state.clone())),
        ("/admin/magic-links", post(generate).with_state(state.clone())),
    ];
    if public {
        routes.extend([
            ("/magic-link", post(request).with_state(state.clone())),
            ("/magic-link/resend", post(resend).with_state(state.clone())),
            ("/magic-link/open", get(open).with_state(state.clone())),
            ("/magic-link/session", post(session).with_state(state)),
        ]);
    }
    routes
}

async fn request(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    // Nothing is awaited: the answer is made before the address is looked at.
    let from = origin(&core.config, &headers);
    respond(parse(&body).and_then(|request| method.request(&core, from, request, referer(&headers))))
}

async fn resend(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let from = origin(&core.config, &headers);
    respond(parse(&body).and_then(|request| method.resend(&core, from, request, referer(&headers))))
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

/// The 303 carries a code in its location: never cached, nor its refusals (`no_store`).
async fn open(State((method, core)): Of, headers: HeaderMap, RawQuery(query): RawQuery) -> Response {
    no_store(opened(method, core, headers, query).await)
}

async fn opened(method: Arc<MagicLink>, core: Arc<Core>, headers: HeaderMap, query: Option<String>) -> Response {
    let confirmation = match parameter(&query, "confirmation").as_deref() {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => return refuse(AuthError::validation("confirmation is true or false")),
    };
    let opened = method
        .open(
            &core,
            origin(&core.config, &headers),
            parameter(&query, "token").map(Secret::new),
            confirmation,
            parameter(&query, "redirect_to").as_deref(),
            referer(&headers),
        )
        .await;
    let location = match opened {
        Ok(location) => location,
        Err(error) => return refuse(error),
    };
    let Ok(header) = HeaderValue::from_str(location.expose()) else {
        return refuse(AuthError::internal("The landing page is not a URL"));
    };
    let body = format!("<a href=\"{}\">See Other</a>.\n", html_escape(location.expose()));
    let content_type = HeaderValue::from_static("text/html; charset=utf-8");
    (
        StatusCode::SEE_OTHER,
        [(LOCATION, header), (CONTENT_TYPE, content_type)],
        body,
    )
        .into_response()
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

async fn verify(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let session = match parse(&body) {
        Ok(request) => {
            let (from, bearer) = (origin(&core.config, &headers), bearer(&headers));
            method.verify(&core, from, request, bearer.as_ref()).await
        }
        Err(error) => Err(error),
    };
    no_store(respond(session.map(|session| session.to_json())))
}

async fn generate(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let generated = async {
        let from = origin(&core.config, &headers);
        core.authorize_admin(from, bearer(&headers).as_ref()).await?;
        Ok(method.generate(&core, from, parse(&body)?).await?.to_json())
    };
    no_store(respond(generated.await))
}
