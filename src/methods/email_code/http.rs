//! The routes of e-mailed codes.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::{MethodRouter, post};

use super::EmailCode;
use crate::core::service::Core;
use crate::http::{bearer, no_store, origin, parse, respond};

type Of = State<(Arc<EmailCode>, Arc<Core>)>;

pub(super) fn routes(method: Arc<EmailCode>, core: Arc<Core>) -> Vec<(&'static str, MethodRouter)> {
    let state = (method, core);
    vec![
        ("/email-code", post(request).with_state(state.clone())),
        ("/email-code/resend", post(resend).with_state(state.clone())),
        ("/email-code/verify", post(verify).with_state(state)),
    ]
}

/// The answer names the request, which tries its code: never cached (`no_store`).
async fn request(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let from = origin(&core.config, &headers);
    let asked = match (parse(&body), bearer(&headers)) {
        // Signed in, maybe: a code to prove the caller again.
        (Ok(request), Some(bearer)) => method.request_again(&core, from, request, &bearer).await,
        // Nothing is awaited: the answer is made before the address is looked at.
        (parsed, _) => parsed.and_then(|request| method.request(&core, from, request)),
    };
    no_store(respond(asked))
}

async fn resend(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let asked = parse(&body).and_then(|request| method.resend(&core, origin(&core.config, &headers), request));
    no_store(respond(asked))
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
