//! The routes of passkeys.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, patch, post};

use super::Passkeys;
use crate::core::service::Core;
use crate::http::{bearer, no_store, origin, parse, refuse, refuse_stale, respond};

type Of = State<(Arc<Passkeys>, Arc<Core>)>;

pub(super) fn routes(method: Arc<Passkeys>, core: Arc<Core>) -> Vec<(&'static str, MethodRouter)> {
    let state = (method, core);
    vec![
        ("/passkeys/challenge", post(challenge).with_state(state.clone())),
        ("/passkeys/verify", post(verify).with_state(state.clone())),
        ("/passkeys/register", post(register).with_state(state.clone())),
        ("/passkeys", post(add).get(list).with_state(state.clone())),
        ("/passkeys/{id}", patch(rename).with_state(state)),
    ]
}

async fn challenge(State((method, core)): Of) -> Response {
    // A challenge is good once: never kept by a cache for another client.
    no_store(respond(method.challenge(core.clock.now()).await))
}

async fn verify(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let verified = async {
        let (from, bearer) = (origin(&core.config, &headers), bearer(&headers));
        method.verify(&core, from, parse(&body)?, bearer.as_ref()).await
    };
    no_store(respond(verified.await.map(|signed_in| signed_in.to_json())))
}

async fn register(State((method, core)): Of, headers: HeaderMap) -> Response {
    let (from, bearer) = (origin(&core.config, &headers), bearer(&headers));
    no_store(match method.register(&core, from, bearer.as_ref()).await {
        Ok(options) => respond(Ok(options)),
        Err(error) => refuse_stale(&core.config, error),
    })
}

async fn add(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let added = async {
        let (from, bearer) = (origin(&core.config, &headers), bearer(&headers));
        method.add(&core, from, parse(&body)?, bearer.as_ref()).await
    };
    match added.await {
        Ok(passkey) => respond(Ok(passkey)),
        Err(error) => refuse_stale(&core.config, error),
    }
}

async fn list(State((method, core)): Of, headers: HeaderMap) -> Response {
    respond(method.list(&core, bearer(&headers).as_ref()).await)
}

async fn rename(State((method, core)): Of, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    let renamed = async {
        let (from, bearer) = (origin(&core.config, &headers), bearer(&headers));
        method.rename(&core, from, &id, parse(&body)?, bearer.as_ref()).await
    };
    match renamed.await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refuse(error),
    }
}
