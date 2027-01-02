//! The routes of the second step by an authenticator app.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, delete, get, post};

use super::{Totp, Verified};
use crate::core::service::Core;
use crate::http::{bearer, no_store, origin, parse, refuse, refuse_stale, respond};

type Of = State<(Arc<Totp>, Arc<Core>)>;

pub(super) fn routes(method: Arc<Totp>, core: Arc<Core>) -> Vec<(&'static str, MethodRouter)> {
    let state = (method, core);
    vec![
        ("/totp", get(status).with_state(state.clone())),
        ("/totp/enroll", post(enroll).with_state(state.clone())),
        ("/totp/verify", post(verify).with_state(state.clone())),
        ("/totp/recovery-codes", post(recovery_codes).with_state(state.clone())),
        ("/totp/disable", post(disable).with_state(state.clone())),
        ("/admin/users/{id}/totp", delete(admin_remove).with_state(state)),
    ]
}

async fn enroll(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let enrolled = async {
        let (from, bearer) = (origin(&core, &headers), bearer(&headers));
        method.enroll(&core, from, parse(&body)?, bearer.as_ref()).await
    };
    // A secret is answered here: never stored, and neither is its refusal.
    no_store(match enrolled.await {
        Ok(secret) => respond(Ok(secret)),
        Err(error) => refuse_stale(&core.config, error),
    })
}

async fn verify(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let verified = async {
        let (from, bearer) = (origin(&core, &headers), bearer(&headers));
        method.verify(&core, from, parse(&body)?, bearer.as_ref()).await
    };
    let answer = |verified: Verified| {
        let mut answer = verified.signed_in.to_json();
        if let Some(codes) = verified.recovery_codes {
            answer["recovery_codes"] = codes.iter().map(|code| code.expose().as_str()).collect();
        }
        answer
    };
    no_store(respond(verified.await.map(answer)))
}

async fn status(State((method, core)): Of, headers: HeaderMap) -> Response {
    respond(method.status(&core, bearer(&headers).as_ref()).await)
}

async fn recovery_codes(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let renewed = async {
        let (from, bearer) = (origin(&core, &headers), bearer(&headers));
        method
            .renew_recovery_codes(&core, from, parse(&body)?, bearer.as_ref())
            .await
    };
    no_store(match renewed.await {
        Ok(codes) => respond(Ok(codes)),
        Err(error) => refuse_stale(&core.config, error),
    })
}

async fn disable(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let disabled = async {
        let (from, bearer) = (origin(&core, &headers), bearer(&headers));
        method.disable(&core, from, parse(&body)?, bearer.as_ref()).await
    };
    no_store(match disabled.await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refuse_stale(&core.config, error),
    })
}

async fn admin_remove(State((method, core)): Of, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let removed = async {
        let from = origin(&core, &headers);
        core.authorize_admin(from, bearer(&headers).as_ref()).await?;
        method.admin_remove(&core, from, &id).await
    };
    match removed.await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refuse(error),
    }
}
