//! The routes of clients.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, delete, get, post};

use super::{Clients, Form};
use crate::core::error::AuthError;
use crate::core::service::Core;
use crate::http::{
    bearer, done_fresh, no_store, origin, parse, refuse, refuse_stale, refuse_token, respond, respond_fresh,
};

type Of = State<(Arc<Clients>, Arc<Core>)>;

pub(super) fn routes(method: Arc<Clients>, core: Arc<Core>) -> Vec<(&'static str, MethodRouter)> {
    let state = (method, core);
    vec![
        ("/clients/token", post(token).with_state(state.clone())),
        ("/clients", get(list).post(add).with_state(state.clone())),
        ("/clients/{id}", delete(revoke).with_state(state.clone())),
        (
            "/admin/users/{id}/clients",
            get(admin_list).post(admin_add).with_state(state.clone()),
        ),
        (
            "/admin/users/{id}/clients/{client}",
            delete(admin_revoke).with_state(state),
        ),
    ]
}

/// RFC 6749 section 3.2's token endpoint: a form, answered as section 5.1 says, `no-store`, its
/// refusals too.
async fn token(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let issued = async {
        let form = Form::parse(&body)?;
        method.token(&core, origin(&core.config, &headers), &form).await
    };
    no_store(match issued.await {
        Ok(answer) => respond(Ok(answer)),
        Err(error) => refuse_token(error),
    })
}

async fn list(State((method, core)): Of, headers: HeaderMap) -> Response {
    respond(method.list(&core, bearer(&headers).as_ref()).await)
}

async fn add(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let added = async {
        let (from, bearer) = (origin(&core.config, &headers), bearer(&headers));
        method.add(&core, from, parse(&body)?, bearer.as_ref()).await
    };
    match added.await {
        Ok(client) => respond(Ok(client)),
        Err(error) => refuse_stale(&core.config, error),
    }
}

fn done(result: Result<(), AuthError>) -> Response {
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refuse(error),
    }
}

async fn revoke(State((method, core)): Of, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let (from, bearer) = (origin(&core.config, &headers), bearer(&headers));
    done(method.revoke(&core, from, &id, bearer.as_ref()).await)
}

async fn admin_list(State((method, core)): Of, headers: HeaderMap, Path(user): Path<String>) -> Response {
    let listed = async {
        let from = origin(&core.config, &headers);
        core.authorize_admin(from, bearer(&headers).as_ref()).await?;
        method.admin_list(&core, &user).await
    };
    respond(listed.await)
}

async fn admin_add(State((method, core)): Of, headers: HeaderMap, Path(user): Path<String>, body: Bytes) -> Response {
    let added = async {
        let from = origin(&core.config, &headers);
        let by = core.authorize_admin_change(from, bearer(&headers).as_ref()).await?;
        method.admin_add(&core, from, &by, &user, parse(&body)?).await
    };
    respond_fresh(&core.config, added.await)
}

async fn admin_revoke(
    State((method, core)): Of,
    headers: HeaderMap,
    Path((user, client)): Path<(String, String)>,
) -> Response {
    let revoked = async {
        let from = origin(&core.config, &headers);
        let by = core.authorize_admin_change(from, bearer(&headers).as_ref()).await?;
        method.admin_revoke(&core, from, &by, &user, &client).await
    };
    done_fresh(&core.config, revoked.await)
}
