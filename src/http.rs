//! The HTTP API as an axum `Router` a host can serve or nest: its routes, statuses, headers and bodies.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, REFERER};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::core::audit::Origin;
use crate::core::error::AuthError;
use crate::core::secret::Secret;
use crate::core::service::AuthService;

type Service = State<Arc<AuthService>>;

/// A refusal's code, beside its body: what a log may record of a response.
const ERROR_CODE: HeaderName = HeaderName::from_static("x-auth-error-code");

/// The routes, relative to wherever the host puts them (behind `/auth/v1`, say).
pub fn router(service: Arc<AuthService>) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/settings", get(settings))
        .route("/.well-known/jwks.json", get(jwks))
        .route("/otp", post(otp))
        .route("/resend", post(resend))
        .route("/verify", get(open_link).post(verify))
        .route("/token", post(token))
        .route("/user", put(update_user))
        .route("/logout", post(logout))
        .route("/admin/users", get(admin_list_users).post(admin_create_user))
        .route(
            "/admin/users/{id}",
            get(admin_get_user).put(admin_update_user).delete(admin_delete_user),
        )
        .route("/admin/generate_link", post(admin_generate_link))
        .with_state(service)
}

fn answer(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        body.to_string(),
    )
        .into_response()
}

fn refuse(error: AuthError) -> Response {
    let status = StatusCode::from_u16(error.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let code = error.code.unwrap_or(if error.status == 500 {
        "unexpected_failure"
    } else {
        "unknown"
    });
    let mut response = if let Some(database) = &error.database {
        // PostgreSQL's own error, in a shape of its own: its SQLSTATE as `code`.
        let mut body = json!({"code": database.code, "message": database.message});
        for (name, value) in [("hint", &database.hint), ("detail", &database.detail)] {
            if let Some(value) = value.as_deref().filter(|value| !value.is_empty()) {
                body[name] = value.into();
            }
        }
        answer(status, &body)
    } else {
        answer(
            status,
            &json!({"code": error.status, "error_code": code, "msg": error.message}),
        )
    };
    if let Some(code) = error.code {
        response
            .headers_mut()
            .insert(ERROR_CODE, HeaderValue::from_static(code));
    }
    response
}

fn respond(result: Result<Value, AuthError>) -> Response {
    match result {
        Ok(body) => answer(StatusCode::OK, &body),
        Err(error) => refuse(error),
    }
}

/// A request's JSON body: unknown fields ignored, absent ones unset.
fn parse<T: DeserializeOwned>(body: &Bytes) -> Result<T, AuthError> {
    // `null` sets nothing, as in Go.
    let body: &[u8] = if body.trim_ascii() == b"null" { b"{}" } else { body };
    serde_json::from_slice(body)
        .map_err(|error| AuthError::bad_request("bad_json", format!("Could not parse request body as JSON: {error}")))
}

fn bearer(headers: &HeaderMap) -> Option<Secret<String>> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))?;
    (!token.is_empty() && !token.contains(char::is_whitespace)).then(|| Secret::new(token.to_owned()))
}

fn parameter(query: &Option<String>, name: &str) -> Option<String> {
    let query = query.as_deref()?;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// Where the request came from: the address in the header the host trusts for it, if it names one. Of a
/// list, the last address, which is the one the nearest proxy wrote. Anything that is not an address is
/// no address.
fn origin(service: &AuthService, headers: &HeaderMap) -> Origin {
    let address = service.config().client_address_header.as_deref().and_then(|header| {
        let value = headers.get(header)?.to_str().ok()?;
        value.rsplit(',').next()?.trim().parse().ok()
    });
    Origin { address }
}

fn referer(headers: &HeaderMap) -> Option<&str> {
    headers.get(REFERER)?.to_str().ok()
}

async fn health(State(service): Service) -> Response {
    answer(StatusCode::OK, &service.health())
}

async fn settings(State(service): Service) -> Response {
    answer(StatusCode::OK, &service.settings())
}

async fn jwks(State(service): Service) -> Response {
    let mut response = answer(StatusCode::OK, &service.jwks());
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("public, max-age=600"));
    response
}

async fn otp(State(service): Service, headers: HeaderMap, RawQuery(query): RawQuery, body: Bytes) -> Response {
    let redirect_to = parameter(&query, "redirect_to");
    // Nothing is awaited: the answer is made before the address is looked at.
    let asked = parse(&body).and_then(|request| {
        service.request_link(
            origin(&service, &headers),
            request,
            redirect_to.as_deref(),
            referer(&headers),
        )
    });
    respond(asked)
}

async fn resend(State(service): Service, headers: HeaderMap, RawQuery(query): RawQuery, body: Bytes) -> Response {
    let redirect_to = parameter(&query, "redirect_to");
    let asked = parse(&body).and_then(|request| {
        service.resend(
            origin(&service, &headers),
            request,
            redirect_to.as_deref(),
            referer(&headers),
        )
    });
    respond(asked)
}

async fn verify(State(service): Service, headers: HeaderMap, body: Bytes) -> Response {
    let session = match parse(&body) {
        Ok(request) => service.verify(origin(&service, &headers), request).await,
        Err(error) => Err(error),
    };
    respond(session.map(|session| session.to_json()))
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

async fn open_link(State(service): Service, headers: HeaderMap, RawQuery(query): RawQuery) -> Response {
    let verification_type = parameter(&query, "type");
    let token = parameter(&query, "token").map(Secret::new);
    let redirect_to = parameter(&query, "redirect_to");
    let opened = service
        .open_link(
            origin(&service, &headers),
            verification_type.as_deref(),
            token,
            redirect_to.as_deref(),
            referer(&headers),
        )
        .await;
    let location = match opened {
        Ok(location) => location,
        Err(error) => return refuse(error),
    };
    // As Go's `http.Redirect` answers.
    let Ok(header) = HeaderValue::from_str(location.expose()) else {
        return refuse(AuthError::internal(
            "Unexpected failure, please check server logs for more information",
        ));
    };
    let body = format!("<a href=\"{}\">See Other</a>.\n\n", html_escape(location.expose()));
    let content_type = HeaderValue::from_static("text/html; charset=utf-8");
    (
        StatusCode::SEE_OTHER,
        [(LOCATION, header), (CONTENT_TYPE, content_type)],
        body,
    )
        .into_response()
}

async fn token(State(service): Service, headers: HeaderMap, RawQuery(query): RawQuery, body: Bytes) -> Response {
    let grant_type = parameter(&query, "grant_type").unwrap_or_default();
    let from = origin(&service, &headers);
    let session = match grant_type.as_str() {
        "pkce" => match parse(&body) {
            Ok(request) => service.exchange_code(from, request).await,
            Err(error) => Err(error),
        },
        "refresh_token" => match parse(&body) {
            Ok(request) => service.refresh(from, request).await,
            Err(error) => Err(error),
        },
        "password" => match parse(&body) {
            Ok(request) => service.password_grant(from, request).await,
            Err(error) => Err(error),
        },
        _ => Err(AuthError::bad_request("invalid_credentials", "unsupported_grant_type")),
    };
    respond(session.map(|session| session.to_json()))
}

async fn update_user(State(service): Service, headers: HeaderMap, body: Bytes) -> Response {
    let updated = async {
        let caller = service.authenticate(bearer(&headers).as_ref()).await?;
        let user = service
            .update_user(origin(&service, &headers), &caller, parse(&body)?)
            .await?;
        Ok(serde_json::to_value(user).unwrap_or_default())
    };
    respond(updated.await)
}

async fn logout(State(service): Service, headers: HeaderMap, RawQuery(query): RawQuery) -> Response {
    let signed_out = async {
        let caller = service.authenticate(bearer(&headers).as_ref()).await?;
        service
            .sign_out(
                origin(&service, &headers),
                &caller,
                parameter(&query, "scope").as_deref(),
            )
            .await
    };
    match signed_out.await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refuse(error),
    }
}

async fn admin_list_users(State(service): Service, headers: HeaderMap, RawQuery(query): RawQuery) -> Response {
    let listed = async {
        let from = origin(&service, &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        service
            .admin_list_users(
                parameter(&query, "page").as_deref(),
                parameter(&query, "per_page").as_deref(),
            )
            .await
    };
    respond(listed.await)
}

async fn admin_create_user(State(service): Service, headers: HeaderMap, body: Bytes) -> Response {
    let created = async {
        let from = origin(&service, &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        let user = service.admin_create_user(from, parse(&body)?).await?;
        Ok(serde_json::to_value(user).unwrap_or_default())
    };
    respond(created.await)
}

async fn admin_get_user(State(service): Service, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let found = async {
        let from = origin(&service, &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        Ok(serde_json::to_value(service.admin_get_user(&id).await?).unwrap_or_default())
    };
    respond(found.await)
}

async fn admin_update_user(
    State(service): Service,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let updated = async {
        let from = origin(&service, &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        let user = service.admin_update_user(from, &id, parse(&body)?).await?;
        Ok(serde_json::to_value(user).unwrap_or_default())
    };
    respond(updated.await)
}

async fn admin_delete_user(
    State(service): Service,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let deleted = async {
        let from = origin(&service, &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        let request = if body.is_empty() {
            Default::default()
        } else {
            parse(&body)?
        };
        service.admin_delete_user(from, &id, request).await?;
        Ok(json!({}))
    };
    respond(deleted.await)
}

async fn admin_generate_link(State(service): Service, headers: HeaderMap, body: Bytes) -> Response {
    let generated = async {
        let from = origin(&service, &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        Ok(service.admin_generate_link(from, parse(&body)?).await?.to_json())
    };
    respond(generated.await)
}
