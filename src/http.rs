//! The HTTP API as an axum `Router` a host can serve or nest: the core's routes, and each sign-in
//! method's ([`crate::methods::SignInMethod::routes`]). A route that isn't there is a 404 with no body.
//! A refusal is an RFC 9457 problem (`application/problem+json`): `type` (`about:blank`), `status`,
//! `title` (the status phrase), `code` (what a client switches on) and `detail`.
//!
//! The helpers here are public so that a method's routes answer as the core's do.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::header::{
    ACCEPT_LANGUAGE, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, ORIGIN, PRAGMA, REFERER, RETRY_AFTER,
    USER_AGENT, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, delete, get, post};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::core::audit::{Device, Origin};
use crate::core::config::AuthConfig;
use crate::core::error::AuthError;
use crate::core::language::Language;
use crate::core::secret::Secret;
use crate::core::service::{AuthService, Core, STALE_PROOF};
use crate::methods::SignInMethod;

type Service = State<Arc<AuthService>>;

/// Every route: its path, and what answers there. The core's, then each method's.
pub fn routes(service: Arc<AuthService>) -> Vec<(&'static str, MethodRouter)> {
    let mut routes = vec![
        ("/health", get(health)),
        ("/settings", get(settings)),
        ("/.well-known/jwks.json", get(jwks)),
        ("/session/refresh", post(refresh)),
        ("/session/revoke", post(revoke)),
        ("/session", get(my_sessions).delete(sign_out)),
        ("/session/{id}", delete(end_session)),
        ("/me", axum::routing::patch(update_me)),
        ("/me/identities", get(my_identities)),
        ("/me/identities/{id}", delete(remove_my_identity)),
        ("/admin/users", get(admin_list_users).post(admin_create_user)),
        (
            "/admin/users/{id}",
            get(admin_get_user).patch(admin_update_user).delete(admin_delete_user),
        ),
        (
            "/admin/users/{id}/sessions",
            get(admin_sessions).delete(admin_end_sessions),
        ),
        ("/admin/users/{id}/sessions/{session}", delete(admin_end_session)),
        ("/admin/sessions", delete(admin_end_all_sessions)),
        ("/admin/users/{id}/identities", get(admin_identities)),
        ("/admin/users/{id}/identities/{identity}", delete(admin_remove_identity)),
    ]
    .into_iter()
    .map(|(path, route)| (path, route.with_state(service.clone())))
    .collect::<Vec<_>>();
    let second = service
        .second_step()
        .map(|second| second.clone() as Arc<dyn SignInMethod>);
    for method in service.methods().iter().cloned().chain(second) {
        routes.extend(method.routes(service.core().clone()));
    }
    routes
}

/// The API, relative to wherever the host puts it (behind `/auth/v1`, say).
pub fn router(service: Arc<AuthService>) -> Router {
    routes(service)
        .into_iter()
        .fold(Router::new(), |router, (path, route)| router.route(path, route))
}

/// A JSON answer.
pub fn answer(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        body.to_string(),
    )
        .into_response()
}

/// A refusal, as a problem. With `about:blank`, `title` is the status phrase (RFC 9457 section 4.2.1:
/// "the title SHOULD be the same as the recommended HTTP status phrase"), the same at every occurrence
/// (section 3.1.3); what is said of this one is `detail` (section 3.1.4). A database's own error that
/// is the caller's to read (a trigger's) is told under `database`.
pub fn refuse(error: AuthError) -> Response {
    problem(error, false)
}

/// A token endpoint's refusal: the problem, with RFC 6749 section 5.2's `error` beside its `code`, the
/// same value, which an OAuth client's library reads.
pub fn refuse_token(error: AuthError) -> Response {
    problem(error, true)
}

fn problem(error: AuthError, oauth: bool) -> Response {
    let status = StatusCode::from_u16(error.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let code = error
        .code
        .unwrap_or(if error.status == 500 { "server_error" } else { "unknown" });
    let title = status.canonical_reason().unwrap_or_default();
    let mut body = json!({"type": "about:blank", "status": status.as_u16(), "title": title, "code": code,
        "detail": error.message});
    if let Some(database) = &error.database {
        let mut told = json!({"code": database.code, "message": database.message});
        for (name, value) in [("hint", &database.hint), ("detail", &database.detail)] {
            if let Some(value) = value.as_deref().filter(|value| !value.is_empty()) {
                told[name] = value.into();
            }
        }
        body["database"] = told;
    }
    if oauth {
        body["error"] = code.into();
    }
    let mut response = (
        status,
        [(CONTENT_TYPE, HeaderValue::from_static("application/problem+json"))],
        body.to_string(),
    )
        .into_response();
    // RFC 9110 section 10.2.3: `Retry-After = HTTP-date / delay-seconds`; the seconds, here.
    if let Some(seconds) = error.retry_after {
        response.headers_mut().insert(RETRY_AFTER, HeaderValue::from(seconds));
    }
    response
}

/// The answer with `Cache-Control: no-store` and `Pragma: no-cache`, as RFC 6749 section 5.1 asks of
/// "any response containing tokens, credentials, or other sensitive information". A route that can
/// answer a token or a code marks its refusals too, so its headers say nothing of which it was.
pub fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

/// A refusal, and for want of a fresh proof the challenge RFC 9470 section 3 gives it: `WWW-Authenticate`
/// with `error="insufficient_user_authentication"` and `max_age`, the seconds a proof stays fresh, for a
/// client to sign in again and retry. For a route that adds or removes a way in.
pub fn refuse_stale(config: &AuthConfig, error: AuthError) -> Response {
    let stale = error.code == Some(STALE_PROOF);
    let mut response = refuse(error);
    let challenge = format!(
        "Bearer error=\"{STALE_PROOF}\", error_description=\"More recent authentication is required\", \
         max_age=\"{}\"",
        config.fresh_proof.as_secs()
    );
    if let (true, Ok(value)) = (stale, HeaderValue::from_str(&challenge)) {
        response.headers_mut().insert(WWW_AUTHENTICATE, value);
    }
    response
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

/// A 303 to `location`, with a link to it for a client that does not follow: where a browser is sent.
pub fn see_other(location: &str) -> Response {
    let Ok(header) = HeaderValue::from_str(location) else {
        return refuse(AuthError::internal("The landing page is not a URL"));
    };
    let body = format!("<a href=\"{}\">See Other</a>.\n", html_escape(location));
    let content_type = HeaderValue::from_static("text/html; charset=utf-8");
    (
        StatusCode::SEE_OTHER,
        [(axum::http::header::LOCATION, header), (CONTENT_TYPE, content_type)],
        body,
    )
        .into_response()
}

/// A 204, or the refusal.
fn done(result: Result<(), AuthError>) -> Response {
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refuse(error),
    }
}

/// A 200 with the body, or the refusal.
pub fn respond(result: Result<Value, AuthError>) -> Response {
    match result {
        Ok(body) => answer(StatusCode::OK, &body),
        Err(error) => refuse(error),
    }
}

/// A request's JSON body: unknown fields ignored, absent ones unset.
pub fn parse<T: DeserializeOwned>(body: &Bytes) -> Result<T, AuthError> {
    // `null`, or nothing, sets nothing.
    let body: &[u8] = if body.trim_ascii().is_empty() || body.trim_ascii() == b"null" {
        b"{}"
    } else {
        body
    };
    // Where it went wrong, and of what kind, but not serde's own words: they quote what was sent, which
    // may be a token or a code.
    serde_json::from_slice(body).map_err(|error| {
        let kind = match error.classify() {
            serde_json::error::Category::Data => "a field of the wrong type or value",
            serde_json::error::Category::Eof => "cut short",
            _ => "not JSON",
        };
        AuthError::bad_request(
            "invalid_json",
            format!(
                "The body is not the JSON asked for: {kind}, at line {} column {}",
                error.line(),
                error.column()
            ),
        )
    })
}

/// The bearer token of the `Authorization` header.
pub fn bearer(headers: &HeaderMap) -> Option<Secret<String>> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let token = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))?;
    (!token.is_empty() && !token.contains(char::is_whitespace)).then(|| Secret::new(token.to_owned()))
}

/// A parameter of a query.
pub fn parameter(query: &Option<String>, name: &str) -> Option<String> {
    let query = query.as_deref()?;
    url::form_urlencoded::parse(query.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// Where the request came from: the address in the header the host trusts for it, if it names one. Of a
/// list, the last address, which is the one the nearest proxy wrote. Anything that is not an address is
/// no address. The device its `User-Agent` names ([`Device::of`]). And the language its `Accept-Language` asks for, of
/// those the service has ([`Language::accepted`]).
pub fn origin(core: &Core, headers: &HeaderMap) -> Origin {
    let address = core.config.client_address_header.as_deref().and_then(|header| {
        let value = headers.get(header)?.to_str().ok()?;
        value.rsplit(',').next()?.trim().parse().ok()
    });
    let user_agent = headers.get(USER_AGENT).and_then(|value| value.to_str().ok());
    let device = user_agent.map(Device::of).unwrap_or_default();
    // Written on several lines, it is one list (RFC 9110 section 5.3).
    let asked = headers.get_all(ACCEPT_LANGUAGE).iter();
    let asked: Vec<&str> = asked.filter_map(|value| value.to_str().ok()).collect();
    Origin {
        address,
        device,
        language: Language::accepted(&asked.join(","), core.languages()),
    }
}

/// The request's `Referer`, if it has one that is text.
pub fn referer(headers: &HeaderMap) -> Option<&str> {
    headers.get(REFERER)?.to_str().ok()
}

/// What a cookie of the request keeps.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<Secret<String>> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(name)?.strip_prefix('='))
        .map(|value| Secret::new(value.to_owned()))
}

/// Whether a request came from a page of the host's own: the one check of a request that acts for
/// whoever the browser's cookies name, which another site's page can make the browser send.
///
/// - With an `Origin` header (RFC 6454 section 7; Fetch section 3.2 has a browser send it with every
///   request whose method is neither `GET` nor `HEAD`), it is the origin of the site or of the issuer,
///   exactly. `null`, and any other, is not.
/// - Without one, a navigation or a `GET`, `Sec-Fetch-Site` says `same-origin` or `same-site` (Fetch
///   Metadata Request Headers section 2.3, which a browser sends to a URL it trusts: `https`, or
///   this machine). `none` (a bookmark, a link in another program) and `cross-site` are not.
/// - With neither header it is not: a browser too old to send them, or no browser, whose requests
///   carry a bearer.
///
/// No standard asks for the check. The cookie draft does (draft-ietf-httpbis-rfc6265bis-22 section
/// 8.8.1: `SameSite` should not be "the extent of a site's defense against CSRF"), and OWASP ASVS
/// 5.0, as guidance: requirement 3.5.1 (a request to sensitive functionality is validated as
/// originating from the application) and 3.5.3 (`Sec-Fetch-*` validated strictly for a safe method
/// that acts).
pub fn from_the_host(config: &AuthConfig, headers: &HeaderMap) -> bool {
    let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    match header(ORIGIN.as_str()) {
        Some(origin) => [&config.site_url, &config.issuer].into_iter().any(|own| {
            // RFC 6454 section 6.2: the scheme, the host, and the port when it is not the scheme's.
            url::Url::parse(own).is_ok_and(|own| own.origin().ascii_serialization() == origin)
        }),
        None => matches!(header("sec-fetch-site"), Some("same-origin" | "same-site")),
    }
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

async fn refresh(State(service): Service, headers: HeaderMap, body: Bytes) -> Response {
    let session = match parse(&body) {
        Ok(request) => service.refresh(origin(service.core(), &headers), request).await,
        Err(error) => Err(error),
    };
    no_store(respond(session.map(|session| session.to_json())))
}

/// RFC 7009 section 2.1's request: a form (`application/x-www-form-urlencoded`), with `token` once;
/// `token_type_hint` is not needed. Section 2.2: a 200 with no body, for any token, known or not.
async fn revoke(State(service): Service, headers: HeaderMap, body: Bytes) -> Response {
    let mut tokens = url::form_urlencoded::parse(&body).filter(|(name, _)| name == "token");
    let revoked = match (tokens.next(), tokens.next()) {
        (Some((_, token)), None) if !token.is_empty() => {
            let from = origin(service.core(), &headers);
            service.revoke(from, &Secret::new(token.into_owned())).await
        }
        // RFC 7009 section 2.2.1 refuses as RFC 6749 section 5.2 does: `invalid_request` for a request
        // "missing a required parameter" or that "repeats a parameter".
        _ => Err(AuthError::validation("A form with one token is required")),
    };
    no_store(match revoked {
        Ok(()) => StatusCode::OK.into_response(),
        Err(error) => refuse(error),
    })
}

async fn update_me(State(service): Service, headers: HeaderMap, body: Bytes) -> Response {
    let updated = async {
        let caller = service.authenticate(bearer(&headers).as_ref()).await?;
        let from = origin(service.core(), &headers);
        let user = service.update_me(from, &caller, parse(&body)?).await?;
        Ok(user.to_json(service.core().clock.now()))
    };
    respond(updated.await)
}

async fn sign_out(State(service): Service, headers: HeaderMap, RawQuery(query): RawQuery) -> Response {
    let signed_out = async {
        let caller = service.authenticate(bearer(&headers).as_ref()).await?;
        let from = origin(service.core(), &headers);
        service
            .sign_out(from, &caller, parameter(&query, "scope").as_deref())
            .await
    };
    match signed_out.await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refuse_stale(service.config(), error),
    }
}

async fn my_sessions(State(service): Service, headers: HeaderMap) -> Response {
    let listed = async {
        let caller = service.authenticate(bearer(&headers).as_ref()).await?;
        service.sessions(&caller).await
    };
    respond(listed.await)
}

async fn end_session(State(service): Service, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let ended = async {
        let caller = service.authenticate(bearer(&headers).as_ref()).await?;
        let from = origin(service.core(), &headers);
        service.end_session(from, &caller, &id).await
    };
    match ended.await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refuse_stale(service.config(), error),
    }
}

async fn admin_list_users(State(service): Service, headers: HeaderMap, RawQuery(query): RawQuery) -> Response {
    let listed = async {
        let from = origin(service.core(), &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        // Ignored, it would answer the first page to every number, and a host's loop never end.
        if parameter(&query, "page").is_some() {
            return Err(AuthError::validation(
                "There are no page numbers: the page that follows is asked for with after, a page's next",
            ));
        }
        service
            .admin_list_users(
                parameter(&query, "email").as_deref(),
                parameter(&query, "after").as_deref(),
                parameter(&query, "per_page").as_deref(),
            )
            .await
    };
    respond(listed.await)
}

async fn admin_create_user(State(service): Service, headers: HeaderMap, body: Bytes) -> Response {
    let created = async {
        let from = origin(service.core(), &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        let user = service.admin_create_user(from, parse(&body)?).await?;
        Ok(user.to_json(service.core().clock.now()))
    };
    respond(created.await)
}

async fn admin_get_user(State(service): Service, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let found = async {
        let from = origin(service.core(), &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        Ok(service.admin_get_user(&id).await?.to_json(service.core().clock.now()))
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
        let from = origin(service.core(), &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        let user = service.admin_update_user(from, &id, parse(&body)?).await?;
        Ok(user.to_json(service.core().clock.now()))
    };
    respond(updated.await)
}

async fn admin_delete_user(State(service): Service, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let deleted = async {
        let from = origin(service.core(), &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        service.admin_delete_user(from, &id).await
    };
    done(deleted.await)
}

async fn admin_end_sessions(State(service): Service, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let ended = async {
        let from = origin(service.core(), &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        service.admin_end_sessions(from, &id).await
    };
    respond(ended.await)
}

async fn admin_sessions(State(service): Service, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let listed = async {
        let from = origin(service.core(), &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        service.admin_sessions(&id).await
    };
    respond(listed.await)
}

async fn admin_end_session(
    State(service): Service,
    headers: HeaderMap,
    Path((id, session)): Path<(String, String)>,
) -> Response {
    let ended = async {
        let from = origin(service.core(), &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        service.admin_end_session(from, &id, &session).await
    };
    done(ended.await)
}

async fn admin_end_all_sessions(State(service): Service, headers: HeaderMap) -> Response {
    let ended = async {
        let from = origin(service.core(), &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        service.admin_end_all_sessions(from).await
    };
    respond(ended.await)
}

async fn my_identities(State(service): Service, headers: HeaderMap) -> Response {
    let listed = async {
        let caller = service.authenticate(bearer(&headers).as_ref()).await?;
        service.identities(caller.user.id).await
    };
    respond(listed.await)
}

async fn remove_my_identity(State(service): Service, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let removed = async {
        let caller = service.authenticate(bearer(&headers).as_ref()).await?;
        let from = origin(service.core(), &headers);
        service.remove_my_identity(from, &caller, &id).await
    };
    match removed.await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => refuse_stale(service.config(), error),
    }
}

async fn admin_identities(State(service): Service, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let listed = async {
        let from = origin(service.core(), &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        service.admin_identities(&id).await
    };
    respond(listed.await)
}

async fn admin_remove_identity(
    State(service): Service,
    headers: HeaderMap,
    Path((id, identity)): Path<(String, String)>,
) -> Response {
    let removed = async {
        let from = origin(service.core(), &headers);
        service.authorize_admin(from, bearer(&headers).as_ref()).await?;
        service.admin_remove_identity(from, &id, &identity).await
    };
    done(removed.await)
}
