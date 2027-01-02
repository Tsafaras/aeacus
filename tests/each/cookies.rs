//! A session kept in cookies (`aeacus::cookies`), as a host that renders its pages on the server
//! uses it: what a proof got kept, its routes behind the layer, the crate's routes taking the cookies,
//! signing out; and what must hold of each: no token a script reads, one session to a browser, a
//! request never passed unchecked, a refresh token rotated and its reuse detected, a client's token
//! refused, a host without cookies untouched.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::common::totp::{code_at, totp, unbase32};
use crate::common::*;
use aeacus::cookies::SessionCookies;
use aeacus::core::audit::Origin;
use aeacus::core::model::{Session, SignedIn};
use aeacus::core::ports::{Clock, Keys, Mailer};
use aeacus::core::service::{Authenticated, Required};
use aeacus::methods::magic_link::VerifyLinkRequest;
use aeacus::methods::totp::{CodeRequest, EnrollRequest, Totp};
use aeacus::{AuthConfig, AuthService, EmailCode, EmailCodeSettings, JwkKeys, Secret};
use axum::Router;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use uuid::Uuid;

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

const ACCESS: &str = "__Host-aeacus_access";
const REFRESH: &str = "__Host-aeacus_refresh";
const TICKET: &str = "__Host-aeacus_ticket";
/// A page of the site's own, and of another's.
const OWN: (&str, &str) = ("origin", SITE);
const OTHER: (&str, &str) = ("origin", "https://evil.example.test");

/// A route behind the guard: who asks, and the bearer it was handed.
async fn page(Extension(caller): Extension<Authenticated>, headers: HeaderMap) -> Response {
    let bearer = aeacus::http::bearer(&headers).map(|token| token.expose().clone());
    let body = json!({"user": caller.user.id, "session": caller.session_id, "bearer": bearer});
    aeacus::http::answer(StatusCode::OK, &body)
}

/// A route for anyone: who asks, if anyone.
async fn anyone(caller: Option<Extension<Authenticated>>) -> Response {
    let body = json!({"user": caller.map(|Extension(caller)| caller.user.id)});
    aeacus::http::answer(StatusCode::OK, &body)
}

type Host = State<(SessionCookies, Arc<AuthService>)>;

/// The host's sign-out: all of it.
async fn sign_out(State((cookies, service)): Host, headers: HeaderMap) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    match cookies.sign_out(&service, &headers, response.headers_mut()).await {
        Ok(()) => response,
        Err(error) => aeacus::http::refuse(error),
    }
}

/// The host's sign-in, once its method has answered: all of it.
async fn sign_in(
    State((cookies, service)): Host,
    Extension(signed_in): Extension<SignedIn>,
    headers: HeaderMap,
) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    let answer = response.headers_mut();
    cookies.keep(service.core(), &headers, &signed_in, answer).await;
    response
}

/// A host of a service: pages for users signed in (`/page`), for anyone (`/open`, `/sign-out`), and
/// the crate's routes under `/auth/v1`, all with the session's cookies.
fn host(service: &Arc<AuthService>, cookies: SessionCookies) -> Router {
    let guarded = Router::new().route("/page", get(page).post(page));
    let open = Router::new()
        .route("/open", get(anyone))
        .route("/sign-out", post(sign_out))
        .with_state((cookies.clone(), service.clone()));
    Router::new()
        .merge(cookies.guard(service.clone(), guarded))
        .merge(cookies.open(service.clone(), open))
        .nest("/auth/v1", cookies.api(service.clone()))
}

/// A server whose routes are a host's, and a user signed in on a browser: its session.
async fn hosted(backend: Backend) -> Option<(Harness, Session)> {
    let mut h = Harness::new(backend).await?;
    h.app = host(&h.service, SessionCookies::new(h.service.config()));
    let session = signed_in(&h).await;
    Some((h, session))
}

async fn signed_in(h: &Harness) -> Session {
    let email = format!("cookies-{}@example.test", Uuid::new_v4().simple());
    aeacus::testing::sign_in(&h.service, &email).await.unwrap()
}

/// The `Cookie` header of a browser that kept these.
fn browser(access: Option<&str>, refresh: Option<&str>) -> String {
    let kept = [(ACCESS, access), (REFRESH, refresh)];
    let pairs = kept
        .into_iter()
        .filter_map(|(name, value)| Some(format!("{name}={}", value?)));
    pairs.collect::<Vec<_>>().join("; ")
}

fn kept(session: &Session) -> String {
    browser(
        Some(session.access_token.expose()),
        Some(session.refresh_token.expose()),
    )
}

/// What an answer sets each cookie to (empty for one cleared), held to its attributes: never a
/// script's, never another site's `POST`'s, the whole site's, only over HTTPS.
fn written(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut written = BTreeMap::new();
    for cookie in headers.get_all("set-cookie") {
        let (pair, attributes) = cookie.to_str().unwrap().split_once("; ").unwrap();
        let (name, value) = pair.split_once('=').unwrap();
        let age = match (value.is_empty(), name) {
            (true, _) => 0,
            (false, ACCESS) => 3600,
            (false, REFRESH) => 7 * 86_400,
            (false, TICKET) => 300,
            other => panic!("{other:?}"),
        };
        let expected = format!("Path=/; Max-Age={age}; HttpOnly; SameSite=Lax; Secure");
        assert_eq!(attributes, expected);
        // Each once: the last of two would stand.
        assert_eq!(written.insert(name.to_owned(), value.to_owned()), None, "{name}");
    }
    written
}

/// What an answer of the layer's sets the session's two cookies to, and no other.
fn set(answer: &Answer) -> Option<(String, String)> {
    let mut written = written(&answer.headers);
    let (access, refresh) = (written.remove(ACCESS), written.remove(REFRESH));
    assert!(written.is_empty(), "{written:?}");
    assert_eq!(access.is_some(), refresh.is_some());
    access.zip(refresh)
}

fn cleared(answer: &Answer) -> bool {
    set(answer) == Some((String::new(), String::new()))
}

/// What signing out clears: the ticket's cookie too.
fn all_cleared(answer: &Answer) -> bool {
    let nothing = |name: &str| (name.to_owned(), String::new());
    written(&answer.headers) == BTreeMap::from([ACCESS, REFRESH, TICKET].map(nothing))
}

/// A browser: it sends the cookies it keeps, and keeps those it is answered.
#[derive(Debug, Default, Clone)]
struct Browser(BTreeMap<String, String>);

impl Browser {
    fn cookie(&self) -> String {
        let pairs = self.0.iter().map(|(name, value)| format!("{name}={value}"));
        pairs.collect::<Vec<_>>().join("; ")
    }

    fn headers(&self) -> HeaderMap {
        HeaderMap::from_iter([(axum::http::header::COOKIE, self.cookie().parse().unwrap())])
    }

    fn holds(&self) -> Vec<&str> {
        self.0.keys().map(String::as_str).collect()
    }

    fn take(&mut self, answer: &HeaderMap) {
        self.0.extend(written(answer));
        self.0.retain(|_, value| !value.is_empty());
    }

    /// The host's sign-in route asked by this browser, behind the layer, once its method has answered
    /// `signed_in`. What the answer wrote: each cookie, and whether it was set.
    async fn signs_in(&mut self, h: &Harness, signed_in: SignedIn) -> Vec<(String, bool)> {
        use tower::ServiceExt;
        let cookies = SessionCookies::new(h.service.config());
        let route = Router::new()
            .route("/sign-in", post(sign_in))
            .with_state((cookies.clone(), h.service.clone()))
            .layer(Extension(signed_in));
        let request = axum::http::Request::post("/sign-in")
            .header("cookie", self.cookie())
            .header("origin", SITE);
        let request = request.body(axum::body::Body::empty()).unwrap();
        let answer = cookies.open(h.service.clone(), route).oneshot(request).await.unwrap();
        assert_eq!(answer.status(), 204);
        self.take(answer.headers());
        h.finish_work().await;
        let written = written(answer.headers()).into_iter();
        written.map(|(name, value)| (name, !value.is_empty())).collect()
    }
}

async fn sessions(h: &Harness, session: &Session) -> i64 {
    h.db.count("sessions", "user_id", &session.user.id.to_string()).await
}

#[tokio::test]
async fn a_session_in_cookies_passes_and_its_caller_is_handed_to_the_route() {
    let Some((h, session)) = hosted(BACKEND).await else {
        return;
    };
    let cookie = kept(&session);
    let passed = h.send("GET", "/page", &[("cookie", &cookie)], None).await;
    let body = passed.ok();
    assert_eq!(body["user"], session.user.id.to_string());
    assert_eq!(body["bearer"], session.access_token.expose().as_str());
    // Nothing renewed, nothing set; and an answer to whom a cookie named is never stored (RFC 9111
    // section 3.5 protects only a request with `Authorization`).
    assert_eq!(set(&passed), None);
    assert!(passed.not_stored());
    // No answer lets another origin's script read it: the crate sets no CORS header.
    let read = [("cookie", cookie.as_str()), OTHER, ("sec-fetch-site", "cross-site")];
    for path in ["/page", "/auth/v1/session"] {
        let answer = h.send("GET", path, &read, None).await;
        assert_eq!(answer.status, 200);
        let cors = answer
            .headers
            .keys()
            .any(|name| name.as_str().starts_with("access-control-"));
        assert!(!cors, "{path}");
    }

    // Nobody signed in: the guard's refusal, a bearer's by default; a route for anyone passes.
    let nobody = h.send("GET", "/page", &[], None).await;
    nobody.refused(401, "token_missing");
    assert_eq!(set(&nobody), None);
    assert_eq!(h.send("GET", "/open", &[], None).await.ok()["user"], Value::Null);
    let known = h.send("GET", "/open", &[("cookie", &cookie)], None).await;
    assert_eq!(known.ok()["user"], session.user.id.to_string());

    // A bearer is judged alone, the cookies beside it not read: a bad one is not rescued by them.
    let both = [("cookie", cookie.as_str()), ("authorization", "Bearer forged")];
    let refused = h.send("GET", "/page", &both, None).await;
    refused.refused(401, "token_invalid");
    assert_eq!(set(&refused), None);
    assert_eq!(h.send("GET", "/open", &both, None).await.ok()["user"], Value::Null);
    let bearer = format!("Bearer {}", session.access_token.expose());
    h.send("POST", "/page", &[("authorization", &bearer)], None).await.ok();
}

#[tokio::test]
async fn the_cookies_are_the_safest_a_browser_takes_where_the_server_is() {
    // Over HTTPS: `Secure`, and the prefix that holds a browser to it (the cookie draft, 4.1.3.2). On
    // this machine, in the clear: neither, so that every browser keeps them.
    for (issuer, prefix, secure) in [
        (ISSUER, "__Host-", "; Secure"),
        ("http://localhost:3000/auth/v1", "", ""),
    ] {
        let here = |config: &mut AuthConfig| config.issuer = issuer.to_owned();
        let Some(h) = Harness::with(BACKEND, here, None).await else {
            return;
        };
        let session = signed_in(&h).await;
        let (access, refresh) = (session.access_token.expose(), session.refresh_token.expose());
        let ticket = SignedIn::SecondStep {
            ticket: Secret::new("abc".to_owned()),
            expires_in: 300,
            method: "totp",
            enroll: false,
        };
        let cookies = SessionCookies::new(h.service.config());
        let named = cookies.clone().named("sid", "renew", "step").unwrap();
        for (cookies, names) in [
            (cookies, ["aeacus_access", "aeacus_refresh", "aeacus_ticket"]),
            (named, ["sid", "renew", "step"]),
        ] {
            let (nothing, mut answer) = (HeaderMap::new(), HeaderMap::new());
            let signed_in = SignedIn::Session(Box::new(session.clone()));
            cookies.keep(h.service.core(), &nothing, &ticket, &mut answer).await;
            cookies.keep(h.service.core(), &nothing, &signed_in, &mut answer).await;
            let signed_out = cookies.sign_out(&h.service, &nothing, &mut answer);
            signed_out.await.unwrap();
            let [a, r, t] = names;
            let expected = [
                (t, "abc", 300),
                (a, access, 3600),
                (r, refresh, 604_800),
                (t, "", 0),
                (a, "", 0),
                (r, "", 0),
                (t, "", 0),
            ]
            .map(|(name, value, age)| {
                format!("{prefix}{name}={value}; Path=/; Max-Age={age}; HttpOnly; SameSite=Lax{secure}")
            });
            let written: Vec<_> = answer.get_all("set-cookie").iter().cloned().collect();
            assert_eq!(written, expected);
            // No log of a request's or an answer's headers writes what one holds.
            assert!(written.iter().all(|cookie| cookie.is_sensitive()));
        }
    }
    let config = AuthConfig::new(ISSUER, SITE, AUDIENCE);
    for [access, refresh, ticket] in [
        ["a", "a", "b"],
        ["a", "b", "a"],
        ["b", "a", "a"],
        ["", "b", "c"],
        ["a", "", "c"],
        ["a", "b", ""],
        ["a b", "c", "d"],
        ["a;b", "c", "d"],
        ["__Host-a", "b", "c"],
        ["a", "b=c", "d"],
        ["a", "b", "__c"],
        ["a", "aeacus_last_used", "c"],
    ] {
        assert!(
            SessionCookies::new(&config).named(access, refresh, ticket).is_err(),
            "{access} {refresh} {ticket}"
        );
    }
}

/// What `keep` has the browser remember as the way in last used, of a host that asked for it.
async fn remembered(h: &Harness, signed_in: &SignedIn) -> Option<String> {
    let cookies = SessionCookies::new(h.service.config()).remembering_last_used();
    let mut answer = HeaderMap::new();
    cookies
        .keep(h.service.core(), &HeaderMap::new(), signed_in, &mut answer)
        .await;
    let mut set = answer
        .get_all("set-cookie")
        .iter()
        .map(|cookie| cookie.to_str().unwrap());
    let cookie = set.find_map(|cookie| cookie.strip_prefix("__Host-aeacus_last_used="))?;
    let (value, attributes) = cookie.split_once("; ").unwrap();
    assert_eq!(attributes, "Path=/; Max-Age=31536000; HttpOnly; SameSite=Lax; Secure");
    Some(value.to_owned())
}

/// The way in last used is a hint for the sign-in page: kept only if the host asks, and past a sign-out.
#[tokio::test]
async fn the_way_in_last_used_is_remembered_past_a_sign_out_if_the_host_asks() {
    let Some(h) = Harness::new(BACKEND).await else {
        return;
    };
    let session = signed_in(&h).await;
    let got = SignedIn::Session(Box::new(session.clone()));
    assert_eq!(remembered(&h, &got).await.as_deref(), Some("testing"));

    let forgetful = SessionCookies::new(h.service.config());
    let remembering = forgetful.clone().remembering_last_used();
    let sent = |value: &str| {
        let cookie = format!("{}; __Host-aeacus_last_used={value}", kept(&session));
        HeaderMap::from_iter([(axum::http::header::COOKIE, cookie.parse().unwrap())])
    };
    let request = sent("oidc:google");
    assert_eq!(remembering.last_used(&request).as_deref(), Some("oidc:google"));
    assert_eq!(remembering.last_used(&sent("")), None);
    assert_eq!(remembering.last_used(&HeaderMap::new()), None);
    assert_eq!(forgetful.last_used(&request), None);

    // Signing out clears the three others, and no more.
    let mut answer = HeaderMap::new();
    remembering.sign_out(&h.service, &request, &mut answer).await.unwrap();
    let cleared: Vec<_> = written(&answer).into_keys().collect();
    assert_eq!(cleared, [ACCESS, REFRESH, TICKET]);
}

/// What the audit log says ended of a user's sessions without a sign-out: which, for which, and why.
async fn gave_way(h: &Harness, session: &Session) -> Vec<(Value, Value, Value)> {
    let entries = h.audit(&session.user.id.to_string()).await;
    let ended = entries.iter().filter(|entry| entry["action"] == "session_ended");
    let said = |entry: &Value| {
        (
            entry["session_id"].clone(),
            entry["for_session"].clone(),
            entry["reason"].clone(),
        )
    };
    ended.map(said).collect()
}

fn sid(session: &Session) -> Value {
    claims_of(session.access_token.expose())["sid"].clone()
}

/// OWASP ASVS 5.0, 7.2.4, as guidance: a sign-in "terminates the current session token". A browser
/// holds one session, and the one a sign-in replaces is ended, whatever its cookies hold by then; and
/// no answer says what they held.
#[tokio::test]
async fn a_sign_in_ends_the_session_the_browser_held_and_no_other() {
    let Some(h) = Harness::new(BACKEND).await else {
        return;
    };
    let again = async |email: &str| aeacus::testing::sign_in(&h.service, email).await.unwrap();
    let got = |session: &Session| SignedIn::Session(Box::new(session.clone()));
    let (mut browser, mut phone) = (Browser::default(), Browser::default());
    let first = signed_in(&h).await;
    let email = &first.user.email;
    let wrote = browser.signs_in(&h, got(&first)).await;
    phone.signs_in(&h, got(&again(email).await)).await;
    assert_eq!(sessions(&h, &first).await, 2);

    // The session before is ended, the other browser's is not; the audit log says for which.
    let second = again(email).await;
    assert_eq!(browser.signs_in(&h, got(&second)).await, wrote);
    assert_eq!(sessions(&h, &first).await, 2);
    let old = h.service.authenticate(Some(&first.access_token)).await;
    assert_eq!(old.unwrap_err().code, Some("session_ended"));
    let replaced = json!("replaced");
    let mut told = vec![(sid(&first), sid(&second), replaced.clone())];
    assert_eq!(gave_way(&h, &first).await, told);
    assert!(
        !h.audited(&first.user.id.to_string())
            .await
            .contains(&"signed_out".to_owned())
    );

    // Its access token ran out: the layer renews the session before the route ends it, and the cookies
    // the browser is left with are the new session's.
    h.advance(3601);
    let third = again(email).await;
    assert_eq!(browser.signs_in(&h, got(&third)).await, wrote);
    assert_eq!(browser.0[ACCESS], *third.access_token.expose());
    assert_eq!(sessions(&h, &first).await, 2);
    told.push((sid(&second), sid(&third), replaced.clone()));
    assert_eq!(gave_way(&h, &first).await, told);

    // Another user signs in: the session ended is its owner's, and so is the entry.
    let other = signed_in(&h).await;
    assert_eq!(browser.signs_in(&h, got(&other)).await, wrote);
    assert_eq!((sessions(&h, &first).await, sessions(&h, &other).await), (1, 1));
    told.push((sid(&third), sid(&other), replaced));
    assert_eq!(gave_way(&h, &first).await, told);
    assert_eq!(gave_way(&h, &other).await, []);

    // One that ended already, and cookies that never held any: the sign-in is as any, and nothing more
    // is ended or said of it.
    h.service.revoke(Origin::default(), &other.refresh_token).await.unwrap();
    let rubbish = ["forged", "\"", "a=b", "%00"].map(|value| {
        let pairs = [ACCESS, REFRESH, TICKET].map(|name| (name.to_owned(), value.to_owned()));
        Browser(BTreeMap::from(pairs))
    });
    for mut browser in std::iter::once(browser).chain(rubbish) {
        assert_eq!(browser.signs_in(&h, got(&again(email).await)).await, wrote);
        assert_eq!(browser.holds(), [ACCESS, REFRESH]);
    }
    assert_eq!(sessions(&h, &first).await, 1 + 5);
    assert_eq!((gave_way(&h, &first).await, gave_way(&h, &other).await), (told, vec![]));
}

/// The session is made by the time the one before is ended: a store that fails then takes nothing back.
#[tokio::test]
async fn a_session_that_could_not_be_ended_leaves_the_sign_in_as_it_is() {
    let Some(h) = Harness::new(BACKEND).await else {
        return;
    };
    let (old, new) = (signed_in(&h).await, signed_in(&h).await);
    h.db.close().await;
    let cookies = SessionCookies::new(h.service.config());
    let (mut browser, mut answer) = (Browser::default(), HeaderMap::new());
    browser.0.insert(REFRESH.to_owned(), old.refresh_token.expose().clone());
    let new = SignedIn::Session(Box::new(new));
    cookies
        .keep(h.service.core(), &browser.headers(), &new, &mut answer)
        .await;
    browser.take(&answer);
    assert_eq!(browser.holds(), [ACCESS, REFRESH]);
    assert_ne!(browser.0[REFRESH], *old.refresh_token.expose());
}

/// A server with the second step on for a user, and the method, which the host's own routes call.
struct Stepped {
    h: Harness,
    totp: Arc<Totp>,
    user: User,
    secret: Vec<u8>,
}

impl Stepped {
    /// The user's first step: an admin's link, by anyone or as the user signed in.
    async fn first(&self, bearer: Option<&Secret<String>>) -> SignedIn {
        let (h, origin) = (&self.h, Origin::default());
        let token = h.generate(&self.user).await["token"].as_str().unwrap().to_owned();
        let request = VerifyLinkRequest {
            token: Some(Secret::new(token)),
            ..VerifyLinkRequest::default()
        };
        let link = h.link.as_ref().unwrap();
        link.verify(h.service.core(), origin, request, bearer).await.unwrap()
    }

    /// The second, by the ticket the browser keeps and a code no earlier one used.
    async fn second(&self, browser: &Browser) -> SignedIn {
        self.h.advance(31);
        let cookies = SessionCookies::new(self.h.service.config());
        let request = CodeRequest {
            ticket: cookies.ticket(&browser.headers()),
            code: Some(Secret::new(code_at(&self.secret, self.h.clock.now().as_second()))),
            recovery_code: None,
        };
        assert!(request.ticket.is_some());
        let core = self.h.service.core();
        let verified = self.totp.verify(core, Origin::default(), request, None).await.unwrap();
        assert!(verified.recovery_codes.is_none());
        verified.signed_in
    }
}

/// The second step's ticket waits in a cookie of its own, and nothing is ended or set before the step is
/// made: nobody is signed in by a first step alone.
#[tokio::test]
async fn a_ticket_is_kept_between_the_two_steps_and_the_session_before_until_the_second() {
    let offered = Methods {
        second: |store| Some(totp(store.clone(), false)),
        ..Methods::BOTH
    };
    let Some(h) = Harness::with_methods(BACKEND, |_| {}, None, offered).await else {
        return;
    };
    let user = h.user(json!({})).await;
    let session = aeacus::testing::sign_in(&h.service, &user.email).await.unwrap();
    let token = Some(&session.access_token);
    let mut browser = Browser::default();
    browser.signs_in(&h, SignedIn::Session(Box::new(session.clone()))).await;
    let held = browser.clone();

    // Turned on, by the method itself: a step of the session there is, and the recovery codes beside it.
    h.prove_again(session.access_token.expose(), &user).await;
    let (core, totp) = (h.service.core(), totp(Arc::new(h.store()), false));
    let enrolled = totp.enroll(core, Origin::default(), EnrollRequest::default(), token);
    let secret = unbase32(enrolled.await.unwrap()["secret"].as_str().unwrap());
    let code = CodeRequest {
        code: Some(Secret::new(code_at(&secret, h.clock.now().as_second()))),
        ..CodeRequest::default()
    };
    let on = totp.verify(core, Origin::default(), code, token).await.unwrap();
    assert!(matches!(on.signed_in, SignedIn::Step { .. }), "{on:?}");
    assert_eq!(on.recovery_codes.map(|codes| codes.len()), Some(10));
    assert_eq!(browser.signs_in(&h, on.signed_in).await, [(TICKET.to_owned(), false)]);
    assert_eq!(browser.0, held.0);

    let stepped = Stepped { h, totp, user, secret };
    let h = &stepped.h;
    // A sign-in's first step: the ticket, and the session as it was.
    let asked = stepped.first(None).await;
    assert_eq!(remembered(h, &asked).await, None);
    assert_eq!(browser.signs_in(h, asked).await, [(TICKET.to_owned(), true)]);
    assert_eq!(browser.holds(), [ACCESS, REFRESH, TICKET]);
    assert!(h.service.authenticate(token).await.is_ok());
    // The second: a session, in place of the one before, and the way in remembered is the first step's.
    let both = stepped.second(&browser).await;
    assert_eq!(remembered(h, &both).await.as_deref(), Some("magic_link"));
    browser.signs_in(h, both).await;
    assert_eq!(browser.holds(), [ACCESS, REFRESH]);
    assert_ne!(browser.0, held.0);
    assert_eq!(sessions(h, &session).await, 1);
    assert_eq!(gave_way(h, &session).await.len(), 1);

    // Both steps made again while signed in: steps of the session, whose cookies stay.
    let held = browser.clone();
    let token = Secret::new(held.0[ACCESS].clone());
    browser.signs_in(h, stepped.first(Some(&token)).await).await;
    assert_eq!(browser.holds(), [ACCESS, REFRESH, TICKET]);
    let step = stepped.second(&browser).await;
    assert!(matches!(step, SignedIn::Step { .. }), "{step:?}");
    assert_eq!(remembered(h, &step).await, None);
    browser.signs_in(h, step).await;
    assert_eq!(browser.0, held.0);
    assert_eq!(sessions(h, &session).await, 1);

    // A session that ended while the browser still had its cookies: the layer clears those, and leaves
    // the ticket the route kept.
    h.service.revoke(Origin::default(), &token).await.unwrap();
    browser.signs_in(h, stepped.first(None).await).await;
    assert_eq!(browser.holds(), [TICKET]);
    browser.signs_in(h, stepped.second(&browser).await).await;
    assert_eq!(browser.holds(), [ACCESS, REFRESH]);
}

#[tokio::test]
async fn an_access_token_run_out_is_renewed_and_the_new_cookies_set() {
    let Some((h, session)) = hosted(BACKEND).await else {
        return;
    };
    h.advance(3601);
    let renewed = h.send("GET", "/page", &[("cookie", &kept(&session))], None).await;
    let (access, refresh) = set(&renewed).unwrap();
    // The route was handed the new token, of the same session; the refresh token was rotated.
    assert_eq!(renewed.ok()["bearer"], access.as_str());
    assert_eq!(renewed.ok()["session"], claims_of(&access)["sid"]);
    assert_ne!(access, *session.access_token.expose());
    assert_ne!(refresh, *session.refresh_token.expose());
    assert!(renewed.not_stored());
    assert!(
        h.audited(&session.user.id.to_string())
            .await
            .contains(&"token_refreshed".to_owned())
    );
    let cookie = browser(Some(&access), Some(&refresh));
    assert_eq!(set(&h.send("GET", "/page", &[("cookie", &cookie)], None).await), None);

    // The access token's cookie gone with its token, as its `Max-Age` has it: the same. On a route
    // of the crate's too, which then answers.
    h.advance(3601);
    let cookie = browser(None, Some(&refresh));
    let listed = h.send("GET", "/auth/v1/session", &[("cookie", &cookie)], None).await;
    assert_eq!(listed.ok()["sessions"].as_array().unwrap().len(), 1, "{}", listed.text);
    let (_, newest) = set(&listed).unwrap();

    // Reuse is detected as `POST /session/refresh` detects it: the first refresh token again, long
    // after its children were used, ends the session, and the cookies are cleared.
    h.advance(60);
    let reused = h.send("GET", "/page", &[("cookie", &kept(&session))], None).await;
    reused.refused(401, "refresh_token_reused");
    assert!(cleared(&reused));
    assert_eq!(sessions(&h, &session).await, 0);
    let ended = h
        .send("GET", "/page", &[("cookie", &browser(None, Some(&newest)))], None)
        .await;
    ended.refused(401, "refresh_token_invalid");
}

/// A refresh token is good once, and a browser sends every request of a page with the same cookie:
/// the layer renews once for them all, and each is given the same pair.
#[tokio::test]
async fn requests_at_once_with_one_run_out_token_are_renewed_once() {
    let Some((h, session)) = hosted(BACKEND).await else {
        return;
    };
    h.advance(3601);
    let cookie = kept(&session);
    let headers = [("cookie", cookie.as_str())];
    let request = || h.send("GET", "/page", &headers, None);
    let (one, other, third) = tokio::join!(request(), request(), request());
    let mut pairs = Vec::new();
    for answer in [one, other, third] {
        answer.ok();
        pairs.push(set(&answer).unwrap());
    }
    // One renewal: whichever answer the browser keeps last, it holds the session's one live token.
    assert!(pairs.iter().all(|pair| pair == &pairs[0]), "{pairs:?}");
    let renewals = h.audited(&session.user.id.to_string()).await;
    assert_eq!(renewals.iter().filter(|action| *action == "token_refreshed").count(), 1);
    assert_eq!(sessions(&h, &session).await, 1);
    // A request a moment later that still has the old cookie is given the pair too.
    h.advance(1);
    assert_eq!(set(&request().await).unwrap(), pairs[0]);
    // And the pair renews in its turn.
    h.advance(3601);
    let cookie = browser(None, Some(&pairs[0].1));
    assert!(set(&h.send("GET", "/page", &[("cookie", &cookie)], None).await).is_some());
    // Past that moment the old cookie is what it is to any client: a refresh token used already.
    h.send("GET", "/page", &headers, None)
        .await
        .refused(401, "refresh_token_reused");
    assert_eq!(sessions(&h, &session).await, 0);
}

#[tokio::test]
async fn cookies_that_are_no_good_are_refused_and_both_cleared() {
    let Some((h, session)) = hosted(BACKEND).await else {
        return;
    };
    let refused = async |cookie: String, code: &str| {
        let answer = h.send("GET", "/page", &[("cookie", &cookie)], None).await;
        assert_eq!(
            (answer.body["code"].as_str(), cleared(&answer)),
            (Some(code), true),
            "{cookie}"
        );
        // A route for anyone passes it as nobody, and clears them too.
        let open = h.send("GET", "/open", &[("cookie", &cookie)], None).await;
        assert_eq!(
            (open.ok()["user"].clone(), cleared(&open)),
            (Value::Null, true),
            "{cookie}"
        );
    };
    // Forged: a token not this server's, alone or with a refresh token nobody has.
    refused(browser(Some("forged"), None), "token_invalid").await;
    refused(browser(Some("forged"), Some("forged")), "refresh_token_invalid").await;
    let stranger = JwkKeys::from_json(&Secret::new(STRANGER_JWKS.to_owned()), None).unwrap();
    let claims = claims_of(session.access_token.expose());
    let forged = stranger.sign(claims.as_object().unwrap()).unwrap();
    refused(browser(Some(forged.expose()), None), "token_invalid").await;

    // A client's token (`act`) is none of a session's, and a good refresh token beside it does not
    // make it one: refused as the crate's routes refuse it, nothing renewed.
    let mut client = claims.clone();
    client["act"] = json!({"sub": Uuid::new_v4()});
    let client = h.keys.sign(client.as_object().unwrap()).unwrap();
    let cookie = browser(Some(client.expose()), Some(session.refresh_token.expose()));
    refused(cookie.clone(), "client_token").await;
    let crate_s = h.send("GET", "/auth/v1/session", &[("cookie", &cookie)], None).await;
    crate_s.refused(403, "client_token");
    assert!(cleared(&crate_s));
    assert_eq!(h.db.refresh_tokens(&session.user.id.to_string()).await.len(), 1);

    // Ended: the session revoked elsewhere. Its access token, and its refresh token, are refused.
    h.send("GET", "/page", &[("cookie", &kept(&session))], None).await.ok();
    let form = format!("token={}", session.refresh_token.expose());
    let revoked = h.send("POST", "/auth/v1/session/revoke", &[], Some(&form)).await;
    assert_eq!(revoked.status, 200);
    refused(kept(&session), "session_ended").await;
    refused(
        browser(None, Some(session.refresh_token.expose())),
        "refresh_token_invalid",
    )
    .await;

    // Banned: its sessions ended with the ban, and nothing renews them.
    let banned = signed_in(&h).await;
    let ban = json!({"banned": true});
    h.admin("PATCH", &format!("/auth/v1/admin/users/{}", banned.user.id), ban)
        .await
        .ok();
    refused(kept(&banned), "session_ended").await;
    refused(
        browser(None, Some(banned.refresh_token.expose())),
        "refresh_token_invalid",
    )
    .await;
}

#[tokio::test]
async fn signing_out_ends_the_session_and_leaves_no_cookie_behind() {
    let Some((h, session)) = hosted(BACKEND).await else {
        return;
    };
    let other = aeacus::testing::sign_in(&h.service, &session.user.email).await.unwrap();
    let cookie = kept(&session);
    // From another site's page: nothing is ended.
    let forged = h.send("POST", "/sign-out", &[("cookie", &cookie), OTHER], None).await;
    forged.refused(403, "cross_site_request");
    assert_eq!((set(&forged), sessions(&h, &session).await), (None, 2));

    let out = h.send("POST", "/sign-out", &[("cookie", &cookie), OWN], None).await;
    assert_eq!(out.status, 204);
    assert!(all_cleared(&out));
    // The session is ended, its refresh token with it; the user's other session is not.
    assert_eq!(sessions(&h, &session).await, 1);
    let token = json!({"refresh_token": session.refresh_token.expose()}).to_string();
    let renewed = h.send("POST", "/auth/v1/session/refresh", &[], Some(&token)).await;
    renewed.refused(401, "refresh_token_invalid");
    let after = h.send("GET", "/page", &[("cookie", &cookie)], None).await;
    after.refused(401, "session_ended");
    assert!(
        h.audited(&session.user.id.to_string())
            .await
            .contains(&"signed_out".to_owned())
    );

    // With an access token that ran out, the request is renewed first: the session ends all the
    // same, and the cookies are cleared, not set anew.
    h.advance(3601);
    let out = h
        .send("POST", "/sign-out", &[("cookie", &kept(&other)), OWN], None)
        .await;
    assert_eq!((out.status.as_u16(), all_cleared(&out)), (204, true));
    assert_eq!(sessions(&h, &session).await, 0);
    // Nobody signed in: the cookies cleared, nothing else.
    let nobody = h.send("POST", "/sign-out", &[OWN], None).await;
    assert_eq!((nobody.status.as_u16(), all_cleared(&nobody)), (204, true));
}

#[tokio::test]
async fn a_request_that_changes_something_with_the_cookies_comes_from_the_host_s_own_pages() {
    let Some((h, session)) = hosted(BACKEND).await else {
        return;
    };
    let cookie = ("cookie", kept(&session));
    let cookie = (cookie.0, cookie.1.as_str());
    let own = [
        vec![OWN],
        // The issuer's origin is the host's too.
        vec![("origin", "https://auth.example.test")],
        vec![OWN, ("sec-fetch-site", "cross-site")],
        vec![("sec-fetch-site", "same-origin")],
        vec![("sec-fetch-site", "same-site")],
    ];
    let elsewhere = [
        // Neither header: a browser too old to say, or none; not taken on trust.
        vec![],
        vec![OTHER],
        vec![("origin", "null")],
        vec![OTHER, ("sec-fetch-site", "same-origin")],
        vec![("origin", "http://localhost:8081")],
        vec![("origin", "https://localhost:8080")],
        vec![("sec-fetch-site", "cross-site")],
        vec![("sec-fetch-site", "none")],
    ];
    let me = json!({"user_metadata": {"k": "v"}}).to_string();
    for (from, passes) in own
        .iter()
        .map(|from| (from, true))
        .chain(elsewhere.iter().map(|from| (from, false)))
    {
        let headers: Vec<_> = from.iter().copied().chain([cookie]).collect();
        // A route of the host's, and one of the crate's.
        let host = h.send("POST", "/page", &headers, None).await;
        let crate_s = h.send("PATCH", "/auth/v1/me", &headers, Some(&me)).await;
        for answer in [host, crate_s] {
            match passes {
                true => assert_eq!(answer.status, 200, "{from:?}: {}", answer.text),
                false => {
                    answer.refused(403, "cross_site_request");
                    // The session stands: its cookies are not cleared.
                    assert_eq!(set(&answer), None, "{from:?}");
                }
            }
        }
        // A read is not held to it, nor a request with a bearer, which no other site's page can
        // make a browser send.
        let read = h.send("GET", "/page", &headers, None).await;
        assert_eq!(read.status, 200, "{from:?}");
        let bearer = format!("Bearer {}", session.access_token.expose());
        let headers: Vec<_> = from
            .iter()
            .copied()
            .chain([("authorization", bearer.as_str())])
            .collect();
        let by_bearer = h.send("PATCH", "/auth/v1/me", &headers, Some(&me)).await;
        assert_eq!(by_bearer.status, 200, "{from:?}");
    }
    // Without a session's cookie there is nothing to forge: a sign-in's request is anyone's.
    let asked = h
        .send(
            "POST",
            "/auth/v1/email-code",
            &[OTHER],
            Some(r#"{"email":"a@example.test"}"#),
        )
        .await;
    assert_eq!(asked.status, 200, "{}", asked.text);
}

#[tokio::test]
async fn the_crate_s_routes_take_the_cookies_only_for_a_host_that_turned_them_on() {
    let Some((h, session)) = hosted(BACKEND).await else {
        return;
    };
    let cookie = kept(&session);
    let by_cookie = [("cookie", cookie.as_str()), OWN];
    // Turned on: the routes that take a bearer take the cookie, each judging it as a bearer.
    let listed = h.send("GET", "/auth/v1/session", &by_cookie, None).await;
    assert_eq!(listed.ok()["sessions"][0]["current"], true, "{}", listed.text);
    assert!(listed.not_stored());
    let fresh = h
        .send("DELETE", "/auth/v1/session?scope=others", &by_cookie, None)
        .await;
    fresh.refused(401, "insufficient_user_authentication");
    assert!(fresh.headers.contains_key("www-authenticate"));
    // An admin's routes take the admin key alone: never a user's cookie.
    let users = h.send("GET", "/auth/v1/admin/users", &by_cookie, None).await;
    users.refused(403, "not_admin");
    // A bearer comes first: the cookie beside a bad one changes nothing.
    let both = [("cookie", cookie.as_str()), ("authorization", "Bearer forged")];
    let refused = h.send("GET", "/auth/v1/session", &both, None).await;
    refused.refused(401, "token_invalid");
    assert_eq!(set(&refused), None);
    // Cookies that are no good: the route says why, as of a bearer, and they are cleared.
    let forged = h
        .send(
            "GET",
            "/auth/v1/session",
            &[("cookie", &browser(Some("forged"), None))],
            None,
        )
        .await;
    forged.refused(401, "token_invalid");
    assert!(cleared(&forged));

    // Not turned on: the crate's router as it was, which never reads a cookie. Its answers with
    // and without one are the same to the byte.
    let mut h = h;
    h.app = aeacus::http::router(h.service.clone());
    for (method, path) in [
        ("GET", "/session"),
        ("PATCH", "/me"),
        ("GET", "/admin/users"),
        ("GET", "/settings"),
    ] {
        let with = h.send(method, path, &by_cookie, None).await;
        let without = h.send(method, path, &[OWN], None).await;
        assert_eq!((with.status, &with.text), (without.status, &without.text), "{path}");
        assert_eq!(with.headers, without.headers, "{path}");
        assert_eq!(set(&with), None);
    }
    h.send("GET", "/session", &by_cookie, None)
        .await
        .refused(401, "token_missing");
}

/// A request the store could not be asked about is never passed, and never taken for a sign-out:
/// the cookies stay, and the host's refusal (its sign-in page) is not what answers.
#[tokio::test]
async fn a_request_that_could_not_be_checked_is_refused_and_keeps_its_cookies() {
    let store = Arc::new(unreached_store());
    let mailer: Arc<dyn Mailer> = Arc::new(Outbox::default());
    let code = EmailCode::new(store.clone(), EmailCodeSettings::default()).unwrap();
    let keys = Arc::new(JwkKeys::from_json(&Secret::new(JWKS.to_owned()), None).unwrap());
    let required = Required {
        store,
        keys: keys.clone(),
        background: Arc::new(Later::default()),
        mailer,
        emails: emails(),
    };
    let service = AuthService::builder(AuthConfig::new(ISSUER, SITE, AUDIENCE), required)
        .method(Arc::new(code))
        .build()
        .unwrap();
    let service = Arc::new(service);
    let to_sign_in = |_| (StatusCode::SEE_OTHER, [("location", "/sign-in")]).into_response();
    let app = host(&service, SessionCookies::new(service.config()).refusing(to_sign_in));
    let send = async |method: &str, path: &str, cookie: &str| {
        use tower::ServiceExt;
        let request = axum::http::Request::builder().method(method).uri(path);
        let request = request.header("cookie", cookie).header("origin", SITE);
        let response = app
            .clone()
            .oneshot(request.body(axum::body::Body::empty()).unwrap())
            .await
            .unwrap();
        (
            response.status().as_u16(),
            response.headers().contains_key("set-cookie"),
        )
    };
    let exp = jiff::Timestamp::now().as_second() + 600;
    let claims = json!({"iss": ISSUER, "aud": AUDIENCE, "sub": Uuid::new_v4(), "sid": Uuid::new_v4(), "exp": exp});
    let token = keys.sign(claims.as_object().unwrap()).unwrap();
    let good = browser(Some(token.expose()), Some("abc"));
    for cookie in [
        good.as_str(),
        &browser(None, Some("abc")),
        &browser(Some("forged"), Some("abc")),
    ] {
        for (method, path) in [
            ("GET", "/page"),
            ("GET", "/open"),
            ("GET", "/auth/v1/session"),
            ("POST", "/sign-out"),
        ] {
            assert_eq!(
                send(method, path, cookie).await,
                (500, false),
                "{method} {path}: {cookie}"
            );
        }
    }
    // The host's refusal is for nobody signed in, and for cookies that are no good.
    assert_eq!(send("GET", "/page", "other=1").await, (303, false));
    assert_eq!(send("GET", "/page", &browser(Some("forged"), None)).await, (303, true));
}
