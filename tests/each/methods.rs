//! The sign-in methods as units: both e-mail methods on one server, one without the other, a host
//! that names none, and a method that exists only here, added without a line of the core changed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::harness;

use std::sync::Arc;

use crate::common::leaks::{Part, Probe, Recording, Rule, check};
use crate::common::*;
use aeacus::core::audit::{Trail, Who};
use aeacus::core::error::StoreError;
use aeacus::core::model::User as Account;
use aeacus::core::service::{Core, Required};
use aeacus::http::{bearer, origin, parse, refuse, respond};
use aeacus::methods::magic_link::store::{AfterLink, MagicLinkStore, Redeemed};
use aeacus::methods::magic_link::{MagicLink, MagicLinkSettings};
use aeacus::store::Grant;
use aeacus::{AuthConfig, AuthError, AuthService, JwkKeys, Proof, Secret, SignInMethod};
use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{MethodRouter, post};
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

// --- a method of the test's own -----------------------------------------------------------------------

/// A way to sign in that trusts whoever names an address and its user's id: one route,
/// `POST /fake/sign-in`. What it uses up is a one-time token it saves itself, through the links' store,
/// which every backend's store has.
struct Fake {
    store: Arc<dyn MagicLinkStore>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct FakeRequest {
    email: Option<String>,
    user_id: Option<Uuid>,
    account_role: Option<String>,
}

fn fake_refused() -> AuthError {
    AuthError::new(401, "fake_refused", "Nobody of that address")
}

impl Fake {
    async fn check(
        &self,
        core: &Core,
        email: &str,
        id: Option<Uuid>,
        trail: &mut Trail,
    ) -> Result<FakeProof, AuthError> {
        let found = core.store.user_by_email(email).await;
        let found = found.map_err(|error| AuthError::from_store(error, "Database error finding user"))?;
        let Some(user) = found else {
            trail.who = Who::Address(email.to_owned());
            return Err(trail.refuse("no_user", fake_refused()));
        };
        trail.who = Who::User(user.id);
        // The same refusal, after the same store call, as for an address without a user.
        if id != Some(user.id) {
            return Err(trail.refuse("wrong_id", fake_refused()));
        }
        let token = Secret::new(format!("fake_{}", Uuid::new_v4().simple()));
        let saved = self
            .store
            .save_link_token(&user, false, &token, None, None, core.clock.now(), None)
            .await;
        saved.map_err(|error| AuthError::from_store(error, "Database error saving token"))?;
        Ok(FakeProof {
            store: self.store.clone(),
            user,
            token,
        })
    }
}

struct FakeProof {
    store: Arc<dyn MagicLinkStore>,
    user: Account,
    token: Secret<String>,
}

#[async_trait]
impl Proof for FakeProof {
    fn user(&self) -> &Account {
        &self.user
    }

    async fn redeem(&self, grant: Grant, now: Timestamp) -> Result<Option<Account>, StoreError> {
        let then = AfterLink::Session(grant);
        let redeemed = self
            .store
            .redeem_link_token(false, &self.token, false, then, now)
            .await?;
        Ok(match redeemed {
            Some(Redeemed::Session(user)) => Some(*user),
            _ => None,
        })
    }

    fn used_up(&self) -> AuthError {
        fake_refused()
    }
}

impl SignInMethod for Fake {
    fn name(&self) -> &'static str {
        "fake"
    }

    // Whoever asks is present, and that is all it checks: RFC 8176 section 2's `user`.
    fn amr(&self) -> &'static str {
        "user"
    }

    fn settings(&self, _: &AuthConfig) -> Value {
        json!({"trusts": "anyone"})
    }

    fn routes(self: Arc<Self>, core: Arc<Core>) -> Vec<(&'static str, MethodRouter)> {
        vec![("/fake/sign-in", post(fake_sign_in).with_state((self, core)))]
    }
}

async fn fake_sign_in(
    State((method, core)): State<(Arc<Fake>, Arc<Core>)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let request: FakeRequest = match parse(&body) {
        Ok(request) => request,
        Err(error) => return refuse(error),
    };
    let mut trail = Trail::default();
    let email = request.email.unwrap_or_default();
    let proof = method.check(&core, &email, request.user_id, &mut trail).await;
    let from = origin(&core, &headers);
    let session = core
        .sign_in(
            from,
            method.as_ref(),
            proof,
            request.account_role,
            bearer(&headers).as_ref(),
            trail,
        )
        .await;
    respond(session.map(|session| session.to_json()))
}

const WITH_FAKE: Methods = Methods {
    code: false,
    link: true,
    others: |store| vec![Arc::new(Fake { store: store.clone() })],
    second: |_| None,
    told: false,
};

/// What the fake gives the harness that holds every route to the rules: its one route, probed with an
/// id no user has.
struct FakePart;

impl Part for FakePart {
    fn method(&self, store: &Arc<Recording>) -> Arc<dyn SignInMethod> {
        Arc::new(Fake { store: store.clone() })
    }

    fn probes(&self, email: &str) -> Vec<Probe> {
        let body = json!({"email": email, "user_id": Uuid::nil()});
        vec![Probe::new(Rule::Proof, "POST", "/fake/sign-in", Some(body))]
    }
}

/// A method of the host's own is held to the rules as the crate's are, by the part it supplies.
#[tokio::test]
async fn a_method_of_the_host_s_own_tells_nobody_who_has_an_account() {
    if let Some(Err(failures)) = check(BACKEND, &[&FakePart]).await {
        panic!("{failures}");
    }
}

/// The acceptance test of a method as a unit: one made here, in a test file, is named by the host and
/// works, and every session it makes is the core's, with the core's ban check, hook and audit entry.
#[tokio::test]
async fn a_method_of_the_host_s_own_is_added_without_changing_the_core() {
    let h = harness!(|_| {}, Some("public.token_hook"), WITH_FAKE);
    let user = h.user(json!({})).await;
    let account = h.add_account(&user, "student").await;

    // It is on: in the settings, by its terms; codes, not named, are not.
    let settings = h.send("GET", "/settings", &[], None).await.ok().clone();
    assert_eq!(
        settings,
        json!({"methods": {"magic_link": link_terms(), "fake": {"trusts": "anyone"}}, "sign_up": "off", "languages": ["en", "el"]})
    );
    let off = h.ask_code(&user.email).await;
    assert_eq!((off.status, off.text.as_str()), (StatusCode::NOT_FOUND, ""));

    // Its route gives a session made the one way: its value in `amr`, the hook's say, renewable.
    let body = json!({"email": user.email, "user_id": user.id, "account_role": "student"});
    let session = h.call("POST", "/fake/sign-in", body).await.ok().clone();
    let claims = claims_of(session["access_token"].as_str().unwrap());
    assert_eq!(claims["amr"], json!(["user"]));
    assert_eq!(claims["account_id"], account.as_str());
    h.refresh(&session["refresh_token"]).await.ok();
    let audit = h.audit(&user.id).await;
    let signed_in = audit.iter().find(|entry| entry["action"] == "signed_in").unwrap();
    assert_eq!(
        (&signed_in["method"], &signed_in["account_role"]),
        (&json!("fake"), &json!("student"))
    );

    // The core refuses for it: a role the hook won't have, a banned user. Its own refusal is its own.
    let teacher = json!({"email": user.email, "user_id": user.id, "account_role": "teacher"});
    h.call("POST", "/fake/sign-in", teacher)
        .await
        .refused(403, "hook_refused");
    let nobody = json!({"email": "nobody@example.test"});
    h.call("POST", "/fake/sign-in", nobody)
        .await
        .refused(401, "fake_refused");
    let path = format!("/admin/users/{}", user.id);
    h.admin("PATCH", &path, json!({"banned": true, "ban_duration": "1h"}))
        .await
        .ok();
    let wrong = json!({"email": user.email, "user_id": Uuid::nil()});
    h.call("POST", "/fake/sign-in", wrong)
        .await
        .refused(401, "fake_refused");
    let banned = json!({"email": user.email, "user_id": user.id});
    let banned = h.call("POST", "/fake/sign-in", banned).await;
    assert_eq!(banned.refused(403, "user_banned"), "The user is banned");
    assert_eq!(
        h.told(&user.id).await,
        [
            "sign_in_refused:banned",
            "sign_in_refused:hook_refused",
            "sign_in_refused:wrong_id",
            "signed_in",
            "token_refreshed",
            "user_changed"
        ]
    );
    assert_eq!(h.audited("nobody@example.test").await, ["sign_in_refused:no_user"]);
}

// --- the e-mail methods, together and apart -----------------------------------------------------------

#[tokio::test]
async fn both_e_mail_methods_sign_in_on_one_server() {
    let h = harness!();
    let user = h.user(json!({})).await;

    // By code.
    h.ask_code(&user.email).await.ok();
    let by_code = h.verify_code(&user.email, &h.code_to(&user.email)).await.ok().clone();
    // Each is `otp` in the token; the session's step names the method.
    let method = |session: &Value| {
        let claims = claims_of(session["access_token"].as_str().unwrap());
        assert_eq!(claims["amr"], json!(["otp"]));
        let sid = claims["sid"].as_str().unwrap().to_owned();
        let db = h.db.clone();
        async move { db.the_cell("sessions", "amr", "id", &sid).await[0]["method"].clone() }
    };
    assert_eq!(method(&by_code).await, "email_code");

    // By link, a minute on: the interval is the address's, whichever method sends.
    h.advance(61);
    let (code, verifier) = h.opened_link(&user).await;
    let by_link = h.exchange(&code, &verifier).await.ok().clone();
    assert_eq!(method(&by_link).await, "magic_link");

    // Each method keeps its own: a link asked for after a code leaves the code good, and the link too.
    h.advance(61);
    h.ask_code(&user.email).await.ok();
    let code = h.code_to(&user.email);
    h.advance(61);
    let (verifier, challenge) = pkce();
    h.ask_link(&user.email, &challenge).await.ok();
    let link = h.link_to(&user.email);
    h.verify_code(&user.email, &code).await.ok();
    let (_, query, _) = h.open(&link).await.landing();
    h.exchange(&query["code"], &verifier).await.ok();
}

/// A method's routes exist only if the host named it: the other's are a 404 that says nothing else.
#[tokio::test]
async fn a_server_with_one_method_has_no_route_of_the_other() {
    let links = [
        ("POST", "/magic-link"),
        ("POST", "/magic-link/resend"),
        ("GET", "/magic-link/open?token=x"),
        ("POST", "/magic-link/session"),
        ("POST", "/magic-link/verify"),
        ("POST", "/admin/magic-links"),
    ];
    let codes = [
        ("POST", "/email-code"),
        ("POST", "/email-code/resend"),
        ("POST", "/email-code/verify"),
    ];
    for (methods, gone, named, terms) in [
        (Methods::CODE, &links[..], "email_code", code_terms()),
        (Methods::LINK, &codes[..], "magic_link", link_terms()),
    ] {
        let h = harness!(|_| {}, None, methods);
        for (method, path) in gone {
            let key = format!("Bearer {}", h.admin_key());
            let answer = h.send(method, path, &[("authorization", &key)], Some("{}")).await;
            assert_eq!(
                (answer.status, answer.text.as_str()),
                (StatusCode::NOT_FOUND, ""),
                "{path}"
            );
        }
        let settings = h.send("GET", "/settings", &[], None).await.ok().clone();
        assert_eq!(
            settings,
            json!({"methods": {named: terms}, "sign_up": "off", "languages": ["en", "el"]})
        );
        // The method that is on works.
        let user = h.user(json!({})).await;
        if named == "email_code" {
            h.ask_code(&user.email).await.ok();
            h.verify_code(&user.email, &h.code_to(&user.email)).await.ok();
        } else {
            h.sign_in(&user).await;
        }
    }
}

/// Links an admin makes alone: an admin's link still gives a session, and nothing else of links is
/// there, not even in `GET /settings`. A host that signs in by code alone has them this way.
#[tokio::test]
async fn links_that_are_not_public_are_an_admin_s_alone() {
    const CODE_AND_ADMIN_LINKS: Methods = Methods {
        code: true,
        link: false,
        others: |store| {
            let link = MagicLink::admin_links(store.clone(), MagicLinkSettings::default());
            vec![Arc::new(link.unwrap())]
        },
        second: |_| None,
        told: false,
    };
    let h = harness!(|_| {}, None, CODE_AND_ADMIN_LINKS);
    for (method, path) in [
        ("POST", "/magic-link"),
        ("POST", "/magic-link/resend"),
        ("GET", "/magic-link/open?token=x"),
        ("POST", "/magic-link/session"),
    ] {
        let answer = h.send(method, path, &[], Some("{}")).await;
        assert_eq!(
            (answer.status, answer.text.as_str()),
            (StatusCode::NOT_FOUND, ""),
            "{path}"
        );
    }
    let settings = h.send("GET", "/settings", &[], None).await.ok().clone();
    assert_eq!(
        settings,
        json!({"methods": {"email_code": code_terms()}, "sign_up": "off", "languages": ["en", "el"]})
    );
    let user = h.user(json!({})).await;
    let link = h
        .admin("POST", "/admin/magic-links", json!({"email": user.email}))
        .await
        .ok()
        .clone();
    let session = h.verify_link(&link["token"]).await.ok().clone();
    assert_eq!(session["user"]["id"], user.id.as_str());
}

/// A host names at least one method, and no two of one name; and what says who is invited for sign-up by
/// invitation, and for no other.
#[tokio::test]
async fn a_host_that_names_no_method_or_nothing_to_ask_is_refused() {
    let store = Arc::new(unreached_store());
    let builder = |sign_up| {
        let keys = JwkKeys::from_json(&Secret::new(JWKS.to_owned()), None).unwrap();
        let required = Required {
            store: store.clone(),
            keys: Arc::new(keys),
            background: Arc::new(Later::default()),
            mailer: Arc::new(Outbox::default()),
            emails: emails(),
        };
        let mut config = AuthConfig::new(ISSUER, SITE, AUDIENCE);
        config.sign_up = sign_up;
        AuthService::builder(config, required)
    };
    let make = |methods| builder(SignUp::Public).methods(methods).build().map(|_| ());
    assert!(make(Vec::new()).unwrap_err().contains("at least one"));
    let fake = || -> Arc<dyn SignInMethod> { Arc::new(Fake { store: store.clone() }) };
    assert!(
        make(vec![fake(), fake()])
            .unwrap_err()
            .contains("two sign-in methods are named fake")
    );
    assert_eq!(make(vec![fake()]), Ok(()));

    let invitations = Arc::new(Recording::new(unreached_store()));
    for sign_up in [SignUp::Public, SignUp::Invitation, SignUp::Off] {
        let (unasked, asked) = (builder(sign_up).method(fake()), builder(sign_up).method(fake()));
        let (unasked, asked) = (unasked.build(), asked.invitations(invitations.clone()).build());
        let by_invitation = sign_up == SignUp::Invitation;
        assert_eq!(
            (unasked.is_ok(), asked.is_ok()),
            (!by_invitation, by_invitation),
            "{sign_up:?}"
        );
        let refused = if by_invitation { unasked } else { asked };
        assert!(refused.err().unwrap().contains("who is invited"));
    }
}
