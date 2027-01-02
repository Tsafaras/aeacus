//! Signing in with a provider, against the providers run in the test itself (`crate::common::provider`): a
//! sign-in that links the account to the user of its verified address, and one by the account alone;
//! the address at UserInfo when the ID token has none; GitHub's primary address; every refusal of the
//! callback the same to the byte (a replayed state, a wrong nonce, another key, another issuer, an expired
//! token, another audience, a UserInfo of another `sub`, another browser, another provider's answer); the
//! code traded once with the app's verifier, and its second trade ending the session it made; a user
//! signed in linking an account of another address after a fresh proof, an account of another user's
//! refused, a link's code and a sign-in's never each other's, a link's refusals the sign-in's to the
//! byte, and the account unlinked; and what none of it tells.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::harness;

use std::sync::Arc;

use crate::common::leaks::{Part, Probe, Recording, Rule, check};
use crate::common::provider::*;
use crate::common::tokens::{compact, encoded as base64url};
use crate::common::*;
use aeacus::core::ports::Clock;
use aeacus::methods::oidc::{Protocol, Provider};
use aeacus::{Oidc, Secret, SignInMethod};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use jsonwebtoken::Algorithm;
use jsonwebtoken::jwk::Jwk;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

// --- the tests -------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_verified_address_links_the_account_which_then_signs_in_by_itself() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let sub = Uuid::new_v4().to_string();
    // The account is added after the address: oldest first.
    h.advance(1);

    let session = sign_in(&h, &sub, &user.email, true).await;
    let session = session.ok();
    assert!(session["access_token"].is_string());
    assert_eq!(session["user"]["id"], user.id.as_str());
    let claims = claims_of(session["access_token"].as_str().unwrap());
    // The step names the method and the provider.
    assert_eq!(claims["amr"], json!(["oidc:good"]));
    let identities = h
        .as_user(
            session["access_token"].as_str().unwrap(),
            "GET",
            "/me/identities",
            json!({}),
        )
        .await;
    let kinds: Vec<(Value, Value)> = identities.ok()["identities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|identity| (identity["kind"].clone(), identity["subject"].clone()))
        .collect();
    assert_eq!(
        kinds,
        vec![
            (json!("email"), json!(user.email)),
            (json!("oidc"), json!(account(&sub)))
        ]
    );
    let entries = h.audit(&user.id).await;
    let answered = entries.iter().filter(|e| e["action"] == "signed_in").count();
    assert_eq!(answered, 1);
    assert!(
        entries
            .iter()
            .any(|e| e["action"] == "identity_added" && e["by"] == "sign_in")
    );

    // Then the account alone, whatever address it says now: matched by the issuer and `sub` together.
    let again = sign_in(&h, &sub, "another@example.test", false).await;
    assert_eq!(again.ok()["user"]["id"], user.id.as_str());
    // The provider's answer was recorded, naming nobody yet: the account is all it knows.
    let entries = h.db.audit_log().await;
    let answered = entries.iter().filter(|entry| entry["action"] == "provider_answered");
    assert!(answered.count() >= 2);
}

/// With a second step every user must have.
const WITH_SECOND_STEP: Methods = Methods {
    second: |store| Some(crate::common::totp::totp(store.clone(), true)),
    ..PROVIDERS
};

#[tokio::test]
async fn a_provider_s_sign_in_is_a_first_step_and_the_second_is_asked() {
    let h = harness!(|_| {}, None, WITH_SECOND_STEP);
    let user = h.user(json!({})).await;
    let asked = sign_in(&h, &Uuid::new_v4().to_string(), &user.email, true).await;
    let asked = asked.ok();
    assert_eq!(
        (&asked["second_step"], &asked["enroll"]),
        (&json!("totp"), &json!(true))
    );
    assert!(asked["ticket"].is_string() && asked.get("access_token").is_none());
    let audit = h.audit(&user.id).await;
    let entry = audit
        .iter()
        .find(|entry| entry["action"] == "second_step_asked")
        .unwrap();
    assert_eq!((&entry["method"], &entry["provider"]), (&json!("oidc"), &json!("good")));
}

/// An ID token without the address: it is asked of UserInfo (OpenID Connect Core section 5.4), and
/// counts only if UserInfo says it is verified.
#[tokio::test]
async fn the_address_is_asked_of_userinfo_when_the_id_token_has_none() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let unverified = sign_in_with(&h, "info-1", &user.email, false, Twist::ClaimsAtUserInfo).await;
    unverified.refused(403, "no_user");
    let refused = |entry: &Value| entry["action"] == "sign_in_refused" && entry["provider"] == "good";
    let reasons = h.reasons(refused).await;
    assert!(
        reasons.iter().any(|reason| reason == "unverified_address"),
        "{reasons:?}"
    );
    let session = sign_in_with(&h, "info-2", &user.email, true, Twist::ClaimsAtUserInfo).await;
    assert_eq!(session.ok()["user"]["id"], user.id.as_str());
}

#[tokio::test]
async fn an_unverified_address_is_no_user_s_and_no_user_is_made() {
    let h = harness!(|config| config.sign_up = SignUp::Public, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let sub = Uuid::new_v4().to_string();
    let refused_answer = sign_in(&h, &sub, &user.email, false).await;
    refused_answer.refused(403, "no_user");
    assert!(h.told(&user.id).await.is_empty());
    let refused = |entry: &Value| {
        entry["action"] == "sign_in_refused" && entry["method"] == "oidc" && entry["provider"] == "good"
    };
    let reasons = h.reasons(refused).await;
    assert!(
        reasons.iter().any(|reason| reason == "unverified_address"),
        "{reasons:?}"
    );
    // Nor does an unverified address no user has sign one up, sign-up on: refused the same.
    let nobody = format!("nobody-{}@example.test", Uuid::new_v4().simple());
    let unverified = sign_in(&h, &sub, &nobody, false).await;
    assert_eq!(
        (unverified.status, &unverified.text),
        (refused_answer.status, &refused_answer.text)
    );
    assert_eq!(h.db.count("users", "email", &nobody).await, 0);
}

/// OpenID Connect Core section 5.1: an address the provider says is verified is one it "took affirmative
/// steps to ensure ... was controlled by the End-User", the proof an e-mailed code gives.
#[tokio::test]
async fn a_verified_address_no_user_has_signs_a_user_up() {
    let h = harness!(|config| config.sign_up = SignUp::Public, None, PROVIDERS);
    let sub = Uuid::new_v4().to_string();
    let email = format!("new-{}@example.test", Uuid::new_v4().simple());

    let session = sign_in(&h, &sub, &email, true).await;
    let session = session.ok();
    let id = session["user"]["id"].as_str().unwrap().to_owned();
    assert_eq!(session["user"]["email"], email.as_str());
    // Confirmed: the provider vouched for the address.
    assert!(session["user"]["confirmed_at"].is_string());
    let token = session["access_token"].as_str().unwrap();
    let claims = claims_of(token);
    assert_eq!((&claims["sub"], &claims["amr"]), (&json!(id), &json!(["oidc:good"])));
    assert_eq!(claims["email_verified"], true);
    // Two ways in: the address, then the account.
    let ways: Vec<(String, String)> = ways_in(&h, token)
        .await
        .into_iter()
        .map(|(kind, subject, _)| (kind, subject))
        .collect();
    assert_eq!(
        ways,
        [("email".to_owned(), email.clone()), ("oidc".to_owned(), account(&sub))]
    );
    // The audit log says who signed up and how; a user just made is told of no change to its ways in.
    assert_eq!(h.audited(&id).await, ["signed_in", "signed_up"]);
    let entries = h.audit(&id).await;
    let signed_up = entries.iter().find(|entry| entry["action"] == "signed_up").unwrap();
    assert_eq!(
        (&signed_up["method"], &signed_up["provider"]),
        (&json!("oidc"), &json!("good"))
    );
    assert!(notices(&h, &email).is_empty());

    // From then on the account signs in, whatever address it says: no second user.
    let again = sign_in(&h, &sub, "another@example.test", false).await;
    assert_eq!(again.ok()["user"]["id"], id.as_str());
    // Another account with the same verified address is linked to the user, and told.
    let other = sign_in(&h, &Uuid::new_v4().to_string(), &email, true).await;
    assert_eq!(other.ok()["user"]["id"], id.as_str());
    assert_eq!(h.db.count("users", "email", &email).await, 1);
    assert_eq!(notices(&h, &email), ["good added"]);
}

/// Restricting who signs up: the crate's allow list is asked before the user is made, so an address
/// outside it is refused and nobody is kept; a domain counts whole.
#[tokio::test]
async fn an_allow_list_signs_up_its_domain_alone_and_keeps_nobody_else() {
    let h = harness!(|config| config.sign_up = SignUp::Public, Some(ALLOW_LIST), PROVIDERS);
    let listed = format!("new-{}@{ALLOWED_DOMAIN}", Uuid::new_v4().simple());
    sign_in(&h, &Uuid::new_v4().to_string(), &listed, true).await.ok();
    assert_eq!(h.db.count("users", "email", &listed).await, 1);
    for outsider in [
        format!("new-{}@evil-{ALLOWED_DOMAIN}", Uuid::new_v4().simple()),
        format!("new-{}@{ALLOWED_DOMAIN}.evil.test", Uuid::new_v4().simple()),
        format!("new-{}@eu.{ALLOWED_DOMAIN}", Uuid::new_v4().simple()),
    ] {
        let refused = sign_in(&h, &Uuid::new_v4().to_string(), &outsider, true).await;
        refused.refused(403, "hook_refused");
        assert_eq!(h.db.count("users", "email", &outsider).await, 0, "{outsider}");
    }
    // An unverified address is no user's and is not looked up, listed or not: the core's refusal.
    let unverified = format!("new-{}@{ALLOWED_DOMAIN}", Uuid::new_v4().simple());
    let refused = sign_in(&h, &Uuid::new_v4().to_string(), &unverified, false).await;
    refused.refused(403, "no_user");
    assert_eq!(h.db.count("users", "email", &unverified).await, 0);
}

/// The same where a second step is required of everyone: a ticket is no way round the list.
#[tokio::test]
async fn an_allow_list_keeps_nobody_else_where_a_second_step_is_required() {
    let h = harness!(
        |config| config.sign_up = SignUp::Public,
        Some(ALLOW_LIST),
        WITH_SECOND_STEP
    );
    let outsider = format!("new-{}@example.test", Uuid::new_v4().simple());
    let refused = sign_in(&h, &Uuid::new_v4().to_string(), &outsider, true).await;
    refused.refused(403, "hook_refused");
    assert_eq!(h.db.count("users", "email", &outsider).await, 0);
    // One on the list is signed up, and asked for the second step before any session.
    let listed = format!("new-{}@{ALLOWED_DOMAIN}", Uuid::new_v4().simple());
    let asked = sign_in(&h, &Uuid::new_v4().to_string(), &listed, true).await;
    assert_eq!(asked.ok()["enroll"], true);
    assert_eq!(h.db.count("users", "email", &listed).await, 1);
}

#[tokio::test]
async fn with_sign_up_off_a_verified_address_no_user_has_is_refused() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let nobody = format!("nobody-{}@example.test", Uuid::new_v4().simple());
    let refused = sign_in(&h, &Uuid::new_v4().to_string(), &nobody, true).await;
    refused.refused(403, "no_user");
    assert!(h.audit(&nobody).await.iter().any(|e| e["reason"] == "no_user"));
    assert_eq!(h.db.count("users", "email", &nobody).await, 0);
}

/// By invitation, the host is asked of a provider's verified address as of one an e-mail is asked for.
#[tokio::test]
async fn by_invitation_a_verified_address_signs_up_only_while_it_is_invited() {
    let h = harness!(
        |config| config.sign_up = SignUp::Invitation,
        Some(ALLOW_LIST),
        PROVIDERS
    );
    let address = |domain: &str| format!("new-{}@{domain}", Uuid::new_v4().simple());
    let account = || Uuid::new_v4().to_string();
    let reasons = async |who: &str| {
        h.audit(who)
            .await
            .iter()
            .map(|entry| entry["reason"].clone())
            .collect::<Vec<_>>()
    };

    // Not invited: refused to the byte as where sign-up is off, and nobody is kept.
    let stranger = address(ALLOWED_DOMAIN);
    let refused = sign_in(&h, &account(), &stranger, true).await;
    refused.refused(403, "no_user");
    assert_eq!(reasons(&stranger).await, ["not_invited"]);
    assert_eq!(h.db.count("users", "email", &stranger).await, 0);
    let off = harness!(|_| {}, Some(ALLOW_LIST), PROVIDERS);
    let where_off = sign_in(&off, &account(), &stranger, true).await;
    assert_eq!(
        (refused.status, &refused.headers, &refused.text),
        (where_off.status, &where_off.headers, &where_off.text)
    );

    // Where the host can't say, a failure, whose cause is for the log: no refusal, and nobody is kept.
    h.db.host_says(&stranger, None).await;
    let failed = sign_in(&h, &account(), &stranger, true).await;
    failed.refused(500, "server_error");
    assert!(!failed.text.contains("broke"), "{}", failed.text);
    assert_eq!(h.db.count("users", "email", &stranger).await, 0);

    // Invited: signed up, and from then on never asked about, the invitation taken back or not.
    let (invited, sub) = (address(ALLOWED_DOMAIN), account());
    h.db.host_says(&invited, Some(true)).await;
    let session = sign_in(&h, &sub, &invited, true).await;
    assert!(session.ok()["user"]["confirmed_at"].is_string());
    h.db.host_says(&invited, None).await;
    sign_in(&h, &sub, &invited, true).await.ok();
    sign_in(&h, &account(), &invited, true).await.ok();
    // The claims hook has its say all the same.
    let outsider = address("example.test");
    h.db.host_says(&outsider, Some(true)).await;
    let refused = sign_in(&h, &account(), &outsider, true).await;
    refused.refused(403, "hook_refused");

    // Who asked for a code and never typed it has not signed up yet.
    let waiting = address(ALLOWED_DOMAIN);
    h.db.host_says(&waiting, Some(true)).await;
    h.ask_code(&waiting).await.ok();
    h.db.host_says(&waiting, Some(false)).await;
    sign_in(&h, &account(), &waiting, true).await.refused(403, "no_user");
    let id = h.db.the_cell("users", "id", "email", &waiting).await;
    let id = id.as_str().unwrap();
    assert!(h.db.the_cell("users", "confirmed_at", "id", id).await.is_null());
    assert!(h.told(id).await.contains(&"sign_in_refused:not_invited".to_owned()));
    h.db.host_says(&waiting, Some(true)).await;
    let session = sign_in(&h, &account(), &waiting, true).await;
    assert_eq!(session.ok()["user"]["id"], id);
    // A user an admin made and nobody confirmed is not asked about.
    let made = h
        .user(json!({"confirmed": false, "email": address(ALLOWED_DOMAIN)}))
        .await;
    let email = h.db.the_cell("users", "email", "id", &made.id).await;
    let email = email.as_str().unwrap();
    h.db.host_says(email, None).await;
    let session = sign_in(&h, &account(), email, true).await;
    assert_eq!(session.ok()["user"]["id"], made.id.as_str());
}

/// Two codes of one account, traded at once: one makes the user, the other finds the account linked and
/// only signs in.
#[tokio::test(flavor = "multi_thread")]
async fn two_sign_ups_at_once_with_one_account_make_one_user() {
    let h = harness!(|config| config.sign_up = SignUp::Public, None, PROVIDERS);
    let sub = Uuid::new_v4().to_string();
    let email = format!("new-{}@example.test", Uuid::new_v4().simple());
    let mut landed = Vec::new();
    for _ in 0..4 {
        let started = start(&h, "good").await;
        let code = at_provider(&started, "good", &sub, &[(&email, true, true)], Twist::None);
        let answered = callback(&h, "good", &answer(&started, &code, "good"), &started.cookie).await;
        let (_, query, _) = answered.landing();
        landed.push((query["code"].clone(), started.verifier));
    }
    let trade = |index: usize| trade(&h, &landed[index].0, &landed[index].1);
    let sessions = tokio::join!(trade(0), trade(1), trade(2), trade(3));
    let sessions = [sessions.0, sessions.1, sessions.2, sessions.3];
    let users: std::collections::HashSet<String> = sessions
        .iter()
        .map(|session| session.ok()["user"]["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(users.len(), 1, "one account signed up {} users", users.len());
    assert_eq!(h.db.count("users", "email", &email).await, 1);
    let id = users.into_iter().next().unwrap();
    let signed_up = h.audited(&id).await;
    assert_eq!(signed_up.iter().filter(|said| *said == "signed_up").count(), 1);
    assert_eq!(signed_up.iter().filter(|said| *said == "signed_in").count(), 4);
}

#[tokio::test]
async fn github_counts_the_one_primary_address_and_only_if_verified() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let id = u64::from(Uuid::new_v4().as_fields().0);
    // The user's address, verified but not primary: not counted.
    let other = "primary@example.test";
    github(&h, id, &[(&user.email, false, true), (other, true, true)])
        .await
        .refused(403, "no_user");
    // Primary but not verified: not counted.
    github(&h, id, &[(&user.email, true, false)])
        .await
        .refused(403, "no_user");
    // Primary and verified.
    let session = github(&h, id, &[(other, false, true), (&user.email, true, true)]).await;
    let session = session.ok();
    assert_eq!(session["user"]["id"], user.id.as_str());
    assert_eq!(
        claims_of(session["access_token"].as_str().unwrap())["amr"],
        json!(["oidc:github"])
    );
    let subjects = h.db.cells("identities", "subject", "user_id", &user.id).await;
    let account = format!("{} {id}", server().base);
    assert!(
        subjects.iter().any(|subject| *subject == account.as_str()),
        "{subjects:?}"
    );
}

/// A whole sign-in at GitHub, by the user of this id with these addresses: the session's answer.
async fn github(h: &Harness, id: u64, emails: &[(&str, bool, bool)]) -> Answer {
    let started = start(h, "github").await;
    // A sign-in is sent nothing of a flow that proves a user again.
    assert!(!started.asked.contains_key("prompt"));
    let code = github_code(h, &started, id, emails).await;
    trade(h, &code, &started.verifier).await
}

/// A flow the app started at GitHub, answered for the user of this id: the code it landed with.
async fn github_code(h: &Harness, started: &Started, id: u64, emails: &[(&str, bool, bool)]) -> String {
    assert!(!started.asked.contains_key("nonce"));
    assert_eq!(started.asked["scope"], "user:email");
    let code = at_provider(started, "github", &id.to_string(), emails, Twist::None);
    // GitHub sends no `iss`.
    let query = format!("code={code}&state={}", started.asked["state"]);
    let landed = callback(h, "github", &query, &started.cookie).await;
    let (page, query, _) = landed.landing();
    assert_eq!(page, LANDING, "{query:?}");
    query["code"].clone()
}

#[tokio::test]
async fn every_refusal_of_the_callback_is_the_same_to_the_byte() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let mut seen_refusals = Vec::new();
    let mut refuse = async |query: String, provider: &str, cookie: &str, why: &str| {
        let landed = callback(&h, provider, &query, cookie).await;
        assert!(landed.not_stored());
        let (page, _, _) = landed.landing();
        assert_eq!(landed.headers["location"], refused_landing().as_str(), "{why}: {page}");
        // The cookie is cleared, whatever the answer.
        assert_eq!(
            landed.headers["set-cookie"],
            "aeacus_oidc=; Path=/auth/v1/oidc; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
        );
        seen_refusals.push((why.to_owned(), seen(&landed)));
    };
    let twisted = async |twist: Twist| {
        let started = start(&h, "good").await;
        let code = at_provider(&started, "good", "someone", &[(&user.email, true, true)], twist);
        (answer(&started, &code, "good"), started.cookie)
    };

    for (twist, why) in [
        (Twist::WrongNonce, "wrong_nonce"),
        (Twist::OtherKey, "bad_signature"),
        (Twist::OtherIssuer, "wrong_issuer"),
        (Twist::Expired, "expired_token"),
        (Twist::OtherAudience, "wrong_audience"),
        (Twist::UserInfoOfAnother, "wrong_subject"),
        (Twist::OtherTokenType, "token_refused"),
    ] {
        let (query, cookie) = twisted(twist).await;
        refuse(query, "good", &cookie, why).await;
    }
    let started = start(&h, "github").await;
    let code = at_provider(
        &started,
        "github",
        "7",
        &[(&user.email, true, true)],
        Twist::OtherTokenType,
    );
    let query = format!("code={code}&state={}", started.asked["state"]);
    refuse(query, "github", &started.cookie, "token_refused").await;
    // A mix-up: the answer says it is another issuer's (RFC 9207).
    let started = start(&h, "good").await;
    let code = at_provider(&started, "good", "someone", &[(&user.email, true, true)], Twist::None);
    refuse(
        answer(&started, &code, "other"),
        "good",
        &started.cookie,
        "wrong_issuer",
    )
    .await;
    // No `iss`, from a provider that says it sends one.
    let started = start(&h, "good").await;
    let code = at_provider(&started, "good", "someone", &[(&user.email, true, true)], Twist::None);
    let query = format!("code={code}&state={}", started.asked["state"]);
    refuse(query, "good", &started.cookie, "no_issuer").await;
    // The answer to one provider, at another's redirection URI.
    let started = start(&h, "good").await;
    let code = at_provider(&started, "good", "someone", &[(&user.email, true, true)], Twist::None);
    refuse(
        answer(&started, &code, "good"),
        "other",
        &started.cookie,
        "wrong_provider",
    )
    .await;
    // Another browser: no cookie, or another's.
    let started = start(&h, "good").await;
    let code = at_provider(&started, "good", "someone", &[(&user.email, true, true)], Twist::None);
    refuse(answer(&started, &code, "good"), "good", "", "other_browser").await;
    let elsewhere = start(&h, "good").await;
    refuse(
        answer(&started, &code, "good"),
        "good",
        &elsewhere.cookie,
        "other_browser",
    )
    .await;
    // The provider's refusal, a state nobody was given, none at all, a provider nobody named.
    let query = format!("error=access_denied&state={}", started.asked["state"]);
    refuse(query, "good", &started.cookie, "provider_error").await;
    refuse("code=x&state=nobody-s".to_owned(), "good", &started.cookie, "no_flow").await;
    refuse("code=x".to_owned(), "good", &started.cookie, "no_state").await;
    refuse(
        answer(&started, &code, "good"),
        "nobody",
        &started.cookie,
        "provider_not_found",
    )
    .await;
    // A replayed state: good once.
    let (query, cookie) = twisted(Twist::None).await;
    let landed = callback(&h, "good", &query, &cookie).await;
    assert_eq!(landed.landing().0, LANDING);
    refuse(query, "good", &cookie, "no_flow").await;
    // Run out: a state is good for ten minutes.
    let (query, cookie) = twisted(Twist::None).await;
    h.advance(601);
    refuse(query, "good", &cookie, "expired").await;

    let (_, first) = &seen_refusals[0];
    for (why, other) in &seen_refusals {
        assert_eq!(other, first, "{why}");
    }
    // The audit log has each cause.
    let refused = |entry: &Value| entry["action"] == "sign_in_refused" && entry["method"] == "oidc";
    let reasons = h.reasons(refused).await;
    for (why, _) in &seen_refusals {
        assert!(reasons.contains(why), "{why} not in {reasons:?}");
    }
}

#[tokio::test]
async fn the_code_is_traded_once_and_only_with_the_app_s_verifier() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let started = start(&h, "good").await;
    let code = at_provider(&started, "good", "trader", &[(&user.email, true, true)], Twist::None);
    let landed = callback(&h, "good", &answer(&started, &code, "good"), &started.cookie).await;
    let (_, query, _) = landed.landing();
    let code = &query["code"];
    // A page that merely saw the redirect has no verifier.
    let (other, _) = pkce();
    let wrong = trade(&h, code, &other).await;
    let detail = wrong.refused(400, "invalid_grant").to_owned();
    assert!(wrong.not_stored());
    let session = trade(&h, code, &started.verifier).await.ok().clone();
    let token = session["access_token"].as_str().unwrap();
    h.as_user(token, "PATCH", "/me", json!({})).await.ok();
    // Traded again, it is refused, and the session it made ends (RFC 6749 section 4.1.2).
    let used = trade(&h, code, &started.verifier).await;
    assert_eq!(used.refused(400, "invalid_grant"), detail);
    assert_eq!(used.text, wrong.text);
    h.as_user(token, "PATCH", "/me", json!({}))
        .await
        .refused(401, "session_ended");
    h.refresh(&session["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
    let mut reused = h.db.audit_log().await;
    reused.retain(|entry| entry["reason"] == "code_reused" && entry["method"] == "oidc");
    assert!(reused.iter().any(|e| e["sessions_ended"] == 1), "{reused:?}");
    let told = h.told(&user.id).await;
    assert!(told.contains(&"session_ended:code_reused".to_owned()), "{told:?}");
    // Nothing of the account is kept once its code is traded, but hashes.
    let left = h.db.count("oidc_flows", "subject", &account("trader")).await;
    assert_eq!(left, 0);
    // A code run out.
    let started = start(&h, "good").await;
    let code = at_provider(&started, "good", "trader", &[(&user.email, true, true)], Twist::None);
    let landed = callback(&h, "good", &answer(&started, &code, "good"), &started.cookie).await;
    let (_, query, _) = landed.landing();
    h.advance(301);
    assert_eq!(trade(&h, &query["code"], &started.verifier).await.text, wrong.text);
}

#[tokio::test]
async fn flows_that_ran_out_are_deleted() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let started = start(&h, "good").await;
    let digest = Sha256::digest(started.asked["state"].as_bytes());
    let state_hash: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let count = || h.db.count("oidc_flows", "state_hash", &state_hash);
    assert_eq!(count().await, 1);
    h.service
        .delete_expired(std::time::Duration::from_hours(1))
        .await
        .unwrap();
    assert_eq!(count().await, 1);
    // Aged rather than the clock moved: the tests share a database.
    h.db.age("oidc_flows", "state_hash", &state_hash, 2 * 86_400).await;
    let deleted = h
        .service
        .delete_expired(std::time::Duration::from_hours(1))
        .await
        .unwrap();
    assert!(deleted.methods["oidc"] >= 1, "{deleted:?}");
    assert_eq!(count().await, 0);
}

#[tokio::test]
async fn the_settings_name_the_providers() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let settings = h.send("GET", "/settings", &[], None).await;
    assert_eq!(
        settings.ok()["methods"]["oidc"],
        json!({"providers": ["good", "other", "github"], "lifetime": 600})
    );
    // A provider nobody named, and a malformed request: refused before anything is kept.
    let (_, challenge) = pkce();
    let uri = format!("/oidc/nobody/authorize?code_challenge={challenge}&code_challenge_method=S256");
    h.send("GET", &uri, &[], None).await.refused(404, "provider_not_found");
    let uri = format!("/oidc/good/authorize?code_challenge={challenge}&code_challenge_method=plain");
    h.send("GET", &uri, &[], None).await.refused(400, "invalid_request");
}

// --- a user signed in links an account -------------------------------------------------------------------

/// The ways in of a user: kind and subject, oldest first, and their ids.
async fn ways_in(h: &Harness, token: &str) -> Vec<(String, String, String)> {
    let listed = h.as_user(token, "GET", "/me/identities", json!(null)).await;
    let listed = listed.ok()["identities"].as_array().unwrap().clone();
    let field = |identity: &Value, name: &str| identity[name].as_str().unwrap().to_owned();
    listed
        .iter()
        .map(|identity| {
            (
                field(identity, "kind"),
                field(identity, "subject"),
                field(identity, "id"),
            )
        })
        .collect()
}

/// The subjects of the notices e-mailed to an address: `good added`, as the test template has it.
fn notices(h: &Harness, email: &str) -> Vec<String> {
    let sent = h.outbox.sent.lock().unwrap();
    let notices = sent.iter().filter(|e| e.to == email && e.subject == NOTICE_SUBJECT);
    notices.map(|e| e.html.expose().clone()).collect()
}

#[tokio::test]
async fn a_user_links_an_account_of_another_address_signs_in_by_it_and_unlinks_it() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let token = proved(&h, &user).await;
    let sub = Uuid::new_v4().to_string();
    // Another address, which the provider does not even say is verified: the user has proved itself.
    let added = link(&h, &token, &sub, "elsewhere@example.test").await;
    assert!(added.not_stored());
    let added = added.ok().clone();
    assert_eq!(
        (&added["kind"], &added["subject"]),
        (&json!("oidc"), &json!(account(&sub)))
    );
    assert_eq!(added["provider"], "good");
    let listed = h.as_user(&token, "GET", "/me/identities", json!(null)).await;
    let listed = listed.ok()["identities"].as_array().unwrap().clone();
    let providers: Vec<&Value> = listed.iter().map(|way| &way["provider"]).collect();
    assert_eq!(providers, [&Value::Null, &json!("good")]);
    let ways = ways_in(&h, &token).await;
    assert_eq!(
        ways.iter()
            .map(|(kind, subject, _)| (kind.as_str(), subject.clone()))
            .collect::<Vec<_>>(),
        [("email", user.email.clone()), ("oidc", account(&sub))]
    );
    let entries = h.audit(&user.id).await;
    let entry = entries.iter().find(|e| e["action"] == "identity_added").unwrap();
    assert_eq!((&entry["by"], &entry["kind"]), (&json!("user"), &json!("oidc")));
    assert_eq!(entry["identity_id"], added["id"]);
    // The provider's answer names the user it links to.
    assert!(entries.iter().any(|e| e["action"] == "provider_answered"));
    assert_eq!(notices(&h, &user.email), ["good added"]);
    // Nothing of the account is kept once its code is used.
    let left = h.db.count("oidc_flows", "subject", &account(&sub)).await;
    assert_eq!(left, 0);

    // The account signs in by itself, to the user, whatever address it says.
    let session = sign_in(&h, &sub, "elsewhere@example.test", false).await;
    assert_eq!(session.ok()["user"]["id"], user.id.as_str());

    // Unlinked: a way in removed as any, after a fresh proof; the account then signs in nobody.
    let remove = async |id: &str| {
        h.as_user(&token, "DELETE", &format!("/me/identities/{id}"), json!(null))
            .await
    };
    assert_eq!(remove(&ways[1].2).await.status, 204);
    sign_in(&h, &sub, "elsewhere@example.test", false)
        .await
        .refused(403, "no_user");
    assert_eq!(notices(&h, &user.email), ["good added", "good removed"]);

    // Linked again, the address removed: the account is the last way in, and is kept.
    link(&h, &token, &sub, "elsewhere@example.test").await.ok();
    assert_eq!(remove(&ways[0].2).await.status, 204);
    let ways = ways_in(&h, &token).await;
    assert_eq!(ways.len(), 1);
    let last = remove(&ways[0].2).await;
    assert_eq!(last.refused(409, "last_identity"), "A user keeps one way in at least");
    let told = h.told(&user.id).await;
    assert!(
        told.contains(&"identity_remove_refused:last_identity".to_owned()),
        "{told:?}"
    );
}

#[tokio::test]
async fn linking_needs_a_user_signed_in_who_has_just_proved_itself_again() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let token = session["access_token"].as_str().unwrap();
    // The sign-in that opened the session is no such proof (RFC 9470 section 3).
    let (asked, _) = ask_link(&h, token, "good").await;
    asked.refused(401, "insufficient_user_authentication");
    assert!(asked.not_stored());
    let challenge = asked.headers["www-authenticate"].to_str().unwrap();
    assert!(
        challenge.starts_with(r#"Bearer error="insufficient_user_authentication""#),
        "{challenge}"
    );
    // Nobody signed in: refused before anything is kept.
    let (verifier, challenge) = pkce();
    let body = json!({"code_challenge": challenge, "code_challenge_method": "S256"});
    h.call("POST", "/oidc/good/link", body)
        .await
        .refused(401, "token_missing");
    let body = json!({"code": "0".repeat(64), "code_verifier": verifier});
    h.call("POST", "/oidc/link", body).await.refused(401, "token_missing");
    // A proof that has gone stale by the finish: refused, and the code left for after a new one.
    let token = proved(&h, &user).await;
    h.advance(100);
    let sub = Uuid::new_v4().to_string();
    let (code, verifier) = link_answered(&h, &token, &sub, "stale@example.test").await;
    // The proof is five minutes old; the code, not yet.
    h.advance(201);
    let refused = finish_link(&h, &token, &code, &verifier).await;
    refused.refused(401, "insufficient_user_authentication");
    assert!(refused.headers.contains_key("www-authenticate"));
    let link = h.generate(&user).await;
    let again = json!({"token": link["token"]});
    h.as_user(&token, "POST", "/magic-link/verify", again).await.ok();
    finish_link(&h, &token, &code, &verifier).await.ok();
    let told = h.told(&user.id).await;
    let stale = told
        .iter()
        .filter(|said| *said == "identity_add_refused:insufficient_user_authentication")
        .count();
    assert_eq!(stale, 2, "{told:?}");
}

#[tokio::test]
async fn an_account_linked_to_another_user_is_refused_and_one_of_the_user_s_is_told() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let (user, other) = (h.user(json!({})).await, h.user(json!({})).await);
    let sub = Uuid::new_v4().to_string();
    // The other user's by its verified address.
    sign_in(&h, &sub, &other.email, true).await.ok();
    let token = proved(&h, &user).await;
    let (code, verifier) = link_answered(&h, &token, &sub, &other.email).await;
    let taken = finish_link(&h, &token, &code, &verifier).await;
    taken.refused(409, "identity_taken");
    assert!(
        h.told(&user.id)
            .await
            .contains(&"identity_add_refused:identity_taken".to_owned())
    );
    assert!(notices(&h, &user.email).is_empty());
    let owner = h.db.the_cell("identities", "user_id", "subject", &account(&sub)).await;
    assert_eq!(owner, other.id.as_str());

    // An account that is the user's already: a clear answer, and nothing added.
    let mine = Uuid::new_v4().to_string();
    link(&h, &token, &mine, "mine@example.test").await.ok();
    let again = link(&h, &token, &mine, "mine@example.test").await;
    again.refused(409, "identity_linked");
    assert!(
        h.told(&user.id)
            .await
            .contains(&"identity_add_refused:identity_linked".to_owned())
    );
    assert_eq!(ways_in(&h, &token).await.len(), 2);
    assert_eq!(notices(&h, &user.email), ["good added"]);
}

#[tokio::test]
async fn a_link_s_code_is_never_a_sign_in_s_nor_the_other_way_round() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let token = proved(&h, &user).await;
    let sub = Uuid::new_v4().to_string();
    // A link's code traded for a session: no such code, and it is not used up.
    let (code, verifier) = link_answered(&h, &token, &sub, &user.email).await;
    let refused = trade(&h, &code, &verifier).await;
    refused.refused(400, "invalid_grant");
    // Nor finished from another session of the same user.
    let elsewhere = proved(&h, &user).await;
    let other_session = finish_link(&h, &elsewhere, &code, &verifier).await;
    other_session.refused(400, "invalid_grant");
    assert_eq!(other_session.text, refused.text);
    // A wrong verifier.
    let (wrong, _) = pkce();
    assert_eq!(finish_link(&h, &token, &code, &wrong).await.text, refused.text);
    finish_link(&h, &token, &code, &verifier).await.ok();
    // Used once: refused, as any used code.
    assert_eq!(finish_link(&h, &token, &code, &verifier).await.text, refused.text);

    // A sign-in's code posted to the link's finish: no such code, and it still signs in.
    let started = start(&h, "good").await;
    let other = Uuid::new_v4().to_string();
    let at = at_provider(&started, "good", &other, &[(&user.email, true, true)], Twist::None);
    let landed = callback(&h, "good", &answer(&started, &at, "good"), &started.cookie).await;
    let (_, query, _) = landed.landing();
    let linked = finish_link(&h, &token, &query["code"], &started.verifier).await;
    assert_eq!(linked.text, refused.text);
    trade(&h, &query["code"], &started.verifier).await.ok();

    let refused = |entry: &Value| entry["user_id"] == user.id.as_str() && entry["action"] == "identity_add_refused";
    let reasons = h.reasons(refused).await;
    for why in ["other_session", "wrong_verifier", "code_reused", "no_flow"] {
        assert!(reasons.iter().any(|reason| reason == why), "{why} not in {reasons:?}");
    }
}

#[tokio::test]
async fn a_link_s_refusals_at_the_browser_are_the_sign_in_s_to_the_byte() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let token = proved(&h, &user).await;
    // A sign-in's refusal, to compare with.
    let started = start(&h, "good").await;
    let sign_in_s = callback(&h, "good", "code=x&state=nobody-s", &started.cookie).await;
    assert_eq!(sign_in_s.headers["location"], refused_landing().as_str());
    let sign_in_s = seen(&sign_in_s);

    // A replayed state: good once.
    let started = link_started(&h, &token, "good").await;
    let code = at_provider(&started, "good", "replayed", &[(&user.email, true, true)], Twist::None);
    let query = answer(&started, &code, "good");
    assert_eq!(callback(&h, "good", &query, &started.cookie).await.landing().0, LANDING);
    assert_eq!(seen(&callback(&h, "good", &query, &started.cookie).await), sign_in_s);
    // A wrong nonce, and another browser.
    let started = link_started(&h, &token, "good").await;
    let code = at_provider(
        &started,
        "good",
        "nonce",
        &[(&user.email, true, true)],
        Twist::WrongNonce,
    );
    let query = answer(&started, &code, "good");
    assert_eq!(seen(&callback(&h, "good", &query, &started.cookie).await), sign_in_s);
    let started = link_started(&h, &token, "good").await;
    let code = at_provider(&started, "good", "browser", &[(&user.email, true, true)], Twist::None);
    let query = answer(&started, &code, "good");
    assert_eq!(seen(&callback(&h, "good", &query, "").await), sign_in_s);

    // A link's start opened twice, at another provider, or not at all: the same landing.
    let (asked, _) = ask_link(&h, &token, "good").await;
    let url = asked.ok()["url"].as_str().unwrap().to_owned();
    open_link(&h, &url.replace("/good/", "/other/")).await;
    let opened = open_link(&h, &url).await;
    assert_eq!(opened.landing().0, format!("{}/authorize", issuer("good")));
    assert_eq!(seen(&open_link(&h, &url).await), sign_in_s);
    assert_eq!(
        seen(&open_link(&h, &format!("{ISSUER}/oidc/good/link")).await),
        sign_in_s
    );

    // The audit log says why, of the user's link; a state or a start used up names nobody.
    let told = h.told(&user.id).await;
    for why in ["wrong_nonce", "other_browser"] {
        let said = format!("identity_add_refused:{why}");
        assert!(told.contains(&said), "{said} not in {told:?}");
    }
    let refused = |entry: &Value| {
        let provider = entry["provider"] == "good" || entry["provider"] == "other";
        entry["action"] == "identity_add_refused" && entry["user_id"].is_null() && provider
    };
    let reasons = h.reasons(refused).await;
    for why in ["no_flow", "no_start"] {
        assert!(reasons.iter().any(|reason| reason == why), "{why} not in {reasons:?}");
    }
}

// --- a host that renders its pages on the server -------------------------------------------------------

const VERIFIER: &str = "aeacus_oidc_verifier";

/// What an answer does to the browser's cookies: each one's value, empty for one cleared. Every cookie
/// of the method's is for its routes alone, over HTTPS, and never a script's.
fn cookies(answer: &Answer) -> Vec<(String, String)> {
    let mut set = Vec::new();
    for cookie in answer.headers.get_all("set-cookie") {
        let cookie = cookie.to_str().unwrap();
        let (pair, attributes) = cookie.split_once("; ").unwrap();
        let (name, value) = pair.split_once('=').unwrap();
        if name.starts_with("aeacus_oidc") {
            let age = if value.is_empty() { 0 } else { 600 };
            let expected = format!("Path=/auth/v1/oidc; Max-Age={age}; Secure; HttpOnly; SameSite=Lax");
            assert_eq!(attributes, expected);
        }
        set.push((name.to_owned(), value.to_owned()));
    }
    set.sort();
    set
}

/// The browser, having followed the host's link to `start` and signed in at the provider, back from the
/// callback: the landing it is sent to (a path of the router's) and its verifier's cookie.
async fn sent_to_landing(h: &Harness, sub: &str, email: &str, redirect_to: &str) -> (String, String) {
    let start = format!("/oidc/good/start?redirect_to={redirect_to}");
    started_to_landing(h, &start, &[], sub, email).await
}

/// The same, from the link to `start` the host wrote and what the browser sends with it.
async fn started_to_landing(
    h: &Harness,
    start: &str,
    headers: &[(&str, &str)],
    sub: &str,
    email: &str,
) -> (String, String) {
    let (started, verifier) = hosted_start(h, start, headers, "good").await;
    let code = at_provider(&started, "good", sub, &[(email, true, true)], Twist::None);
    hosted_back(h, "good", &started, &verifier, &code).await
}

/// The host's link to `start` followed: what the provider was asked, and the verifier's cookie.
async fn hosted_start(h: &Harness, start: &str, headers: &[(&str, &str)], provider: &str) -> (Started, String) {
    let sent = h.send("GET", start, headers, None).await;
    let started = sent_to(&sent, provider, String::new());
    let set = cookies(&sent);
    assert_eq!(set.len(), 2, "{set:?}");
    let verifier = format!("{VERIFIER}={}", set[1].1);
    // RFC 7636 section 4.1: 256 random bits. It never leaves the server and the browser's cookie.
    assert_eq!(set[1].1.len(), 64);
    assert!(!sent.headers["location"].to_str().unwrap().contains(&set[1].1));
    (started, verifier)
}

/// The browser back from the provider with its code, through the callback: the landing it is sent
/// to (a path of the router's) and its verifier's cookie.
async fn hosted_back(h: &Harness, provider: &str, started: &Started, verifier: &str, code: &str) -> (String, String) {
    let both = format!("{}; {verifier}", started.cookie);
    let back = callback(h, provider, &answer(started, code, provider), &both).await;
    // The browser's key is cleared; the verifier waits for the landing.
    assert_eq!(cookies(&back), [("aeacus_oidc".to_owned(), String::new())]);
    let location = back.headers["location"].to_str().unwrap();
    let path = location.strip_prefix(ISSUER).expect("a landing of the server's own");
    assert!(path.starts_with(&format!("/oidc/{provider}/landing?")), "{path}");
    (path.to_owned(), verifier.to_owned())
}

/// The landing answered: the host's answer, with the verifier's cookie cleared and nothing cached.
async fn land(h: &Harness, path: &str, cookie: &str) -> Answer {
    let landed = h.send("GET", path, &[("cookie", cookie)], None).await;
    assert!(landed.not_stored());
    let cleared = (VERIFIER.to_owned(), String::new());
    assert!(cookies(&landed).contains(&cleared), "the verifier's cookie was left");
    landed
}

/// Issue 33 with issue 32: a provider's button works for someone new with a link and the hook alone.
#[tokio::test]
async fn a_host_signs_a_new_user_in_with_only_a_link_and_its_hook() {
    let h = harness!(|config| config.sign_up = SignUp::Public, None, HOSTED);
    let email = format!("new-{}@example.test", Uuid::new_v4().simple());
    let sub = Uuid::new_v4().to_string();
    let (path, verifier) = sent_to_landing(&h, &sub, &email, LANDING).await;

    let landed = land(&h, &path, &verifier).await;
    // The host's hook answered: its own cookie, and the page the link asked for.
    let (page, query, _) = landed.landing();
    assert_eq!((page.as_str(), query.len()), (LANDING, 0));
    let set = cookies(&landed);
    let (name, token) = &set[1];
    assert_eq!((set.len(), name.as_str()), (2, "host_session"));
    assert_eq!(claims_of(token)["email"], email.as_str());

    // The code was used up in the step that made the session: the landing opened again is refused, and
    // the session it made ends (RFC 6749 section 4.1.2).
    let again = land(&h, &path, &verifier).await;
    assert_eq!(again.status.as_u16(), 400);
    assert!(again.text.starts_with("invalid_grant: "), "{}", again.text);
    let ended = h.as_user(token, "GET", "/me/identities", json!(null)).await;
    assert_eq!(ended.status.as_u16(), 401, "{}", ended.text);
}

#[tokio::test]
async fn a_hosted_sign_in_s_refusals_are_the_host_s_page_and_leave_no_cookie() {
    let h = harness!(|_| {}, None, HOSTED);
    let user = h.user(json!({})).await;
    let sub = Uuid::new_v4().to_string();
    let (path, verifier) = sent_to_landing(&h, &sub, &user.email, LANDING).await;

    // Every refusal of the code is one answer, whatever the cause: no cookie, another's verifier, no
    // code, a code nobody was given.
    let other = format!("{VERIFIER}={}", "0".repeat(64));
    let unknown = format!("/oidc/good/landing?redirect_to={LANDING}&code={}", "0".repeat(64));
    let no_code = format!("/oidc/good/landing?redirect_to={LANDING}");
    let tries = [
        (path.as_str(), "", "no_verifier"),
        (path.as_str(), other.as_str(), "wrong_verifier"),
        (no_code.as_str(), verifier.as_str(), "no_code"),
        (unknown.as_str(), verifier.as_str(), "no_flow"),
    ];
    let mut answers = Vec::new();
    for (path, cookie, why) in tries {
        let refused = land(&h, path, cookie).await;
        assert_eq!(refused.status.as_u16(), 400, "{why}");
        answers.push(seen(&refused));
        let reasons = h.reasons(|entry| entry["action"] == "sign_in_refused").await;
        assert!(reasons.iter().any(|reason| reason == why), "{why} not in {reasons:?}");
    }
    assert!(answers.iter().all(|answer| *answer == answers[0]), "{answers:?}");
    // None of them used the code up: with its verifier, it still signs in.
    let landed = land(&h, &path, &verifier).await;
    assert_eq!(landed.landing().0, LANDING);

    // The provider's answer refused: the host's page, not the site with an error in its query, and both
    // cookies cleared.
    let both = format!("aeacus_oidc=k; {verifier}");
    let refused = callback(&h, "good", "code=x&state=nobody-s", &both).await;
    assert_eq!(refused.status.as_u16(), 401);
    assert_eq!(
        refused.text,
        format!("provider_invalid: The provider's answer is wrong, used or has run out (from {SITE})")
    );
    assert!(refused.not_stored());
    let cleared = [
        ("aeacus_oidc".to_owned(), String::new()),
        (VERIFIER.to_owned(), String::new()),
    ];
    assert_eq!(cookies(&refused), cleared);
    // No state and no cookie, so nothing that says who started it: the host's page too.
    let bare = callback(&h, "good", "error=access_denied", "").await;
    assert_eq!(seen(&bare), seen(&refused));

    // A provider the host has not: its page too, and no cookie set.
    let nowhere = h.send("GET", "/oidc/nowhere/start", &[], None).await;
    assert_eq!((nowhere.status.as_u16(), cookies(&nowhere).len()), (404, 0));
    assert!(nowhere.text.starts_with("provider_not_found: "), "{}", nowhere.text);
}

/// A host with pages of its own and apps beside them: a provider's answer refused is told to whoever started
/// the flow, a sign-in or a link, the same to the byte whatever the cause, its browser's cookies run out or not.
#[tokio::test]
async fn a_refused_answer_goes_to_the_host_s_page_or_to_the_site_by_who_started_the_flow() {
    let h = harness!(|_| {}, None, HOSTED);
    let user = h.user(json!({})).await;
    let token = proved(&h, &user).await;
    let signed_in = format!("host_session={token}");
    let own = [("sec-fetch-site", "same-origin"), ("cookie", signed_in.as_str())];
    // Two of each: one's time runs out, and the other is deleted.
    let (mut hosted, mut apps, mut verifier) = (Vec::new(), Vec::new(), String::new());
    for _ in 0..2 {
        hosted.push(hosted_start(&h, "/oidc/good/start", &[], "good").await.0);
        let link = hosted_start(&h, "/oidc/good/start?intent=link", &own, "good").await;
        hosted.push(link.0);
        verifier = link.1;
        apps.push(start(&h, "good").await);
        apps.push(link_started(&h, &token, "good").await);
    }
    let mut refusals = [Vec::new(), Vec::new()];
    for (flows, refusals) in [&hosted, &apps].into_iter().zip(&mut refusals) {
        for started in flows {
            // The provider's refusal, to a browser that has every cookie, another tab's verifier too; then a
            // code, to one that has none left.
            let refused = format!("error=access_denied&state={}", started.asked["state"]);
            let both = format!("{}; {verifier}", started.cookie);
            refusals.push(seen(&callback(&h, "good", &refused, &both).await));
            refusals.push(seen(
                &callback(&h, "good", &answer(started, "a-code", "good"), "").await,
            ));
        }
    }
    h.advance(601);
    for (flows, refusals) in [&hosted, &apps].into_iter().zip(&mut refusals) {
        for (index, started) in flows.iter().enumerate() {
            if index > 1 {
                let state = sha256_hex(&started.asked["state"]);
                assert_eq!(h.db.delete("oidc_flows", "state_hash", &state).await, 1);
            }
            refusals.push(seen(
                &callback(&h, "good", &answer(started, "a-code", "good"), "").await,
            ));
        }
    }
    let [hosted, apps] = refusals;
    assert!(hosted.iter().all(|refusal| *refusal == hosted[0]), "{hosted:#?}");
    assert!(hosted[0].2.starts_with("provider_invalid: "), "{:?}", hosted[0]);
    assert!(apps.iter().all(|refusal| *refusal == apps[0]), "{apps:#?}");
    let location = ("location".to_owned(), refused_landing());
    assert!(apps[0].1.contains(&location), "{:?}", apps[0]);
    // The verifier the browser keeps for the host's pages is not the app's to clear.
    assert!(!format!("{:?}", apps[0]).contains(VERIFIER));
    let reasons = h.reasons(|entry| entry["action"] == "identity_add_refused").await;
    for why in ["provider_error", "other_browser", "expired"] {
        assert!(reasons.iter().any(|reason| reason == why), "{why} not in {reasons:?}");
    }
}

#[tokio::test]
async fn a_hosted_sign_in_lands_on_the_site_when_the_page_asked_for_is_not_allowed() {
    let h = harness!(|_| {}, None, HOSTED);
    let user = h.user(json!({})).await;
    let off_site = "https://evil.example.test/steal";
    // Asked for at the start: the flow lands on the site.
    let (path, verifier) = sent_to_landing(&h, &Uuid::new_v4().to_string(), &user.email, off_site).await;
    assert!(path.contains(&format!("redirect_to={}", encoded(SITE))), "{path}");
    assert_eq!(land(&h, &path, &verifier).await.landing().0, SITE);
    // Put in the landing's query by the browser: held to the allow list again.
    let (path, verifier) = sent_to_landing(&h, &Uuid::new_v4().to_string(), &user.email, LANDING).await;
    let changed = path.replace(&encoded(LANDING), &encoded(off_site));
    assert_ne!(changed, path);
    let landed = land(&h, &changed, &verifier).await;
    assert_eq!(landed.landing().0, SITE);
    assert_eq!(cookies(&landed)[1].0, "host_session");
    // None asked for: the site, never the page the link was on, the host's sign-in page, though the
    // allow list has it.
    let from = [("referer", "https://app.example.test/sign-in")];
    let sub = Uuid::new_v4().to_string();
    let (path, verifier) = started_to_landing(&h, "/oidc/good/start", &from, &sub, &user.email).await;
    assert!(path.contains(&format!("redirect_to={}", encoded(SITE))), "{path}");
    assert_eq!(land(&h, &path, &verifier).await.landing().0, SITE);
}

fn encoded(text: &str) -> String {
    url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
}

#[tokio::test]
async fn a_hosted_sign_in_asks_for_the_role_its_link_named() {
    let h = harness!(|_| {}, None, HOSTED);
    let user = h.user(json!({})).await;
    let link = format!("{LANDING}&account_role=student");
    let (path, verifier) = sent_to_landing(&h, &Uuid::new_v4().to_string(), &user.email, &link).await;
    assert!(path.contains("account_role=student"), "{path}");
    assert_eq!(land(&h, &path, &verifier).await.landing().0, LANDING);
    let entries = h.audit(&user.id).await;
    let signed_in = entries.iter().find(|entry| entry["action"] == "signed_in").unwrap();
    assert_eq!(signed_in["account_role"], "student");
    // What is no role's name is refused at the start, from the request's shape: the host's page.
    let refused = h.send("GET", "/oidc/good/start?account_role=Teacher!", &[], None).await;
    assert_eq!((refused.status.as_u16(), cookies(&refused).len()), (400, 0));
}

/// With a second step every user must have, and the hosted routes.
const HOSTED_WITH_SECOND_STEP: Methods = Methods {
    second: |store| Some(crate::common::totp::totp(store.clone(), true)),
    ..HOSTED
};

#[tokio::test]
async fn a_hosted_sign_in_gives_the_host_the_ticket_of_a_user_with_a_second_step() {
    let h = harness!(|_| {}, None, HOSTED_WITH_SECOND_STEP);
    let user = h.user(json!({})).await;
    let (path, verifier) = sent_to_landing(&h, &Uuid::new_v4().to_string(), &user.email, LANDING).await;
    let landed = land(&h, &path, &verifier).await;
    assert_eq!(landed.landing().0, format!("{SITE}/second-step"));
    assert_eq!(cookies(&landed)[1].0, "host_ticket");
}

// --- a user signed in on a host that renders its pages on the server ---------------------------------------

/// The host's cookie that names who is signed in, as a landing set it.
fn host_cookie(landed: &Answer) -> String {
    let set = cookies(landed);
    let session = set.iter().find(|(name, _)| name == "host_session");
    format!("host_session={}", session.expect("a session's cookie").1)
}

/// A user signed in on a browser by the host's link to `start`: the host's cookie there.
async fn hosted_session(h: &Harness, sub: &str, email: &str) -> String {
    let (path, verifier) = sent_to_landing(h, sub, email, LANDING).await;
    host_cookie(&land(h, &path, &verifier).await)
}

fn token_of(cookie: &str) -> &str {
    cookie.strip_prefix("host_session=").unwrap()
}

/// The server's time, which a test moves.
fn now(h: &Harness) -> i64 {
    h.clock.0.lock().unwrap().as_second()
}

const AGAIN: &str = "/oidc/good/start?intent=again&redirect_to=http://localhost:8080/auth/callback";

/// The browser sent by the host's link to prove its user again, the account `sub` authenticated at
/// the provider, back from the callback: the landing and the verifier's cookie.
async fn again_to_landing(h: &Harness, sub: &str, email: &str) -> (String, String) {
    let (started, verifier) = hosted_start(h, AGAIN, &[], "good").await;
    // OpenID Connect Core section 3.1.2.1: the provider is asked to authenticate the user.
    assert_eq!(started.asked["max_age"], "60");
    // Section 5.5.1: and `auth_time` as an Essential Claim, which some providers answer alone.
    assert_eq!(
        started.asked["claims"],
        r#"{"id_token":{"auth_time":{"essential":true}}}"#
    );
    // What the host named for a sign-in is not sent: the account is the one signed in.
    assert!(!started.asked.contains_key("prompt"));
    let code = at_provider(&started, "good", sub, &[(email, true, true)], Twist::None);
    // After the session it proves again.
    authenticated_at(&code, Some(now(h) + 1));
    hosted_back(h, "good", &started, &verifier, &code).await
}

fn proved_again(landed: &Answer) -> bool {
    let set = cookies(landed);
    let proved = set.contains(&("host_proved".to_owned(), "again".to_owned()));
    proved && !set.iter().any(|(name, _)| name == "host_session")
}

/// Issue 36: a host that lands sign-ins on the server takes its user through the provider again, and
/// what needs a fresh proof is then open to that session, with no verifier of the host's own.
#[tokio::test]
async fn a_hosted_user_proves_itself_again_and_ends_another_of_its_sessions() {
    let h = harness!(|_| {}, None, HOSTED);
    let user = h.user(json!({})).await;
    let sub = Uuid::new_v4().to_string();
    let cookie = hosted_session(&h, &sub, &user.email).await;
    let token = token_of(&cookie);
    let other = h.sign_in(&user).await;
    let other = other["access_token"].as_str().unwrap();
    let ending = format!("/session/{}", claims_of(other)["sid"].as_str().unwrap());
    // The sign-in that opened the session is no fresh proof.
    let refused = h.as_user(token, "DELETE", &ending, Value::Null).await;
    refused.refused(401, "insufficient_user_authentication");

    let (path, verifier) = again_to_landing(&h, &sub, &user.email).await;
    // What the flow is for is the store's to say: nothing in the landing's query does.
    assert!(!path.contains("again"), "{path}");
    let proved = land(&h, &path, &format!("{verifier}; {cookie}")).await;
    // The host was given a step, not a session: none was made.
    assert_eq!(proved.landing().0, LANDING);
    assert!(proved_again(&proved), "{:?}", cookies(&proved));
    assert_eq!(h.db.count("sessions", "user_id", &user.id).await, 2);
    let audited = h.audited(&user.id).await;
    assert!(audited.iter().any(|entry| entry == "proved_again"), "{audited:?}");

    let ended = h.as_user(token, "DELETE", &ending, Value::Null).await;
    assert_eq!(ended.status.as_u16(), 204, "{}", ended.text);
    let gone = h.as_user(other, "GET", "/me/identities", Value::Null).await;
    gone.refused(401, "session_ended");
}

#[tokio::test]
async fn a_proof_again_is_the_signed_in_user_s_or_is_refused_and_never_a_new_sign_in() {
    let h = harness!(|_| {}, None, HOSTED);
    let (user, other) = (h.user(json!({})).await, h.user(json!({})).await);
    let cookie = hosted_session(&h, &Uuid::new_v4().to_string(), &user.email).await;
    // The account that authenticates at the provider is another user's.
    let (path, verifier) = again_to_landing(&h, &Uuid::new_v4().to_string(), &other.email).await;
    let tries = [
        (cookie.clone(), 403, "other_user", "proof_again_refused", "other_user"),
        // A token no good as a bearer's is refused as everywhere, and nobody named is too.
        (
            "host_session=not-a-token".to_owned(),
            401,
            "token_invalid",
            "proof_again_refused",
            "",
        ),
        (String::new(), 401, "token_missing", "sign_in_refused", "not_signed_in"),
    ];
    for (signed_in, status, code, action, why) in tries {
        let refused = land(&h, &path, &format!("{verifier}; {signed_in}")).await;
        assert_eq!(refused.status.as_u16(), status, "{}", refused.text);
        assert!(refused.text.starts_with(&format!("{code}: ")), "{}", refused.text);
        let reasons = h.reasons(|entry| entry["action"] == action).await;
        assert!(
            why.is_empty() || reasons.iter().any(|reason| reason == why),
            "{reasons:?}"
        );
    }
    // None fell back to a new sign-in, and none used the code up: with the session of the user it
    // is for, it proves that user again.
    assert_eq!(h.db.count("sessions", "user_id", &other.id).await, 0);
    let theirs = h.sign_in(&other).await;
    let theirs = format!("host_session={}", theirs["access_token"].as_str().unwrap());
    let proved = land(&h, &path, &format!("{verifier}; {theirs}")).await;
    assert!(proved_again(&proved), "{}", proved.text);
    assert_eq!(h.db.count("sessions", "user_id", &other.id).await, 1);
    // Used up now.
    let again = land(&h, &path, &format!("{verifier}; {theirs}")).await;
    assert!(again.text.starts_with("invalid_grant: "), "{}", again.text);
}

#[tokio::test]
async fn a_hosted_sign_in_is_a_new_one_whoever_is_signed_in_on_the_browser() {
    let h = harness!(|_| {}, None, HOSTED);
    let (user, other) = (h.user(json!({})).await, h.user(json!({})).await);
    let sub = Uuid::new_v4().to_string();
    let cookie = hosted_session(&h, &sub, &user.email).await;
    // The browser still has the cookie, and someone else signs in on it: a session of their own, not
    // a proof refused as another user's.
    let (path, verifier) = sent_to_landing(&h, &Uuid::new_v4().to_string(), &other.email, LANDING).await;
    let landed = land(&h, &path, &format!("{verifier}; {cookie}")).await;
    assert_eq!(
        claims_of(token_of(&host_cookie(&landed)))["email"],
        other.email.as_str()
    );
    // The same user signs in again: a second session, and no step added to the first.
    let (path, verifier) = sent_to_landing(&h, &sub, &user.email, LANDING).await;
    let landed = land(&h, &path, &format!("{verifier}; {cookie}")).await;
    let (first, second) = (claims_of(token_of(&cookie)), claims_of(token_of(&host_cookie(&landed))));
    assert_ne!(first["sid"], second["sid"]);
    assert_eq!(h.db.count("sessions", "user_id", &user.id).await, 2);
    let audited = h.audited(&user.id).await;
    assert!(!audited.iter().any(|entry| entry == "proved_again"), "{audited:?}");
}

#[tokio::test]
async fn a_proof_again_is_taken_only_if_the_provider_authenticated_the_user_since_the_start() {
    let h = harness!(|_| {}, None, HOSTED);
    let user = h.user(json!({})).await;
    let sub = Uuid::new_v4().to_string();
    // A session still open at the provider, or a provider that does not say: the one refusal of its
    // answer, on the host's page, and both cookies cleared.
    for at in [Some(now(&h) - 3600), None] {
        let (started, verifier) = hosted_start(&h, AGAIN, &[], "good").await;
        let code = at_provider(&started, "good", &sub, &[(&user.email, true, true)], Twist::None);
        authenticated_at(&code, at);
        let both = format!("{}; {verifier}", started.cookie);
        let refused = callback(&h, "good", &answer(&started, &code, "good"), &both).await;
        assert_eq!(refused.status.as_u16(), 401, "{}", refused.text);
        assert!(refused.text.starts_with("provider_invalid: "), "{}", refused.text);
        let cleared = [
            ("aeacus_oidc".to_owned(), String::new()),
            (VERIFIER.to_owned(), String::new()),
        ];
        assert_eq!(cookies(&refused), cleared);
    }
    let reasons = h.reasons(|entry| entry["action"] == "sign_in_refused").await;
    let stale = reasons.iter().filter(|reason| *reason == "not_authenticated_again");
    // The log is every test's: others are refused so too.
    assert!(stale.count() >= 2, "{reasons:?}");
    // A sign-in asks no such thing of the provider: only what the host named for a sign-in.
    let (started, _) = hosted_start(&h, "/oidc/good/start", &[], "good").await;
    assert!(!started.asked.contains_key("max_age"));
    assert_eq!(started.asked["prompt"], "select_account");

    // GitHub has no ID token to say when the user authenticated: refused at the start, from the
    // settings, as is an intent there is none of.
    for start in ["/oidc/github/start?intent=again", "/oidc/good/start?intent=else"] {
        let refused = h.send("GET", start, &[], None).await;
        assert_eq!((refused.status.as_u16(), cookies(&refused).len()), (400, 0), "{start}");
        assert!(refused.text.starts_with("invalid_request: "), "{}", refused.text);
    }
}

// --- an app's user proves itself again -----------------------------------------------------------------

const APP_AGAIN: &str = "&intent=again";

/// A flow the app started to prove its user again, the account `sub` authenticated at the provider
/// since: the code it landed with, and the app's verifier.
async fn app_again(h: &Harness, sub: &str, email: &str) -> (String, String) {
    let started = start_for(h, "good", APP_AGAIN).await;
    // OpenID Connect Core section 3.1.2.1: the provider is asked to authenticate the user.
    assert_eq!(started.asked["max_age"], "60");
    // Section 5.5.1: and `auth_time` as an Essential Claim, which some providers answer alone.
    assert_eq!(
        started.asked["claims"],
        r#"{"id_token":{"auth_time":{"essential":true}}}"#
    );
    let code = at_provider(&started, "good", sub, &[(email, true, true)], Twist::None);
    // After the session it proves again.
    authenticated_at(&code, Some(now(h) + 1));
    let landed = callback(h, "good", &answer(&started, &code, "good"), &started.cookie).await;
    let (page, query, _) = landed.landing();
    assert_eq!(page, LANDING, "{query:?}");
    (query["code"].clone(), started.verifier)
}

fn token(session: &Value) -> String {
    session["access_token"].as_str().unwrap().to_owned()
}

/// The app's route has the hosted route's rule: a proof again is asked for as the flow is started,
/// and a bearer makes no proof of a code that was not.
#[tokio::test]
async fn an_app_proves_its_user_again_only_by_a_flow_started_for_it() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let sub = Uuid::new_v4().to_string();
    let mine = token(sign_in(&h, &sub, &user.email, true).await.ok());
    let other = token(&h.sign_in(&user).await);
    let ending = format!("/session/{}", claims_of(&other)["sid"].as_str().unwrap());

    // A sign-in's code with a bearer: the provider was not asked to authenticate the user.
    let started = start(&h, "good").await;
    assert!(!started.asked.contains_key("max_age"));
    let code = at_provider(&started, "good", &sub, &[(&user.email, true, true)], Twist::None);
    let landed = callback(&h, "good", &answer(&started, &code, "good"), &started.cookie).await;
    let code = landed.landing().1["code"].clone();
    let refused = trade_as(&h, &mine, &code, &started.verifier).await;
    refused.refused(400, "invalid_request");
    let reasons = h.reasons(|entry| entry["action"] == "proof_again_refused").await;
    assert!(
        reasons.iter().any(|reason| reason == "not_started_again"),
        "{reasons:?}"
    );
    let stale = h.as_user(&mine, "DELETE", &ending, Value::Null).await;
    stale.refused(401, "insufficient_user_authentication");
    // It is not used up, and is still the sign-in it was started as.
    assert!(trade(&h, &code, &started.verifier).await.ok()["access_token"].is_string());
    assert_eq!(h.db.count("sessions", "user_id", &user.id).await, 3);

    // A flow started for it: never a session, and with the user's token a step.
    let (code, verifier) = app_again(&h, &sub, &user.email).await;
    trade(&h, &code, &verifier).await.refused(401, "token_missing");
    let bad = trade_as(&h, "not-a-token", &code, &verifier).await;
    bad.refused(401, "token_invalid");
    let proved = trade_as(&h, &mine, &code, &verifier).await;
    assert!(proved.ok()["auth_time"].is_number(), "{}", proved.text);
    assert_eq!(h.db.count("sessions", "user_id", &user.id).await, 3);
    let ended = h.as_user(&mine, "DELETE", &ending, Value::Null).await;
    assert_eq!(ended.status.as_u16(), 204, "{}", ended.text);
    // Used up now.
    let again = trade_as(&h, &mine, &code, &verifier).await;
    again.refused(400, "invalid_grant");
}

#[tokio::test]
async fn an_app_s_proof_again_is_held_to_the_provider_s_auth_time_and_to_its_user() {
    let h = harness!(|_| {}, None, PROVIDERS);
    let (user, other) = (h.user(json!({})).await, h.user(json!({})).await);
    let (mine, theirs) = (token(&h.sign_in(&user).await), token(&h.sign_in(&other).await));
    // A session still open at the provider, a provider that does not say, or one that says no time there
    // is (milliseconds): the callback's one refusal.
    for at in [Some(now(&h) - 3600), None, Some(now(&h) * 1000)] {
        let started = start_for(&h, "good", APP_AGAIN).await;
        let sub = Uuid::new_v4().to_string();
        let code = at_provider(&started, "good", &sub, &[(&user.email, true, true)], Twist::None);
        authenticated_at(&code, at);
        let refused = callback(&h, "good", &answer(&started, &code, "good"), &started.cookie).await;
        assert_eq!(refused.headers["location"], refused_landing().as_str());
    }
    let reasons = h.reasons(|entry| entry["action"] == "sign_in_refused").await;
    let stale = reasons.iter().filter(|reason| *reason == "not_authenticated_again");
    assert!(stale.count() >= 3, "{reasons:?}");

    // The account that authenticated is another user's: refused, and not used up.
    let (code, verifier) = app_again(&h, &Uuid::new_v4().to_string(), &other.email).await;
    let refused = trade_as(&h, &mine, &code, &verifier).await;
    refused.refused(403, "other_user");
    let proved = trade_as(&h, &theirs, &code, &verifier).await;
    assert!(proved.ok()["auth_time"].is_number(), "{}", proved.text);

    // OWASP ASVS 5.0 requirement 7.5.1: the sign-in at the provider that opened the session, or one
    // older, proves nothing again, though it be within the minute the callback allows. Refused, and
    // the code not used up.
    let sub = Uuid::new_v4().to_string();
    let session = sign_in(&h, &sub, &user.email, true).await;
    let fresh = token(session.ok());
    h.advance(30);
    let started = start_for(&h, "good", APP_AGAIN).await;
    let code = at_provider(&started, "good", &sub, &[(&user.email, true, true)], Twist::None);
    let opened = claims_of(&fresh)["auth_time"].as_i64().unwrap();
    authenticated_at(&code, Some(opened));
    let landed = callback(&h, "good", &answer(&started, &code, "good"), &started.cookie).await;
    let code = landed.landing().1["code"].clone();
    let refused = trade_as(&h, &fresh, &code, &started.verifier).await;
    refused.refused(401, "insufficient_user_authentication");
    let reasons = h.reasons(|entry| entry["action"] == "proof_again_refused").await;
    assert!(
        reasons.iter().any(|reason| reason == "not_authenticated_again"),
        "{reasons:?}"
    );
    // A sign-in there since is a proof again, and its step is of when it was made, not of now: what
    // the token's `auth_time` says (OpenID Connect Core section 2: "when the End-User authentication
    // occurred").
    let started = start_for(&h, "good", APP_AGAIN).await;
    let code = at_provider(&started, "good", &sub, &[(&user.email, true, true)], Twist::None);
    authenticated_at(&code, Some(now(&h) - 20));
    let landed = callback(&h, "good", &answer(&started, &code, "good"), &started.cookie).await;
    let code = landed.landing().1["code"].clone();
    let proved = trade_as(&h, &fresh, &code, &started.verifier).await;
    assert_eq!(proved.ok()["auth_time"], now(&h) - 20, "{}", proved.text);

    // A provider with no ID token cannot say when the user authenticated: refused at the start,
    // from the settings, unless the host said otherwise. So is an intent this route has none of.
    let (_, challenge) = pkce();
    for (provider, intent) in [("github", "again"), ("good", "else"), ("good", "link")] {
        let uri =
            format!("/oidc/{provider}/authorize?code_challenge={challenge}&code_challenge_method=S256&intent={intent}");
        let refused = h.send("GET", &uri, &[], None).await;
        refused.refused(400, "invalid_request");
        assert!(!refused.headers.contains_key("set-cookie"), "{provider} {intent}");
    }
}

// --- a provider that cannot say when the user authenticated ------------------------------------------------

fn github_id() -> u64 {
    u64::from(Uuid::new_v4().as_fields().0)
}

/// A host whose provider has no ID token takes, if it says so, a weaker proof again: the same
/// account, already the user's way in, back from a new round trip. By both routes, and by nothing
/// else.
#[tokio::test]
async fn a_host_takes_a_weaker_proof_again_from_a_provider_with_no_id_token_if_it_says_so() {
    let h = harness!(|_| {}, None, WEAK);
    let (user, other) = (h.user(json!({})).await, h.user(json!({})).await);
    let (id, their_id) = (github_id(), github_id());
    let (my_emails, their_emails) = (
        [(user.email.as_str(), true, true)],
        [(other.email.as_str(), true, true)],
    );
    let session = github(&h, id, &my_emails).await;
    let mine = token(session.ok());
    let theirs = token(github(&h, their_id, &their_emails).await.ok());
    let another = token(&h.sign_in(&user).await);
    let ending = format!("/session/{}", claims_of(&another)["sid"].as_str().unwrap());
    let stale = h.as_user(&mine, "DELETE", &ending, Value::Null).await;
    stale.refused(401, "insufficient_user_authentication");

    // The app's route. The provider is sent what it has to make the user pick the account, and no
    // `max_age`, which it would not know.
    let started = start_for(&h, "github", APP_AGAIN).await;
    assert_eq!(started.asked["prompt"], "select_account");
    assert!(!started.asked.contains_key("max_age"));
    let code = github_code(&h, &started, id, &my_emails).await;
    trade(&h, &code, &started.verifier).await.refused(401, "token_missing");
    let proved = trade_as(&h, &mine, &code, &started.verifier).await;
    assert!(proved.ok()["auth_time"].is_number(), "{}", proved.text);
    // The audit entry and the session's step say which proof it was.
    let entries = h.audit(&user.id).await;
    let entry = entries.iter().find(|entry| entry["action"] == "proved_again").unwrap();
    assert_eq!((&entry["weak"], &entry["provider"]), (&json!(true), &json!("github")));
    let renewed = h.refresh(&session.body["refresh_token"]).await;
    assert_eq!(claims_of(&token(renewed.ok()))["amr"], json!(["oidc:github:session"]));
    // What needs a fresh proof is open to the session.
    let ended = h.as_user(&mine, "DELETE", &ending, Value::Null).await;
    assert_eq!(ended.status.as_u16(), 204, "{}", ended.text);

    // An account the user does not have yet, though its verified address is the user's: no proof,
    // and nothing linked.
    let started = start_for(&h, "github", APP_AGAIN).await;
    let code = github_code(&h, &started, github_id(), &my_emails).await;
    let refused = trade_as(&h, &mine, &code, &started.verifier).await;
    refused.refused(403, "no_user");
    assert_eq!(h.db.count("identities", "user_id", &user.id).await, 2);
    // Another user's account: refused, and not used up.
    let started = start_for(&h, "github", APP_AGAIN).await;
    let code = github_code(&h, &started, their_id, &their_emails).await;
    let refused = trade_as(&h, &mine, &code, &started.verifier).await;
    refused.refused(403, "other_user");
    let proved = trade_as(&h, &theirs, &code, &started.verifier).await;
    assert!(proved.ok()["auth_time"].is_number(), "{}", proved.text);

    // The hosted route, the same.
    let start = format!("/oidc/github/start?intent=again&redirect_to={LANDING}");
    let (started, verifier) = hosted_start(&h, &start, &[], "github").await;
    assert_eq!(started.asked["prompt"], "select_account");
    let code = at_provider(&started, "github", &id.to_string(), &my_emails, Twist::None);
    let (path, verifier) = hosted_back(&h, "github", &started, &verifier, &code).await;
    let proved = land(&h, &path, &format!("{verifier}; host_session={mine}")).await;
    assert!(proved_again(&proved), "{}", proved.text);

    // A provider with an ID token is held to its `auth_time` all the same.
    let started = start_for(&h, "good", APP_AGAIN).await;
    assert_eq!(started.asked["max_age"], "60");
    // Section 5.5.1: and `auth_time` as an Essential Claim, which some providers answer alone.
    assert_eq!(
        started.asked["claims"],
        r#"{"id_token":{"auth_time":{"essential":true}}}"#
    );
    let sub = Uuid::new_v4().to_string();
    let code = at_provider(&started, "good", &sub, &my_emails, Twist::None);
    authenticated_at(&code, None);
    let refused = callback(&h, "good", &answer(&started, &code, "good"), &started.cookie).await;
    assert_eq!(refused.headers["location"], refused_landing().as_str());
}

/// Issue 44: a provider with an ID token that gives no `auth_time` (Google, for an app not verified)
/// is taken at the weaker proof too, when the host says so, and is then asked for no `auth_time`.
#[tokio::test]
async fn a_host_takes_the_weaker_proof_from_a_provider_with_an_id_token_if_it_says_so() {
    let h = harness!(|_| {}, None, WEAK_ID_TOKEN);
    let user = h.user(json!({})).await;
    let sub = Uuid::new_v4().to_string();
    let mine = token(sign_in(&h, &sub, &user.email, true).await.ok());

    let started = start_for(&h, "good", APP_AGAIN).await;
    assert!(!started.asked.contains_key("max_age"));
    assert!(!started.asked.contains_key("claims"));
    assert_eq!(started.asked["prompt"], "select_account");
    let code = at_provider(&started, "good", &sub, &[(&user.email, true, true)], Twist::None);
    authenticated_at(&code, None);
    let landed = callback(&h, "good", &answer(&started, &code, "good"), &started.cookie).await;
    let (page, query, _) = landed.landing();
    assert_eq!(page, LANDING, "{query:?}");
    let proved = trade_as(&h, &mine, &query["code"], &started.verifier).await;
    assert!(proved.ok()["auth_time"].is_number(), "{}", proved.text);
    let entries = h.audit(&user.id).await;
    let entry = entries.iter().find(|entry| entry["action"] == "proved_again").unwrap();
    assert_eq!((&entry["weak"], &entry["provider"]), (&json!(true), &json!("good")));
}

/// GitLab gives an `auth_time` it records at most once an hour, and asks for ever past `max_age`: its
/// preset proves a user again by the weaker proof, with `prompt=login` and no `max_age`, whatever
/// `auth_time` the ID token has.
#[tokio::test]
async fn the_gitlab_preset_proves_a_user_again_by_the_weaker_proof() {
    let h = harness!(|_| {}, None, GITLAB);
    let user = h.user(json!({})).await;
    let sub = Uuid::new_v4().to_string();
    let session = sign_in(&h, &sub, &user.email, true).await;
    let mine = token(session.ok());
    // A sign-in is asked for nothing more.
    assert!(!start(&h, "good").await.asked.contains_key("prompt"));

    for at in [Some(now(&h) - 3600), None] {
        let started = start_for(&h, "good", APP_AGAIN).await;
        assert!(!started.asked.contains_key("max_age"));
        assert!(!started.asked.contains_key("claims"));
        assert_eq!(started.asked["prompt"], "login");
        let code = at_provider(&started, "good", &sub, &[(&user.email, true, true)], Twist::None);
        authenticated_at(&code, at);
        let landed = callback(&h, "good", &answer(&started, &code, "good"), &started.cookie).await;
        let (page, query, _) = landed.landing();
        assert_eq!(page, LANDING, "{query:?}");
        let proved = trade_as(&h, &mine, &query["code"], &started.verifier).await;
        assert!(proved.ok()["auth_time"].is_number(), "{}", proved.text);
    }
    let entries = h.audit(&user.id).await;
    let proofs: Vec<_> = entries
        .iter()
        .filter(|entry| entry["action"] == "proved_again")
        .collect();
    assert_eq!(proofs.len(), 2);
    assert!(proofs.iter().all(|entry| entry["weak"] == json!(true)), "{proofs:?}");
    let renewed = h.refresh(&session.body["refresh_token"]).await;
    assert_eq!(claims_of(&token(renewed.ok()))["amr"], json!(["oidc:good:session"]));
}

/// The GitLab preset, its weaker proof turned off by the host: held to `auth_time` as any provider
/// with an ID token.
#[tokio::test]
async fn the_gitlab_preset_without_the_weaker_proof_is_held_to_auth_time() {
    let h = harness!(|_| {}, None, GITLAB_STRICT);
    let user = h.user(json!({})).await;
    let sub = Uuid::new_v4().to_string();
    let mine = token(sign_in(&h, &sub, &user.email, true).await.ok());
    h.advance(30);

    // Before the flow, then since the session's sign-in.
    for (at, taken) in [(now(&h) - 3600, false), (now(&h) - 20, true)] {
        let started = start_for(&h, "good", APP_AGAIN).await;
        assert_eq!(started.asked["max_age"], "60");
        assert_eq!(
            started.asked["claims"],
            r#"{"id_token":{"auth_time":{"essential":true}}}"#
        );
        let code = at_provider(&started, "good", &sub, &[(&user.email, true, true)], Twist::None);
        authenticated_at(&code, Some(at));
        let landed = callback(&h, "good", &answer(&started, &code, "good"), &started.cookie).await;
        if !taken {
            assert_eq!(landed.headers["location"], refused_landing().as_str());
            continue;
        }
        let proved = trade_as(&h, &mine, &landed.landing().1["code"], &started.verifier).await;
        assert_eq!(proved.ok()["auth_time"], at, "{}", proved.text);
    }
    let entries = h.audit(&user.id).await;
    let entry = entries.iter().find(|entry| entry["action"] == "proved_again").unwrap();
    assert!(entry["weak"].is_null(), "{entry}");
}

#[tokio::test]
async fn a_hosted_user_links_an_account_through_start_and_landing_once_it_proved_itself_again() {
    let h = harness!(|_| {}, None, HOSTED);
    let user = h.user(json!({})).await;
    let sub = Uuid::new_v4().to_string();
    let cookie = hosted_session(&h, &sub, &user.email).await;
    let start = format!("/oidc/other/start?intent=link&redirect_to={LANDING}");
    let own = [("sec-fetch-site", "same-origin"), ("cookie", cookie.as_str())];
    let refused_at_start = async |headers: &[(&str, &str)], status: u16, code: &str| {
        let refused = h.send("GET", &start, headers, None).await;
        assert_eq!((refused.status.as_u16(), cookies(&refused).len()), (status, 0));
        assert!(refused.text.starts_with(&format!("{code}: ")), "{}", refused.text);
    };
    // The sign-in is no fresh proof: the user proves itself again first, by the provider it has.
    refused_at_start(&own, 401, "insufficient_user_authentication").await;
    let (path, verifier) = again_to_landing(&h, &sub, &user.email).await;
    assert!(proved_again(&land(&h, &path, &format!("{verifier}; {cookie}")).await));

    // The start acts for whoever the cookie names: taken only from a page of the host's own (OWASP
    // ASVS 5.0 requirement 3.5.3), and only with someone signed in.
    let signed_in = ("cookie", cookie.as_str());
    refused_at_start(&[signed_in], 400, "invalid_request").await;
    for site in ["cross-site", "none"] {
        refused_at_start(&[("sec-fetch-site", site), signed_in], 400, "invalid_request").await;
    }
    refused_at_start(&[("sec-fetch-site", "same-site")], 401, "token_missing").await;

    let (started, verifier) = hosted_start(&h, &start, &own, "other").await;
    let theirs = Uuid::new_v4().to_string();
    // Another address, not even verified: the user has proved itself.
    let emails = [("elsewhere@example.test", true, false)];
    let code = at_provider(&started, "other", &theirs, &emails, Twist::None);
    let (path, verifier) = hosted_back(&h, "other", &started, &verifier, &code).await;
    let both = format!("{verifier}; {cookie}");
    // The query is the browser's to change, the flow's kind the store's: a link's code is no
    // sign-in's, and with nobody signed in it adds nothing. Neither uses it up.
    let as_sign_in = land(&h, &path.replace("&intent=link", ""), &both).await;
    assert!(as_sign_in.text.starts_with("invalid_grant: "), "{}", as_sign_in.text);
    let nobody = land(&h, &path, &verifier).await;
    assert!(nobody.text.starts_with("token_missing: "), "{}", nobody.text);

    let linked = land(&h, &path, &both).await;
    assert_eq!(linked.landing().0, LANDING);
    let account = format!("{} {theirs}", issuer("other"));
    let ways = ways_in(&h, token_of(&cookie)).await;
    assert!(
        ways.iter()
            .any(|(kind, subject, _)| kind == "oidc" && *subject == account),
        "{ways:?}"
    );
    // Used up; and a sign-in's code is no link's.
    let again = land(&h, &path, &both).await;
    assert!(again.text.starts_with("invalid_grant: "), "{}", again.text);
    let (path, verifier) = sent_to_landing(&h, &sub, &user.email, LANDING).await;
    let as_link = land(&h, &format!("{path}&intent=link"), &format!("{verifier}; {cookie}")).await;
    assert!(as_link.text.starts_with("invalid_grant: "), "{}", as_link.text);
}

/// Issue 40: a host that keeps its sessions in the crate's cookies writes where a landing goes and
/// nothing else. Its user is signed in, proves itself again and links an account by navigations,
/// with no token code of the host's: the routes take the cookies, and say who is signed in.
#[tokio::test]
async fn a_host_with_the_crate_s_cookies_signs_in_proves_again_and_links_with_no_token_code() {
    let short = |config: &mut aeacus::AuthConfig| config.access_token_lifetime = std::time::Duration::from_secs(30);
    let mut h = harness!(short, None, COOKIE_HOSTED);
    h.app = aeacus::cookies::SessionCookies::new(h.service.config()).api(h.service.clone());
    let user = h.user(json!({})).await;
    let sub = Uuid::new_v4().to_string();
    const LAST_USED: &str = "__Host-aeacus_last_used";
    let last_used = |answer: &Answer| {
        let mut set = cookies(answer).into_iter();
        set.find_map(|(name, value)| (name == LAST_USED).then(|| value.to_string()))
    };
    // What an answer sets the session's cookies to, as a browser sends them back.
    let session = |answer: &Answer| {
        let set = cookies(answer).into_iter();
        let kept: Vec<_> = set
            .filter(|(name, value)| name.starts_with("__Host-aeacus_") && name != LAST_USED && !value.is_empty())
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        assert_eq!(kept.len(), 2, "{kept:?}");
        kept.join("; ")
    };
    let (path, verifier) = sent_to_landing(&h, &sub, &user.email, LANDING).await;
    let landed = land(&h, &path, &verifier).await;
    assert_eq!(landed.landing().0, LANDING);
    // No token is in the URL the browser is sent to.
    assert!(!landed.headers["location"].to_str().unwrap().contains("ey"));
    let cookie = session(&landed);
    // The provider is remembered by its name, not as any provider.
    assert_eq!(last_used(&landed).as_deref(), Some("oidc:good"));
    // Signed in again in this browser: it holds one session, and the one before is ended.
    let (path, verifier) = sent_to_landing(&h, &sub, &user.email, LANDING).await;
    let cookie = session(&land(&h, &path, &format!("{verifier}; {cookie}")).await);
    assert_eq!(h.db.count("sessions", "user_id", &user.id).await, 1);
    let own = [("cookie", cookie.as_str()), ("origin", SITE)];
    let ending = "/session?scope=others";
    let refused = h.send("DELETE", ending, &own, None).await;
    refused.refused(401, "insufficient_user_authentication");

    // Proved again by the provider: the access token ran out meanwhile, and the landing renews
    // the session before it adds the step to it.
    let (path, verifier) = again_to_landing(&h, &sub, &user.email).await;
    h.advance(31);
    let proved = land(&h, &path, &format!("{verifier}; {cookie}")).await;
    assert_eq!(proved.landing().0, LANDING);
    let cookie = session(&proved);
    assert_eq!(last_used(&proved), None);
    assert_eq!(h.db.count("sessions", "user_id", &user.id).await, 1);
    let own = [("cookie", cookie.as_str()), ("origin", SITE)];
    let ended = h.send("DELETE", ending, &own, None).await;
    assert_eq!(ended.status.as_u16(), 204, "{}", ended.text);

    // And an account linked, within the fresh proof, from a page of the host's own.
    let start = format!("/oidc/other/start?intent=link&redirect_to={LANDING}");
    let elsewhere = h.send("GET", &start, &[("cookie", &cookie)], None).await;
    elsewhere.refused(400, "invalid_request");
    let from_own = [("sec-fetch-site", "same-origin"), ("cookie", cookie.as_str())];
    let (started, verifier) = hosted_start(&h, &start, &from_own, "other").await;
    let theirs = Uuid::new_v4().to_string();
    let code = at_provider(
        &started,
        "other",
        &theirs,
        &[("elsewhere@example.test", true, false)],
        Twist::None,
    );
    let (path, verifier) = hosted_back(&h, "other", &started, &verifier, &code).await;
    let linked = land(&h, &path, &format!("{verifier}; {cookie}")).await;
    assert_eq!(linked.landing().0, LANDING);
    let ways = h.send("GET", "/me/identities", &[("cookie", &cookie)], None).await;
    let account = format!("{} {theirs}", issuer("other"));
    assert!(ways.text.contains(&account), "{}", ways.text);
}

// --- the no-leak harness ---------------------------------------------------------------------------------

struct OidcPart;

impl Part for OidcPart {
    fn method(&self, store: &Arc<Recording>) -> Arc<dyn SignInMethod> {
        Arc::new(Oidc::new(store.clone(), settings()).unwrap().landing(Arc::new(Host)))
    }

    fn probes(&self, _: &str) -> Vec<Probe> {
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let authorize = format!("/oidc/good/authorize?code_challenge={challenge}&code_challenge_method=S256");
        let session = json!({"code": "0".repeat(64), "code_verifier": "v".repeat(43)});
        vec![
            // A flow is kept for anyone who asks, about no user; the state and the key are random.
            Probe::new(Rule::Challenge("save_flow"), "GET", "/oidc/{provider}/authorize", None)
                .at(authorize)
                .varying_headers(&["location", "set-cookie"]),
            Probe::new(Rule::Proof, "GET", "/oidc/{provider}/callback", None)
                .at("/oidc/good/callback?code=x&state=nobody-s"),
            Probe::new(Rule::Proof, "POST", "/oidc/session", Some(session.clone())),
            // The same two for a host that renders its pages: the verifier is random too.
            Probe::new(Rule::Challenge("save_flow"), "GET", "/oidc/{provider}/start", None)
                .at("/oidc/good/start")
                .varying_headers(&["location", "set-cookie"]),
            Probe::new(Rule::Proof, "GET", "/oidc/{provider}/landing", None)
                .at(format!("/oidc/good/landing?code={}", "0".repeat(64))),
            // A link: only by a user signed in, and its start, which nobody was given, names nobody.
            Probe::new(
                Rule::Bearer,
                "POST",
                "/oidc/{provider}/link",
                Some(json!({"code_challenge": challenge, "code_challenge_method": "S256"})),
            )
            .at("/oidc/good/link"),
            Probe::new(Rule::Proof, "GET", "/oidc/{provider}/link", None).at("/oidc/good/link?start=nobody-s"),
            Probe::new(Rule::Bearer, "POST", "/oidc/link", Some(session)),
        ]
    }
}

#[tokio::test]
async fn no_route_of_signing_in_with_a_provider_tells_who_has_an_account() {
    if let Some(Err(failures)) = check(BACKEND, &[&OidcPart]).await {
        panic!("{failures}");
    }
}

// --- what is kept of a provider -----------------------------------------------------------------------------

/// A tenant of this copy of the tests alone: the provider counts each tenant's fetches, and both
/// backends' copies ask it in one process.
fn tenant(name: &str) -> String {
    format!("{name}-{}", if BACKEND.is_postgres() { "postgres" } else { "sqlite" })
}

/// A sign-in at the tenant's provider by the user, which must succeed.
async fn signed_in_at(h: &Harness, tenant: &str, user: &User) {
    let session = sign_in_at(h, tenant, "kept-account", &user.email, true, Twist::None).await;
    assert_eq!(session.ok()["user"]["id"], user.id.as_str());
}

/// The same, with what the provider is made to say, which must be refused: why, in the audit log.
async fn refused_at(h: &Harness, tenant: &str, user: &User, twist: Twist) -> String {
    let started = start(h, tenant).await;
    let code = at_provider(&started, tenant, "kept-account", &[(&user.email, true, true)], twist);
    let landed = callback(h, tenant, &answer(&started, &code, tenant), &started.cookie).await;
    assert_eq!(landed.headers["location"], refused_landing().as_str(), "{twist:?}");
    let refused = |entry: &Value| entry["action"] == "sign_in_refused" && entry["provider"] == tenant;
    h.reasons(refused).await.pop().unwrap()
}

/// OpenID Connect Core section 3.1.3.7, step 8, lets an ID token have a MAC under the client secret, and
/// this provider lists the three. None is taken, nor looked at: one of a wrong length is refused the same.
#[tokio::test]
async fn an_id_token_with_a_mac_is_refused_though_the_provider_lists_it() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("mac")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let user = h.user(json!({})).await;
    for twist in [
        Twist::Mac(Algorithm::HS256),
        Twist::Mac(Algorithm::HS384),
        Twist::Mac(Algorithm::HS512),
        Twist::ShortMac,
    ] {
        let why = refused_at(&h, &tenant("mac"), &user, twist).await;
        assert_eq!(why, "bad_signature", "{twist:?}");
    }
    // One it signs is taken.
    signed_in_at(&h, &tenant("mac"), &user).await;
}

/// RFC 7518 section 3.3, on `RS256`: "A key of size 2048 bits or larger MUST be used". A provider's shorter
/// one is left out of its keys.
#[tokio::test]
async fn an_id_token_under_an_rsa_key_of_1024_bits_is_refused_and_of_2048_taken() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("rsa")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let user = h.user(json!({})).await;
    let why = refused_at(&h, &tenant("rsa"), &user, Twist::Rsa(RSA_1024)).await;
    assert_eq!(why, "bad_signature");
    let long = Twist::Rsa(RSA_2048);
    let session = sign_in_at(&h, &tenant("rsa"), "kept-account", &user.email, true, long).await;
    assert_eq!(session.ok()["user"]["id"], user.id.as_str());
}

/// RFC 6749 appendix A.12: an access token's characters are %x20-7E. One with another is not sent to
/// UserInfo, where it would be a header's.
#[tokio::test]
async fn an_access_token_of_characters_none_may_have_is_refused() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("odd-token")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let user = h.user(json!({})).await;
    for end in ["\tx", "\r\nx-more: 1", "\u{7f}", "\u{e9}"] {
        let why = refused_at(&h, &tenant("odd-token"), &user, Twist::AccessTokenWith(end)).await;
        assert_eq!(why, "userinfo_failed", "{end:?}");
    }
    // The first and the last of those it may have.
    let good = Twist::AccessTokenWith(" ~");
    let session = sign_in_at(&h, &tenant("odd-token"), "kept-account", &user.email, true, good).await;
    assert_eq!(session.ok()["user"]["id"], user.id.as_str());
}

/// OpenID Connect Discovery 1.0 section 3: the authorization endpoint's URL "MUST use the https scheme". The
/// browser is sent there with the `state`, so a document that names another is no more used than one that fails.
#[tokio::test]
async fn a_provider_whose_authorization_endpoint_is_not_https_is_not_used() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("plain")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let (_, challenge) = pkce();
    let uri = format!(
        "/oidc/{}/authorize?code_challenge={challenge}&code_challenge_method=S256",
        tenant("plain")
    );
    let started = h.send("GET", &uri, &[], None).await;
    started.refused(502, "provider_unavailable");
}

#[tokio::test]
async fn sign_ins_at_once_share_one_fetch_of_a_provider_that_is_down() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("down")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let (_, challenge) = pkce();
    let uri = format!(
        "/oidc/{}/authorize?code_challenge={challenge}&code_challenge_method=S256&redirect_to={LANDING}",
        tenant("down")
    );
    let start = || h.send("GET", &uri, &[], None);
    let (a, b, c, d) = tokio::join!(start(), start(), start(), start());
    for answer in [&b, &c, &d] {
        assert_eq!((answer.status, &answer.text), (a.status, &a.text));
    }
    assert!(!a.status.is_success() && !a.status.is_redirection(), "{}", a.text);
    // Those that waited on the fetch that failed made none of their own; the next tries again.
    assert_eq!(server().hits(&tenant("down"), "discovery"), 1);
    start().await;
    assert_eq!(server().hits(&tenant("down"), "discovery"), 2);
}

#[tokio::test]
async fn discovery_and_keys_are_kept_between_sign_ins() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("kept")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let user = h.user(json!({})).await;
    signed_in_at(&h, &tenant("kept"), &user).await;
    signed_in_at(&h, &tenant("kept"), &user).await;
    // Both sign-ins, each asking at its start and at its answer: one fetch of each.
    assert_eq!(
        (
            server().hits(&tenant("kept"), "discovery"),
            server().hits(&tenant("kept"), "jwks")
        ),
        (1, 1)
    );
}

#[tokio::test]
async fn what_is_kept_is_fetched_again_once_its_max_age_has_passed() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("aging")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let user = h.user(json!({})).await;
    signed_in_at(&h, &tenant("aging"), &user).await;
    h.advance(599);
    signed_in_at(&h, &tenant("aging"), &user).await;
    assert_eq!(
        (
            server().hits(&tenant("aging"), "discovery"),
            server().hits(&tenant("aging"), "jwks")
        ),
        (1, 1)
    );
    // The provider's `max-age=600` has passed.
    h.advance(2);
    signed_in_at(&h, &tenant("aging"), &user).await;
    assert_eq!(
        (
            server().hits(&tenant("aging"), "discovery"),
            server().hits(&tenant("aging"), "jwks")
        ),
        (2, 2)
    );
}

#[tokio::test]
async fn a_key_rotated_in_is_fetched_for_its_unknown_kid() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("rotating")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let user = h.user(json!({})).await;
    signed_in_at(&h, &tenant("rotating"), &user).await;
    server().rotated.lock().unwrap().insert(tenant("rotating"));
    // Signed with the new key: its `kid` is not among those kept, so the keys are fetched again.
    signed_in_at(&h, &tenant("rotating"), &user).await;
    assert_eq!(
        (
            server().hits(&tenant("rotating"), "discovery"),
            server().hits(&tenant("rotating"), "jwks")
        ),
        (1, 2)
    );
}

#[tokio::test]
async fn made_up_kids_fetch_the_keys_again_at_most_once_a_minute() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("made-up")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let user = h.user(json!({})).await;
    signed_in_at(&h, &tenant("made-up"), &user).await;
    let made_up = async || refused_at(&h, &tenant("made-up"), &user, Twist::MadeUpKid).await;
    for _ in 0..3 {
        made_up().await;
    }
    assert_eq!(server().hits(&tenant("made-up"), "jwks"), 2);
    h.advance(60);
    made_up().await;
    made_up().await;
    assert_eq!(server().hits(&tenant("made-up"), "jwks"), 3);
    assert_eq!(server().hits(&tenant("made-up"), "discovery"), 1);
}

// --- what a provider answers, as the test plays it -------------------------------------------------------

/// What comes of a sign-in at a tenant that answers what `play` has it answer once the user is there: why
/// the audit log says it is refused, or nothing.
async fn attempt(h: &Harness, tenant: &str, play: impl FnOnce(&Started)) -> Option<String> {
    let started = start(h, tenant).await;
    play(&started);
    let landed = callback(h, tenant, &answer(&started, "a-code", tenant), &started.cookie).await;
    if landed.headers["location"] != refused_landing().as_str() {
        assert!(landed.landing().1.contains_key("code"), "{:?}", landed.headers);
        return None;
    }
    let refused = |entry: &Value| entry["action"] == "sign_in_refused" && entry["provider"] == tenant;
    h.reasons(refused).await.pop()
}

/// What a good ID token of a tenant's says for a sign-in started.
fn said(h: &Harness, tenant: &str, started: &Started) -> Value {
    let now = h.clock.now().as_second();
    json!({"iss": issuer(tenant), "sub": "an-account", "aud": CLIENT_ID, "iat": now, "exp": now + 600,
        "auth_time": now, "nonce": started.asked["nonce"], "email": "maria@example.test", "email_verified": true})
}

/// A token of this header and these claims, signed by the tests' key.
fn signed(header: &Value, claims: &str) -> String {
    let input = format!("{}.{}", base64url(header.to_string()), base64url(claims));
    compact(&input, &signing_key(JWKS), Algorithm::ES256)
}

/// The header of the ID tokens the tests' key signs.
fn header() -> Value {
    json!({"alg": "ES256", "kid": "test-key", "typ": "JWT"})
}

/// The token endpoint's answer with an ID token (OpenID Connect Core section 3.1.3.3).
fn with_id_token(id_token: impl Into<Value>) -> Value {
    json!({"access_token": "an-access-token", "token_type": "Bearer", "id_token": id_token.into()})
}

/// An object with these members in place of its own, and without those that are null (RFC 7396).
fn changed(object: &Value, change: &Value) -> Value {
    let mut object = object.clone();
    for (name, value) in change.as_object().unwrap() {
        object[name] = value.clone();
    }
    object.as_object_mut().unwrap().retain(|_, value| !value.is_null());
    object
}

/// OpenID Connect Core sections 2 and 3.1.3.7: what an ID token says, each thing changed alone.
#[tokio::test]
async fn an_id_token_is_held_to_what_it_says() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("said")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let at = tenant("said");
    let now = h.clock.now().as_second();
    let headers = [
        // RFC 7515 section 4.1.9: a type that says it is a JWT, or none; never another kind of one's (RFC
        // 8725 section 3.11).
        (json!({}), None),
        (json!({"typ": null}), None),
        (json!({"typ": "jwt"}), None),
        (json!({"typ": "JOSE"}), None),
        (json!({"typ": "at+jwt"}), Some("invalid_id_token")),
        (json!({"typ": "logout+jwt"}), Some("invalid_id_token")),
        // RFC 7515 section 4.1.10: `cty` is not looked at. Section 4.1.11: `crit` names what its reader has to
        // understand.
        (json!({"cty": "JWT"}), None),
        (json!({"crit": ["exp"]}), Some("token_refused")),
        // Section 4.1.1. One nobody knows is no key's.
        (json!({"alg": null}), Some("token_refused")),
        (json!({"alg": "ES999"}), Some("bad_signature")),
    ];
    let claims = [
        (json!({"aud": [CLIENT_ID]}), None),
        (json!({"exp": now + 1}), None),
        // RFC 7519 section 2: a time may have a fraction of a second.
        (json!({"exp": now as f64 + 1.5}), None),
        // Step 4 asks for a check only where an extension brings the claim, and none is used.
        (json!({"azp": "another-client"}), None),
        // Step 3: no audience that is not trusted, beside this client.
        (json!({"aud": [CLIENT_ID, "another-client"]}), Some("wrong_audience")),
        (json!({"aud": null}), Some("wrong_audience")),
        // Step 9: the time "MUST be before" it.
        (json!({"exp": now}), Some("expired_token")),
        // Step 11: a nonce was sent, so there is one.
        (json!({"nonce": null}), Some("wrong_nonce")),
        // Section 2: these are required.
        (json!({"iss": null}), Some("token_refused")),
        (json!({"sub": null}), Some("token_refused")),
        (json!({"exp": null}), Some("token_refused")),
        (json!({"iat": null}), Some("token_refused")),
        // What is read here is of its own type.
        (json!({"iss": 1}), Some("token_refused")),
        (json!({"sub": 1}), Some("token_refused")),
        (json!({"aud": 1}), Some("token_refused")),
        (json!({"exp": "never"}), Some("token_refused")),
        (json!({"nonce": 1}), Some("token_refused")),
        (json!({"auth_time": "now"}), Some("token_refused")),
        (json!({"email": 1}), Some("token_refused")),
        (json!({"email_verified": "true"}), Some("token_refused")),
        // What is not, may be of any.
        (json!({"iat": "now", "updated_at": "today", "phone_number": 1}), None),
    ];
    let headers = headers.map(|(change, why)| (change, json!({}), why));
    let claims = claims.map(|(change, why)| (json!({}), change, why));
    for (head, change, why) in headers.into_iter().chain(claims) {
        let reason = attempt(&h, &at, |started| {
            let claims = changed(&said(&h, &at, started), &change);
            let token = signed(&changed(&header(), &head), &claims.to_string());
            server().play(&at, "token", good(&with_id_token(token)));
        });
        assert_eq!(reason.await.as_deref(), why, "{head} {change}");
    }
    // RFC 7519 section 4: a claim's name is there once.
    for name in [
        "iss",
        "sub",
        "aud",
        "exp",
        "nonce",
        "auth_time",
        "email",
        "email_verified",
    ] {
        let reason = attempt(&h, &at, |started| {
            let claims = said(&h, &at, started);
            let again = format!(r#"{{"{name}":{},{}"#, claims[name], &claims.to_string()[1..]);
            server().play(&at, "token", good(&with_id_token(signed(&header(), &again))));
        });
        assert_eq!(reason.await.as_deref(), Some("token_refused"), "{name} twice");
    }
    // RFC 7515 section 7.1: three parts, with no padding (section 2). Step 1: a token that is encrypted has
    // five, and no encryption was asked for.
    type Form = fn(&str) -> Value;
    let forms: [(Form, _); 8] = [
        (|token| json!(token), None),
        (|token| json!(token.rsplit_once('.').unwrap().0), Some("token_refused")),
        (|token| json!(format!("{token}.AA.AA")), Some("token_refused")),
        (|token| json!(format!("{token}==")), Some("token_refused")),
        (|token| json!([token]), Some("token_refused")),
        // RFC 7519 section 5.2: a token in the token.
        (|token| json!(signed(&header(), token)), Some("token_refused")),
        (|_| Value::Null, Some("no_id_token")),
        // A signature of 65 octets (RFC 7518 section 3.4).
        (|token| json!(format!("{token}A")), Some("bad_signature")),
    ];
    for (form, why) in forms {
        let reason = attempt(&h, &at, |started| {
            let token = signed(&header(), &said(&h, &at, started).to_string());
            server().play(&at, "token", good(&with_id_token(form(&token))));
        });
        assert_eq!(reason.await.as_deref(), why, "{}", form("a.token"));
    }
}

/// A token wrong in all of these is refused for the first: when it runs out and its nonce are no reason
/// before its signature is checked.
#[tokio::test]
async fn an_id_token_is_refused_for_the_first_thing_wrong_with_it() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("order")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let at = tenant("order");
    let wrong = [
        ("invalid_id_token", "typ", json!("at+jwt")),
        ("wrong_issuer", "iss", json!(issuer("other"))),
        ("wrong_audience", "aud", json!("another-client")),
        ("bad_signature", "", json!(null)),
        ("expired_token", "exp", json!(1)),
        ("wrong_nonce", "nonce", json!("another-sign-in-s")),
    ];
    for right in 0..=wrong.len() {
        let left = &wrong[right..];
        let reason = attempt(&h, &at, |started| {
            let (mut header, mut claims) = (header(), said(&h, &at, started));
            let mut key = signing_key(JWKS);
            for (_, name, value) in left {
                match *name {
                    "typ" => header["typ"] = value.clone(),
                    "" => key = signing_key(STRANGER_JWKS),
                    name => claims[name] = value.clone(),
                }
            }
            let input = format!("{}.{}", base64url(header.to_string()), base64url(claims.to_string()));
            let token = compact(&input, &key, Algorithm::ES256);
            server().play(&at, "token", good(&with_id_token(token)));
        });
        assert_eq!(reason.await.as_deref(), left.first().map(|(why, _, _)| *why));
    }
}

/// RFC 8725 section 3.1: the algorithm is the key's, whatever the token says and the provider lists. A key
/// that is not to sign with, or does not fit its algorithm (RFC 7518 section 3.4), checks nothing, and
/// one of a type not known spoils none beside it (RFC 7517 section 5).
#[tokio::test]
async fn an_id_token_s_algorithm_is_its_key_s() {
    use Algorithm::{ES256, ES384, PS256, RS256, RS384};
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("keys")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let at = tenant("keys");
    let listed = ["none", "RS256", "RS384", "PS256", "ES256", "ES384", "ES512"];
    let document = changed(
        &document(&at),
        &json!({"id_token_signing_alg_values_supported": listed}),
    );
    server().play(&at, DOCUMENT, good(&document));
    let p256 = || signing_key(JWKS);
    let made = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let p384 = || jsonwebtoken::EncodingKey::from_ec_der(&made.serialize_der());
    let published = |key, own, change: Value| changed(&json!(Jwk::from_encoding_key(&key, own).unwrap()), &change);
    server().publish(
        &at,
        vec![
            json!({"kty": "AKP", "alg": "ML-DSA-44", "kid": "ml-dsa", "pub": "AA"}),
            json!({"kty": "EC", "kid": "no-curve"}),
            published(p256(), ES256, json!({"kid": "ES256"})),
            published(RSA_2048.signer(), RS256, json!({"kid": "RS256"})),
            published(RSA_2048.signer(), RS384, json!({"kid": "RS384"})),
            published(RSA_2048.signer(), RS256, json!({"kid": "RSA", "alg": null})),
            published(p384(), ES384, json!({"kid": "ES384"})),
            published(p256(), ES256, json!({"kid": "to-encrypt", "use": "enc"})),
            published(p256(), ES256, json!({"kid": "two kinds"})),
            published(RSA_2048.signer(), RS256, json!({"kid": "two kinds"})),
            published(p384(), ES384, json!({"kid": "P-384 as ES256", "alg": "ES256"})),
        ],
    );
    let (taken, bad) = (None, Some("bad_signature"));
    // The key a token names, the algorithm it says, and what it is signed with.
    let cases = [
        ("ES256", "ES256", p256(), ES256, taken),
        ("RS256", "RS256", RSA_2048.signer(), RS256, taken),
        ("RS384", "RS384", RSA_2048.signer(), RS384, taken),
        ("ES384", "ES384", p384(), ES384, taken),
        ("RSA", "RS256", RSA_2048.signer(), RS256, taken),
        ("two kinds", "ES256", p256(), ES256, taken),
        ("two kinds", "RS256", RSA_2048.signer(), RS256, taken),
        ("two kinds", "ES384", p384(), ES384, bad),
        ("RSA", "PS256", RSA_2048.signer(), PS256, bad),
        ("RS256", "RS384", RSA_2048.signer(), RS384, bad),
        ("RS256", "PS256", RSA_2048.signer(), PS256, bad),
        ("ES256", "RS256", RSA_2048.signer(), RS256, bad),
        ("RS256", "ES256", p256(), ES256, bad),
        ("ES256", "ES512", p256(), ES256, bad),
        ("ES256", "none", p256(), ES256, bad),
        ("to-encrypt", "ES256", p256(), ES256, bad),
        ("P-384 as ES256", "ES256", p384(), ES384, bad),
        ("no-such-key", "ES256", p256(), ES256, bad),
    ];
    for (kid, alg, key, own, why) in cases {
        let reason = attempt(&h, &at, |started| {
            let header = base64url(json!({"alg": alg, "kid": kid}).to_string());
            let claims = base64url(said(&h, &at, started).to_string());
            let token = compact(&format!("{header}.{claims}"), &key, own);
            server().play(&at, "token", good(&with_id_token(token)));
        });
        assert_eq!(reason.await.as_deref(), why, "{alg} by {kid}");
    }
    // `none` as RFC 7519 section 6 has it, without a signature.
    let reason = attempt(&h, &at, |started| {
        let claims = base64url(said(&h, &at, started).to_string());
        let token = format!("{}.{claims}.", base64url(r#"{"alg":"none"}"#));
        server().play(&at, "token", good(&with_id_token(token)));
    });
    assert_eq!(reason.await.as_deref(), Some("bad_signature"));

    // OpenID Connect Core section 10.1: a `kid` is asked for where there are several keys. One alone needs
    // no name, and no `alg` where its type says it.
    let without_kid = |started: &Started| {
        let claims = said(&h, &at, started).to_string();
        let token = signed(&json!({"alg": "ES256"}), &claims);
        server().play(&at, "token", good(&with_id_token(token)));
    };
    assert_eq!(attempt(&h, &at, without_kid).await.as_deref(), bad);
    h.advance(600);
    server().publish(&at, vec![published(p256(), ES256, json!({"kid": null, "alg": null}))]);
    assert_eq!(attempt(&h, &at, without_kid).await, None);
}

/// RFC 6749 section 5.1: what the token endpoint answers a code it takes.
#[tokio::test]
async fn a_token_endpoint_s_answer_is_held_to_its_form() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("answers")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let at = tenant("answers");
    let json_type = "application/json";
    let elsewhere = format!("{}/elsewhere", issuer(&at));
    // The status, the content type or where a redirect goes, what is changed in a body that is good, and
    // why the answer is refused.
    let cases = [
        (200, json_type, json!({}), None),
        (200, "application/json; charset=utf-8", json!({}), None),
        (200, "", json!({}), None),
        (200, "text/html", json!({}), Some("token_refused")),
        (201, json_type, json!({}), Some("token_refused")),
        (400, json_type, json!({}), Some("token_refused")),
        (500, json_type, json!({}), Some("token_refused")),
        (307, &elsewhere, json!({}), Some("token_refused")),
        (200, json_type, json!({"access_token": null}), Some("token_refused")),
        (200, json_type, json!({"token_type": null}), Some("token_refused")),
        (200, json_type, json!({"id_token": null}), Some("no_id_token")),
        // Not read.
        (200, json_type, json!({"expires_in": "soon", "scope": 1}), None),
    ];
    for (status, said_type, change, why) in cases {
        let reason = attempt(&h, &at, |started| {
            let token = signed(&header(), &said(&h, &at, started).to_string());
            let body = with_id_token(token);
            // Followed, a redirect would come to a good answer.
            server().play(&at, "elsewhere", good(&body));
            let body = changed(&body, &change).to_string();
            server().play(&at, "token", (status, said_type.to_owned(), body));
        });
        assert_eq!(reason.await.as_deref(), why, "{status} {said_type} {change}");
    }
    for body in ["", "{", "[]"] {
        let answered = (200, json_type.to_owned(), body.to_owned());
        let reason = attempt(&h, &at, |_| server().play(&at, "token", answered));
        assert_eq!(reason.await.as_deref(), Some("token_refused"), "{body}");
    }
}

/// OpenID Connect Discovery 1.0 sections 3 and 4.3: a document that is not the issuer's own, or lacks an
/// address used here, is not used; nor are keys that are no JWK Set (RFC 7517 section 5). What was kept
/// of either has run out, and is not used in their place.
#[tokio::test]
async fn a_document_or_keys_that_are_not_good_are_not_used() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("documents")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let at = tenant("documents");
    let document = document(&at);
    let without = |name: &str| good(&changed(&document, &json!({name: null})));
    let of_issuer = |issuer: String| good(&changed(&document, &json!({"issuer": issuer})));
    let text = |status, text: &str| (status, "application/json".to_owned(), text.to_owned());
    let elsewhere = || (302, format!("{}/elsewhere", issuer(&at)), String::new());
    let unread = json!({"id_token_signing_alg_values_supported": null, "scopes_supported": 1});
    let keys = json!({"keys": [Jwk::from_encoding_key(&signing_key(JWKS), Algorithm::ES256).unwrap()]});
    let cases = [
        ("good", DOCUMENT, good(&document), None),
        ("good", "jwks", good(&keys), None),
        ("what is not read", DOCUMENT, good(&changed(&document, &unread)), None),
        (
            "404",
            DOCUMENT,
            text(404, &document.to_string()),
            Some("discovery_failed"),
        ),
        (
            "500",
            DOCUMENT,
            text(500, &document.to_string()),
            Some("discovery_failed"),
        ),
        ("a redirect", DOCUMENT, elsewhere(), Some("discovery_failed")),
        ("no JSON", DOCUMENT, text(200, "{"), Some("discovery_failed")),
        (
            "another's",
            DOCUMENT,
            of_issuer(issuer("other")),
            Some("discovery_failed"),
        ),
        (
            "a slash more",
            DOCUMENT,
            of_issuer(format!("{}/", issuer(&at))),
            Some("discovery_failed"),
        ),
        ("no issuer", DOCUMENT, without("issuer"), Some("discovery_failed")),
        (
            "no page",
            DOCUMENT,
            without("authorization_endpoint"),
            Some("discovery_failed"),
        ),
        (
            "no keys' address",
            DOCUMENT,
            without("jwks_uri"),
            Some("discovery_failed"),
        ),
        (
            "no token endpoint",
            DOCUMENT,
            without("token_endpoint"),
            Some("discovery_failed"),
        ),
        ("404", "jwks", text(404, &keys.to_string()), Some("keys_failed")),
        ("500", "jwks", text(500, &keys.to_string()), Some("keys_failed")),
        ("a redirect", "jwks", elsewhere(), Some("keys_failed")),
        ("no JSON", "jwks", text(200, "{"), Some("keys_failed")),
        ("no `keys`", "jwks", text(200, "{}"), Some("keys_failed")),
        (
            "`keys` no list",
            "jwks",
            text(200, r#"{"keys":{}}"#),
            Some("keys_failed"),
        ),
    ];
    for (case, path, answered, why) in cases {
        server().play(&at, DOCUMENT, good(&document));
        server().play(&at, "jwks", good(&keys));
        // Followed, a redirect would come to a good answer.
        let followed = if path == DOCUMENT { &document } else { &keys };
        server().play(&at, "elsewhere", good(followed));
        let reason = attempt(&h, &at, |started| {
            // What the start fetched has run out as the browser comes back.
            h.advance(600);
            server().play(&at, path, answered);
            let token = signed(&json!({"alg": "ES256"}), &said(&h, &at, started).to_string());
            server().play(&at, "token", good(&with_id_token(token)));
        });
        assert_eq!(reason.await.as_deref(), why, "{case}, {path}");
    }
}

/// OpenID Connect Core sections 5.3.1 and 5.3.2: how UserInfo is asked, and what it answers. Its `sub` is
/// the ID token's, or its values "MUST NOT be used".
#[tokio::test]
async fn userinfo_is_asked_with_the_access_token_and_held_to_its_form() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("userinfo")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let at = tenant("userinfo");
    let json_type = "application/json";
    let elsewhere = format!("{}/elsewhere", issuer(&at));
    let failed = Some("userinfo_failed");
    let cases = [
        (200, json_type, json!({}), None),
        (200, "", json!({}), None),
        (200, "text/html", json!({}), failed),
        // Signed or encrypted, which is for a client that registered for it.
        (200, "application/jwt", json!({}), failed),
        (201, json_type, json!({}), failed),
        (401, json_type, json!({}), failed),
        (500, json_type, json!({}), failed),
        (307, &elsewhere, json!({}), failed),
        (200, json_type, json!({"sub": null}), failed),
        (200, json_type, json!({"sub": 1}), failed),
        (200, json_type, json!({"email": 1}), failed),
        (200, json_type, json!({"email_verified": "true"}), failed),
        (200, json_type, json!({"sub": "another-account"}), Some("wrong_subject")),
    ];
    let info = json!({"sub": "an-account", "email": "maria@example.test", "email_verified": true});
    // Followed, a redirect would come to a good answer.
    server().play(&at, "elsewhere", good(&info));
    let without_address = |started: &Started| {
        let claims = said(&h, &at, started);
        let claims = changed(&claims, &json!({"email": null, "email_verified": null}));
        let token = signed(&header(), &claims.to_string());
        server().play(&at, "token", good(&with_id_token(token)));
    };
    for (status, said_type, change, why) in cases {
        let reason = attempt(&h, &at, |started| {
            without_address(started);
            let body = changed(&info, &change).to_string();
            server().play(&at, "userinfo", (status, said_type.to_owned(), body));
        });
        assert_eq!(reason.await.as_deref(), why, "{status} {said_type} {change}");
    }
    for body in ["", "{", "[]"] {
        let reason = attempt(&h, &at, |started| {
            without_address(started);
            server().play(&at, "userinfo", (200, json_type.to_owned(), body.to_owned()));
        });
        assert_eq!(reason.await.as_deref(), failed, "{body}");
    }
    let (asked, body) = server().asked(&at, "userinfo");
    assert_eq!((asked.method.as_str(), body.as_str()), ("GET", ""));
    // RFC 6750 section 2.1.
    assert_eq!(asked.headers["authorization"], "Bearer an-access-token");
    assert_eq!(asked.headers["accept"], json_type);
}

/// OpenID Connect Discovery 1.0 section 3: each of these addresses "MUST use the https scheme". One that does
/// not is not asked at all.
#[tokio::test]
async fn a_provider_is_asked_nothing_over_plain_http() {
    let methods = Methods {
        others: |store| at_tenant(store, &tenant("tls")),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let at = tenant("tls");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let plain = format!("http://{}", listener.local_addr().unwrap());
    for (name, why) in [
        ("jwks_uri", "keys_failed"),
        ("token_endpoint", "token_refused"),
        ("userinfo_endpoint", "userinfo_failed"),
    ] {
        server().play(&at, DOCUMENT, good(&document(&at)));
        let reason = attempt(&h, &at, |started| {
            h.advance(600);
            server().play(&at, DOCUMENT, good(&changed(&document(&at), &json!({name: plain}))));
            let claims = changed(&said(&h, &at, started), &json!({"email": null}));
            let token = signed(&header(), &claims.to_string());
            server().play(&at, "token", good(&with_id_token(token)));
        });
        assert_eq!(reason.await.as_deref(), Some(why), "{name}");
        assert!(listener.accept().is_err(), "{name} was asked");
        h.advance(600);
    }
}

/// What a provider is asked, as it receives it: the browser's request, and the code's with the client
/// authenticated in one way (RFC 6749 section 2.3), `client_secret_basic` unless the provider lists
/// `client_secret_post` without it (OpenID Connect Discovery 1.0 section 3).
#[tokio::test]
async fn a_provider_is_asked_as_oauth_has_it() {
    // RFC 6749 appendix B's example of a value that has to be encoded, and as it is encoded there.
    const SECRET: &str = " %&+£€";
    const ENCODED: &str = "+%25%26%2B%C2%A3%E2%82%AC";
    let methods = Methods {
        others: |store| {
            let secret = Secret::new(SECRET.to_owned());
            let at = tenant("asked");
            at_provider_of(store, Provider::openid_connect(&at, &issuer(&at), CLIENT_ID, secret))
        },
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let at = tenant("asked");
    let (basic, post) = ("client_secret_basic", "client_secret_post");
    for (listed, posted) in [
        (json!([basic]), false),
        (json!([post]), true),
        (json!(["private_key_jwt", post]), true),
        (json!([post, basic]), false),
        (json!(["private_key_jwt"]), false),
        (Value::Null, false),
    ] {
        // Sections 3.1 and 3.2: a query the provider's own addresses have is kept.
        let change = json!({
            "token_endpoint_auth_methods_supported": listed,
            "authorization_endpoint": format!("{}/authorize?p=a%20policy", issuer(&at)),
            "token_endpoint": format!("{}/token?p=a%20policy", issuer(&at)),
        });
        server().play(&at, DOCUMENT, good(&changed(&document(&at), &change)));
        let mut sent = Vec::new();
        let reason = attempt(&h, &at, |started| {
            assert_eq!(started.asked["p"], "a policy");
            // OpenID Connect Core section 3.1.2.1: `openid` among the scopes.
            assert_eq!(started.asked["scope"], "openid email");
            sent = ["redirect_uri", "code_challenge"]
                .map(|name| started.asked[name].clone())
                .into();
            let token = signed(&header(), &said(&h, &at, started).to_string());
            server().play(&at, "token", good(&with_id_token(token)));
        });
        assert_eq!(reason.await, None, "{listed}");

        let (asked, body) = server().asked(&at, "token");
        assert_eq!(asked.method, "POST");
        assert_eq!(asked.uri.query(), Some("p=a%20policy"));
        assert_eq!(asked.headers["accept"], "application/json");
        assert_eq!(asked.headers["content-type"], "application/x-www-form-urlencoded");
        let mut form = form_of(&body.into());
        // RFC 7636 section 4.5.
        let verifier = form.remove("code_verifier").unwrap();
        assert_eq!(base64url(Sha256::digest(verifier)), sent[1]);
        let mut expected = vec![
            ("grant_type", "authorization_code"),
            ("code", "a-code"),
            ("redirect_uri", &sent[0]),
        ];
        let authorization = asked.headers.get("authorization").map(|value| value.to_str().unwrap());
        if posted {
            expected.extend([("client_id", CLIENT_ID), ("client_secret", SECRET)]);
            assert_eq!(authorization, None, "{listed}");
        } else {
            let pair = STANDARD.encode(format!("{CLIENT_ID}:{ENCODED}"));
            assert_eq!(authorization, Some(format!("Basic {pair}").as_str()), "{listed}");
        }
        let expected = expected
            .into_iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()));
        assert_eq!(form, expected.collect(), "{listed}");
        h.advance(600);
    }
}

/// GitHub's token endpoint says an error with a status of 200, and its API is held to its form.
#[tokio::test]
async fn an_answer_of_github_s_that_is_not_good_is_refused() {
    let methods = Methods {
        others: |store| {
            let at = tenant("hub");
            let protocol = Protocol::GitHub {
                authorization: format!("{}/authorize", issuer(&at)),
                token: format!("{}/token", issuer(&at)),
                api: issuer(&at),
            };
            let github = Provider::github(CLIENT_ID, Secret::new(CLIENT_SECRET.to_owned()));
            let provider = Provider {
                name: at,
                protocol,
                ..github
            };
            at_provider_of(store, provider)
        },
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let at = tenant("hub");
    let token = json!({"access_token": "an-access-token", "token_type": "bearer", "scope": "user:email"});
    let user = json!({"id": 1});
    let emails = json!([{"email": "maria@example.test", "primary": true, "verified": true}]);
    let good_at = |path: &str| match path {
        "token" => &token,
        "user" => &user,
        _ => &emails,
    };
    let failing = |path| (500, "application/json".to_owned(), good_at(path).to_string());
    let moved = || (302, format!("{}/elsewhere", issuer(&at)), String::new());
    let cases = [
        ("token", good(&token), None),
        (
            "token",
            good(&json!({"error": "bad_verification_code"})),
            Some("token_refused"),
        ),
        ("user", failing("user"), Some("api_failed")),
        ("user", moved(), Some("api_failed")),
        ("user", good(&json!({"login": "maria"})), Some("api_failed")),
        ("user", good(&json!({"id": "maria"})), Some("api_failed")),
        ("user/emails", failing("user/emails"), Some("api_failed")),
        ("user/emails", moved(), Some("api_failed")),
        (
            "user/emails",
            good(&json!({"message": "Not Found"})),
            Some("api_failed"),
        ),
        ("user/emails", good(&json!([{"primary": true}])), Some("api_failed")),
    ];
    for (path, answered, why) in cases {
        let case = format!("{path}: {answered:?}");
        let reason = attempt(&h, &at, |_| {
            for path in ["token", "user", "user/emails"] {
                server().play(&at, path, good(good_at(path)));
            }
            // Followed, a redirect would come to a good answer.
            server().play(&at, "elsewhere", good(good_at(path)));
            server().play(&at, path, answered);
        });
        assert_eq!(reason.await.as_deref(), why, "{case}");
    }
    // Asked for no JSON, GitHub answers a form.
    let (asked, _) = server().asked(&at, "token");
    assert_eq!(asked.headers["accept"], "application/json");
}
