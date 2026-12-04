//! Signing in with a provider, against the providers run in the test itself (`common::provider`): a
//! sign-in that links the account to the user of its verified address, and one by the account alone;
//! the address at UserInfo when the ID token has none; GitHub's primary address; every refusal of the
//! callback the same to the byte (a replayed state, a wrong nonce, another key, another issuer, an expired
//! token, another audience, a UserInfo of another `sub`, another browser, another provider's answer); the
//! code traded once with the app's verifier, and its second trade ending the session it made; and what
//! none of it tells.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use aeacus::core::error::StoreError;
use aeacus::core::ports::Mailer;
use aeacus::methods::oidc::store::{Account, Answered, Flow, NewFlow, OidcStore};
use aeacus::store::{Grant, Link, Linked};
use aeacus::{Oidc, Secret, SignInMethod};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use common::leaks::{Part, Probe, Recording, Rule, check};
use common::provider::*;
use common::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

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
    let answered: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log_entries WHERE payload ->> 'action' = 'provider_answered'")
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert!(answered >= 2);
}

/// With a second step every user must have.
const WITH_SECOND_STEP: Methods = Methods {
    second: |store| Some(common::totp::totp(store.clone(), true)),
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
    let reasons: Vec<String> = sqlx::query_scalar(
        "SELECT payload ->> 'reason' FROM audit_log_entries WHERE payload ->> 'action' = 'sign_in_refused' \
         AND payload ->> 'provider' = 'good'",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap();
    assert!(
        reasons.iter().any(|reason| reason == "unverified_address"),
        "{reasons:?}"
    );
    let session = sign_in_with(&h, "info-2", &user.email, true, Twist::ClaimsAtUserInfo).await;
    assert_eq!(session.ok()["user"]["id"], user.id.as_str());
}

#[tokio::test]
async fn an_unverified_address_is_no_user_s_and_no_user_is_made() {
    let h = harness!(|config| config.sign_up = true, None, PROVIDERS);
    let user = h.user(json!({})).await;
    let sub = Uuid::new_v4().to_string();
    let refused = sign_in(&h, &sub, &user.email, false).await;
    refused.refused(403, "no_user");
    assert!(h.told(&user.id).await.is_empty());
    let reasons: Vec<String> = sqlx::query_scalar(
        "SELECT payload ->> 'reason' FROM audit_log_entries WHERE payload ->> 'action' = 'sign_in_refused' \
         AND payload ->> 'method' = 'oidc' AND payload ->> 'provider' = 'good' AND created_at > now() - interval '1 minute'",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap();
    assert!(
        reasons.iter().any(|reason| reason == "unverified_address"),
        "{reasons:?}"
    );
    // A verified address no user has makes none: sign-up is by an e-mailed proof only.
    let nobody = format!("nobody-{}@example.test", Uuid::new_v4().simple());
    sign_in(&h, &sub, &nobody, true).await.refused(403, "no_user");
    assert!(h.audit(&nobody).await.iter().any(|e| e["reason"] == "no_user"));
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
    let subject: String =
        sqlx::query_scalar("SELECT subject FROM identities WHERE user_id = $1::uuid AND kind = 'oidc'")
            .bind(&user.id)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(subject, format!("{} {id}", server().base));
}

/// A whole sign-in at GitHub, by the user of this id with these addresses: the session's answer.
async fn github(h: &Harness, id: u64, emails: &[(&str, bool, bool)]) -> Answer {
    let started = start(h, "github").await;
    assert!(!started.asked.contains_key("nonce"));
    assert_eq!(started.asked["scope"], "user:email");
    let code = at_provider(&started, "github", &id.to_string(), emails, Twist::None);
    // GitHub sends no `iss`.
    let query = format!("code={code}&state={}", started.asked["state"]);
    let landed = callback(h, "github", &query, &started.cookie).await;
    let (page, query, _) = landed.landing();
    assert_eq!(page, LANDING, "{query:?}");
    trade(h, &query["code"], &started.verifier).await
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
    ] {
        let (query, cookie) = twisted(twist).await;
        refuse(query, "good", &cookie, why).await;
    }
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
    let reasons: Vec<String> = sqlx::query_scalar(
        "SELECT payload ->> 'reason' FROM audit_log_entries WHERE payload ->> 'action' = 'sign_in_refused' \
         AND payload ->> 'method' = 'oidc' ORDER BY created_at",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap();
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
    let reused: Vec<Value> = sqlx::query_scalar(
        "SELECT payload FROM audit_log_entries WHERE payload ->> 'reason' = 'code_reused' \
         AND payload ->> 'method' = 'oidc'",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap();
    assert!(reused.iter().any(|e| e["sessions_ended"] == 1), "{reused:?}");
    // Nothing of the account is kept once its code is traded, but hashes.
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM oidc_flows WHERE subject = $1")
        .bind(account("trader"))
        .fetch_one(&h.pool)
        .await
        .unwrap();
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
    let count = || {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM oidc_flows WHERE state_hash = $1")
            .bind(&state_hash)
            .fetch_one(&h.pool)
    };
    assert_eq!(count().await.unwrap(), 1);
    h.service.delete_expired(chrono::Duration::hours(1)).await.unwrap();
    assert_eq!(count().await.unwrap(), 1);
    // Aged rather than the clock moved: the tests share a database.
    sqlx::query("UPDATE oidc_flows SET created_at = created_at - interval '2 days' WHERE state_hash = $1")
        .bind(&state_hash)
        .execute(&h.pool)
        .await
        .unwrap();
    let deleted = h.service.delete_expired(chrono::Duration::hours(1)).await.unwrap();
    assert!(deleted.methods["oidc"] >= 1, "{deleted:?}");
    assert_eq!(count().await.unwrap(), 0);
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

// --- the no-leak harness ---------------------------------------------------------------------------------

#[async_trait]
impl OidcStore for Recording {
    async fn save_flow(&self, new: &NewFlow, now: DateTime<Utc>) -> Result<(), StoreError> {
        self.note("save_flow");
        self.inner.save_flow(new, now).await
    }
    async fn flow(&self, state_hash: &Secret<String>) -> Result<Option<Flow>, StoreError> {
        self.note("flow");
        self.inner.flow(state_hash).await
    }
    async fn issue_code(
        &self,
        state_hash: &Secret<String>,
        code_hash: &Secret<String>,
        account: &Account,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        self.note("issue_code");
        self.inner.issue_code(state_hash, code_hash, account, now).await
    }
    async fn answered(&self, code_hash: &Secret<String>) -> Result<Option<Answered>, StoreError> {
        self.note("answered");
        self.inner.answered(code_hash).await
    }
    async fn redeem(
        &self,
        code_hash: &Secret<String>,
        link: Link,
        grant: Grant,
        now: DateTime<Utc>,
    ) -> Result<Option<Linked>, StoreError> {
        self.note("redeem");
        self.inner.redeem(code_hash, link, grant, now).await
    }
    async fn end_reused(&self, code_hash: &Secret<String>) -> Result<u64, StoreError> {
        self.note("end_reused");
        self.inner.end_reused(code_hash).await
    }
    async fn delete_expired_flows(
        &self,
        unanswered_before: DateTime<Utc>,
        issued_before: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, StoreError> {
        self.note("delete_expired_flows");
        self.inner
            .delete_expired_flows(unanswered_before, issued_before, limit)
            .await
    }
}

struct OidcPart;

impl Part for OidcPart {
    fn method(&self, store: &Arc<Recording>, _: Arc<dyn Mailer>) -> Arc<dyn SignInMethod> {
        Arc::new(Oidc::new(store.clone(), settings()).unwrap())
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
            Probe::new(Rule::Proof, "POST", "/oidc/session", Some(session)),
        ]
    }
}

#[tokio::test]
async fn no_route_of_signing_in_with_a_provider_tells_who_has_an_account() {
    if database_url().is_none() {
        return;
    }
    if let Err(failures) = check(&[&OidcPart]).await {
        panic!("{failures}");
    }
}

// --- what is kept of a provider -----------------------------------------------------------------------------

/// A sign-in at the tenant's provider by the user, which must succeed.
async fn signed_in_at(h: &Harness, tenant: &str, user: &User) {
    let session = sign_in_at(h, tenant, "kept-account", &user.email, true, Twist::None).await;
    assert_eq!(session.ok()["user"]["id"], user.id.as_str());
}

#[tokio::test]
async fn discovery_and_keys_are_kept_between_sign_ins() {
    let methods = Methods {
        others: |store| at_tenant(store, "kept"),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let user = h.user(json!({})).await;
    signed_in_at(&h, "kept", &user).await;
    signed_in_at(&h, "kept", &user).await;
    // Both sign-ins, each asking at its start and at its answer: one fetch of each.
    assert_eq!(
        (server().hits("kept", "discovery"), server().hits("kept", "jwks")),
        (1, 1)
    );
}

#[tokio::test]
async fn what_is_kept_is_fetched_again_once_its_max_age_has_passed() {
    let methods = Methods {
        others: |store| at_tenant(store, "aging"),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let user = h.user(json!({})).await;
    signed_in_at(&h, "aging", &user).await;
    h.advance(599);
    signed_in_at(&h, "aging", &user).await;
    assert_eq!(
        (server().hits("aging", "discovery"), server().hits("aging", "jwks")),
        (1, 1)
    );
    // The provider's `max-age=600` has passed.
    h.advance(2);
    signed_in_at(&h, "aging", &user).await;
    assert_eq!(
        (server().hits("aging", "discovery"), server().hits("aging", "jwks")),
        (2, 2)
    );
}

#[tokio::test]
async fn a_key_rotated_in_is_fetched_for_its_unknown_kid() {
    let methods = Methods {
        others: |store| at_tenant(store, "rotating"),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let user = h.user(json!({})).await;
    signed_in_at(&h, "rotating", &user).await;
    server().rotated.lock().unwrap().insert("rotating".to_owned());
    // Signed with the new key: its `kid` is not among those kept, so the keys are fetched again.
    signed_in_at(&h, "rotating", &user).await;
    assert_eq!(
        (
            server().hits("rotating", "discovery"),
            server().hits("rotating", "jwks")
        ),
        (1, 2)
    );
}

#[tokio::test]
async fn made_up_kids_fetch_the_keys_again_at_most_once_a_minute() {
    let methods = Methods {
        others: |store| at_tenant(store, "made-up"),
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    let user = h.user(json!({})).await;
    signed_in_at(&h, "made-up", &user).await;
    let made_up = async || {
        let started = start(&h, "made-up").await;
        let emails = [(user.email.as_str(), true, true)];
        let code = at_provider(&started, "made-up", "kept-account", &emails, Twist::MadeUpKid);
        let query = answer(&started, &code, "made-up");
        let landed = callback(&h, "made-up", &query, &started.cookie).await;
        assert_eq!(landed.headers["location"], refused_landing().as_str());
    };
    for _ in 0..3 {
        made_up().await;
    }
    assert_eq!(server().hits("made-up", "jwks"), 2);
    h.advance(60);
    made_up().await;
    made_up().await;
    assert_eq!(server().hits("made-up", "jwks"), 3);
    assert_eq!(server().hits("made-up", "discovery"), 1);
}
