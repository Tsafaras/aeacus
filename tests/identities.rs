//! A user's ways in: the linking rules of a method that vouches for an address (a provider), played here
//! by a method of the test's own, the fresh proof that adding or removing a way in needs, the last way in
//! kept, and the routes that list and remove them.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use aeacus::core::audit::Trail;
use aeacus::core::ports::{Mailer, NoHook, SystemClock};
use aeacus::core::service::{Core, Vouched};
use aeacus::http::{bearer, no_store, origin, parse, refuse_stale, respond};
use aeacus::store::Identities;
use aeacus::store::postgres::PgStore;
use aeacus::{AuthConfig, AuthService, JwkKeys, Secret, SignInMethod};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::{MethodRouter, post};
use chrono::Utc;
use common::leaks::{Part, Probe, Recording, Rule, check};
use common::*;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

// --- a method that plays a provider ----------------------------------------------------------------------

/// A provider, as a method would be once it had checked the provider's answer: it vouches for whatever its
/// request says, an account (`subject`) and an address, verified or not. `POST /test-provider/sign-in`
/// signs in through the core's linking; `POST /test-provider/link` adds the account to the caller's user.
struct Provider {
    name: &'static str,
}

const PROVIDER: &str = "test_provider";

#[derive(Default, Deserialize)]
#[serde(default)]
struct Vouch {
    subject: String,
    email: Option<String>,
    email_verified: bool,
}

impl SignInMethod for Provider {
    fn name(&self) -> &'static str {
        self.name
    }

    fn amr(&self) -> &'static str {
        "user"
    }

    fn settings(&self, _: &AuthConfig) -> Value {
        json!({})
    }

    fn routes(self: Arc<Self>, core: Arc<Core>) -> Vec<(&'static str, MethodRouter)> {
        let state = (self, core);
        vec![
            (
                "/test-provider/sign-in",
                post(provider_sign_in).with_state(state.clone()),
            ),
            ("/test-provider/link", post(provider_link).with_state(state)),
        ]
    }
}

type Of = State<(Arc<Provider>, Arc<Core>)>;

async fn provider_sign_in(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let vouched = parse::<Vouch>(&body).map(|vouch| Vouched {
        subject: vouch.subject,
        email: vouch.email,
        email_verified: vouch.email_verified,
    });
    let from = origin(&core.config, &headers);
    let session = core
        .sign_in_vouched(from, method.as_ref(), vouched, None, Trail::default())
        .await;
    no_store(respond(session.map(|session| session.to_json())))
}

async fn provider_link(State((method, core)): Of, headers: HeaderMap, body: Bytes) -> Response {
    let added = async {
        let caller = core.authenticate(bearer(&headers).as_ref()).await?;
        let vouch: Vouch = parse(&body)?;
        let from = origin(&core.config, &headers);
        let identity = core
            .add_identity(from, &caller, method.as_ref(), &vouch.subject)
            .await?;
        Ok(serde_json::to_value(identity).unwrap())
    };
    match added.await {
        Ok(identity) => respond(Ok(identity)),
        Err(error) => refuse_stale(&core.config, error),
    }
}

const WITH_PROVIDER: Methods = Methods {
    code: true,
    link: true,
    others: |_| vec![Arc::new(Provider { name: PROVIDER })],
};

// --- what the tests share --------------------------------------------------------------------------------

async fn vouch(h: &Harness, subject: &str, email: &str, verified: bool) -> Answer {
    let body = json!({"subject": subject, "email": email, "email_verified": verified});
    h.call("POST", "/test-provider/sign-in", body).await
}

async fn link(h: &Harness, token: &Value, subject: &str) -> Answer {
    let token = token.as_str().unwrap();
    h.as_user(token, "POST", "/test-provider/link", json!({"subject": subject}))
        .await
}

/// A user's ways in, as the admin is told them: each kind and subject, and the ids; the address first,
/// then by subject.
async fn ways_in(h: &Harness, user: &User) -> (Vec<(String, String)>, Vec<String>) {
    let listed = h
        .admin("GET", &format!("/admin/users/{}/identities", user.id), json!(null))
        .await;
    let mut all = listed.ok()["identities"].as_array().unwrap().clone();
    all.sort_by_key(|way| (way["kind"] != "email", way["subject"].as_str().unwrap().to_owned()));
    let kinds = all
        .iter()
        .map(|way| {
            (
                way["kind"].as_str().unwrap().to_owned(),
                way["subject"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    (
        kinds,
        all.iter().map(|way| way["id"].as_str().unwrap().to_owned()).collect(),
    )
}

fn email_way(user: &User) -> (String, String) {
    ("email".to_owned(), user.email.clone())
}

/// An account at the provider, of the test's own: the tests share a database.
fn named(user: &User, name: &str) -> String {
    format!("{}-{name}", user.id)
}

fn provider_way(subject: &str) -> (String, String) {
    (PROVIDER.to_owned(), subject.to_owned())
}

/// The notices e-mailed to an address: each `kind change`.
fn notices(h: &Harness, email: &str) -> Vec<String> {
    let sent = h.outbox.sent.lock().unwrap();
    let notices = sent
        .iter()
        .filter(|message| message.to == email && message.subject == NOTICE_SUBJECT);
    notices.map(|message| message.html.expose().clone()).collect()
}

/// A user made for an address that is not its maker's: unconfirmed, with a way in of the maker's, and
/// signed in by it, then given another while the proof is fresh. The crate has no sign-up, so the maker's
/// first way in is put in through the store, as a sign-up would; the rest goes through the routes.
async fn prepared(h: &Harness) -> (User, Value) {
    let user = h.user(json!({"confirmed": false})).await;
    let store = PgStore::new(h.pool.clone());
    let id = user.id.parse().unwrap();
    let maker = named(&user, "maker");
    store
        .add_identity(id, PROVIDER, &maker, Utc::now())
        .await
        .unwrap()
        .unwrap();
    // The maker's account at the provider has the maker's own address.
    let session = vouch(h, &maker, "maker@example.test", true).await.ok().clone();
    assert_eq!(session["user"]["id"], user.id.as_str());
    assert!(session["user"]["confirmed_at"].is_null());
    link(h, &session["access_token"], &named(&user, "maker-2")).await.ok();
    (user, session)
}

// --- the linking rules -----------------------------------------------------------------------------------

#[tokio::test]
async fn a_verified_address_links_the_account_to_its_confirmed_user() {
    let h = harness!(|_| {}, None, WITH_PROVIDER);
    let user = h.user(json!({})).await;

    let session = vouch(&h, &named(&user, "owner"), &user.email.to_uppercase(), true).await;
    assert!(session.not_stored());
    let session = session.ok().clone();
    assert_eq!(session["user"]["id"], user.id.as_str());
    assert_eq!(
        claims_of(session["access_token"].as_str().unwrap())["amr"],
        json!(["user"])
    );
    assert_eq!(
        ways_in(&h, &user).await.0,
        [email_way(&user), provider_way(&named(&user, "owner"))]
    );
    // From then on the account is found by itself, whatever address it has now, verified or not.
    let again = vouch(&h, &named(&user, "owner"), "elsewhere@example.test", false).await;
    assert_eq!(again.ok()["user"]["id"], user.id.as_str());
    assert_eq!(ways_in(&h, &user).await.0.len(), 2);

    let added = h.audit(&user.id).await;
    let added = added.iter().find(|entry| entry["action"] == "identity_added").unwrap();
    assert_eq!((&added["kind"], &added["by"]), (&json!(PROVIDER), &json!("sign_in")));
    assert_eq!(notices(&h, &user.email), [format!("{PROVIDER} added")]);
}

#[tokio::test]
async fn an_unverified_address_is_nobody_s_and_matches_no_user() {
    let h = harness!(|_| {}, None, WITH_PROVIDER);
    let user = h.user(json!({})).await;
    let unconfirmed = h.user(json!({"confirmed": false})).await;

    let nobody = format!("nobody-{}@example.test", Uuid::new_v4().simple());
    let refusal = vouch(&h, "stranger", &user.email, false).await;
    assert_eq!(
        refusal.refused(403, "no_user"),
        "No user has this way in, and there is no sign-up"
    );
    // The same to the byte as for an address nobody has, verified or not: an unverified address tells
    // nothing of who has it.
    for (email, verified) in [
        (unconfirmed.email.as_str(), false),
        (nobody.as_str(), false),
        (nobody.as_str(), true),
    ] {
        let other = vouch(&h, "stranger", email, verified).await;
        assert_eq!((other.status, &other.text), (refusal.status, &refusal.text), "{email}");
    }
    assert_eq!(ways_in(&h, &user).await.0, [email_way(&user)]);
    assert_eq!(ways_in(&h, &unconfirmed).await.0, [email_way(&unconfirmed)]);
    let still = h
        .admin("GET", &format!("/admin/users/{}", unconfirmed.id), json!(null))
        .await;
    assert!(still.ok()["confirmed_at"].is_null());
    assert!(h.told(&user.id).await.is_empty());
    assert!(h.told(&unconfirmed.id).await.is_empty());
    // An unverified address is no one's: the log keeps only the verified one, which no user has.
    assert_eq!(h.audited(&nobody).await, ["sign_in_refused:no_user"]);
}

/// There is no sign-up: a verified address no user has makes none, and is refused as an unverified one.
#[tokio::test]
async fn a_verified_address_without_a_user_makes_none() {
    let h = harness!(|_| {}, None, WITH_PROVIDER);
    let email = format!("new-{}@example.test", Uuid::new_v4().simple());
    vouch(&h, "newcomer", &email, true).await.refused(403, "no_user");
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(users, 0);
    assert_eq!(h.audited(&email).await, ["sign_in_refused:no_user"]);
}

/// The attack the rules are for: someone makes a user for an address that is not theirs and waits; its
/// owner signs in by a provider that verified the address, gets the user, and the maker is locked out.
#[tokio::test]
async fn a_prepared_user_goes_to_the_owner_of_its_address() {
    let h = harness!(|_| {}, None, WITH_PROVIDER);
    let (user, maker) = prepared(&h).await;
    let maker_ways = [
        provider_way(&named(&user, "maker")),
        provider_way(&named(&user, "maker-2")),
    ];
    assert_eq!(ways_in(&h, &user).await.0[1..], maker_ways);

    let owner = vouch(&h, &named(&user, "owner"), &user.email, true).await.ok().clone();
    assert_eq!(owner["user"]["id"], user.id.as_str());
    assert!(owner["user"]["confirmed_at"].is_string());
    assert_eq!(owner["user"]["user_metadata"]["email_verified"], true);
    assert_eq!(
        ways_in(&h, &user).await.0,
        [email_way(&user), provider_way(&named(&user, "owner"))]
    );
    let token = owner["access_token"].as_str().unwrap();
    h.as_user(token, "GET", "/me/identities", json!(null)).await.ok();

    // Nothing of the maker's is left: its session, its refresh token, its ways in.
    let gone = maker["access_token"].as_str().unwrap();
    let after = h.as_user(gone, "GET", "/me/identities", json!(null)).await;
    after.refused(401, "session_ended");
    h.refresh(&maker["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
    for subject in ["maker", "maker-2"] {
        vouch(&h, &named(&user, subject), "maker@example.test", true)
            .await
            .refused(403, "no_user");
    }
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1::uuid")
        .bind(&user.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(sessions, 1);

    let audit = h.audit(&user.id).await;
    let of = |action: &str| {
        audit
            .iter()
            .filter(|entry| entry["action"] == action)
            .collect::<Vec<_>>()
    };
    let removed = of("identity_removed");
    assert_eq!(removed.len(), 2);
    assert!(removed.iter().all(|entry| entry["by"] == "address_confirmed"));
    assert_eq!(of("identity_added").len(), 2); // the maker's second, and the owner's
    assert_eq!(of("signed_in").last().unwrap()["sessions_ended"], 1);
    // The address was the owner's all along: each change was told to it.
    let told = notices(&h, &user.email);
    assert_eq!(told.len(), 4);
    assert_eq!(told.iter().filter(|notice| notice.ends_with("removed")).count(), 2);
}

// --- removing a way in -------------------------------------------------------------------------------------

#[tokio::test]
async fn adding_or_removing_a_way_in_needs_a_fresh_proof_and_the_last_is_kept() {
    let h = harness!(|_| {}, None, WITH_PROVIDER);
    let user = h.user(json!({})).await;
    h.ask_code(&user.email).await.ok();
    let session = h.verify_code(&user.email, &h.code_to(&user.email)).await.ok().clone();
    let token = session["access_token"].as_str().unwrap().to_owned();
    let (_, ids) = ways_in(&h, &user).await;
    let address = ids[0].clone();
    let remove = |token: String, id: String| {
        let h = &h;
        async move {
            h.as_user(&token, "DELETE", &format!("/me/identities/{id}"), json!(null))
                .await
        }
    };

    // The last way in is kept, fresh proof or not.
    let last = remove(token.clone(), address.clone()).await;
    assert_eq!(last.refused(409, "last_identity"), "A user keeps one way in at least");
    let added = link(&h, &session["access_token"], &named(&user, "mine"))
        .await
        .ok()
        .clone();
    assert_eq!(
        (&added["kind"], &added["subject"]),
        (&json!(PROVIDER), &json!(named(&user, "mine")))
    );
    let listed = h.as_user(&token, "GET", "/me/identities", json!(null)).await;
    assert_eq!(listed.ok()["identities"].as_array().unwrap().len(), 2);

    // Five minutes on, the proof is stale: neither added nor removed, and told how recent it must be
    // (RFC 9470 section 3). A renewed session is no fresher.
    h.advance(301);
    let stale = remove(token.clone(), address.clone()).await;
    stale.refused(401, "insufficient_user_authentication");
    let challenge = stale.headers["www-authenticate"].to_str().unwrap();
    assert!(
        challenge.starts_with(r#"Bearer error="insufficient_user_authentication""#),
        "{challenge}"
    );
    assert!(challenge.ends_with(r#"max_age="300""#), "{challenge}");
    let stale = link(&h, &session["access_token"], "mine-2").await;
    stale.refused(401, "insufficient_user_authentication");
    assert!(stale.headers.contains_key("www-authenticate"));
    let renewed = h.refresh(&session["refresh_token"]).await.ok().clone();
    let renewed = renewed["access_token"].as_str().unwrap().to_owned();
    remove(renewed, address.clone())
        .await
        .refused(401, "insufficient_user_authentication");
    assert_eq!(
        ways_in(&h, &user).await.0,
        [email_way(&user), provider_way(&named(&user, "mine"))]
    );

    // Signed in again: the address is removed, and no e-mail method signs in by it any more.
    let again = vouch(&h, &named(&user, "mine"), "", false).await.ok().clone();
    let fresh = again["access_token"].as_str().unwrap().to_owned();
    assert_eq!(remove(fresh.clone(), address).await.status, 204);
    assert_eq!(ways_in(&h, &user).await.0, [provider_way(&named(&user, "mine"))]);
    h.advance(61);
    let sent = h.emails_to(&user.email);
    h.ask_code(&user.email).await.ok();
    assert_eq!(h.emails_to(&user.email), sent);
    let mine = ways_in(&h, &user).await.1[0].clone();
    remove(fresh, mine).await.refused(409, "last_identity");

    let told = h.told(&user.id).await;
    for said in [
        "identity_remove_refused:insufficient_user_authentication",
        "identity_add_refused:insufficient_user_authentication",
        "identity_remove_refused:last_identity",
        "identity_removed",
        "identity_added",
    ] {
        assert!(told.contains(&said.to_owned()), "{said} in {told:?}");
    }
    assert_eq!(h.audited(&user.email).await, ["sign_in_request_refused:no_user"]);
    assert_eq!(
        notices(&h, &user.email),
        [format!("{PROVIDER} added"), "email removed".to_owned()]
    );
}

#[tokio::test]
async fn an_admin_lists_and_removes_a_user_s_ways_in_without_a_fresh_proof() {
    let h = harness!(|_| {}, None, WITH_PROVIDER);
    let user = h.user(json!({})).await;
    vouch(&h, &named(&user, "theirs"), &user.email, true).await.ok();
    h.advance(3600);
    let (kinds, ids) = ways_in(&h, &user).await;
    assert_eq!(kinds, [email_way(&user), provider_way(&named(&user, "theirs"))]);
    let path = |id: &str| format!("/admin/users/{}/identities/{id}", user.id);

    let removed = h.admin("DELETE", &path(&ids[1]), json!(null)).await;
    assert_eq!(removed.status, 204);
    h.admin("DELETE", &path(&ids[0]), json!(null))
        .await
        .refused(409, "last_identity");
    for unknown in [Uuid::new_v4().to_string(), "x".to_owned(), ids[1].clone()] {
        let answer = h.admin("DELETE", &path(&unknown), json!(null)).await;
        answer.refused(404, "identity_not_found");
    }
    let nobody = format!("/admin/users/{}/identities", Uuid::new_v4());
    h.admin("GET", &nobody, json!(null))
        .await
        .refused(404, "user_not_found");
    // A user's token is no admin key.
    let session = h.sign_in(&user).await;
    let token = session["access_token"].as_str().unwrap();
    h.as_user(token, "DELETE", &path(&ids[0]), json!(null))
        .await
        .refused(403, "not_admin");

    let audit = h.audit(&user.id).await;
    let removed = audit
        .iter()
        .find(|entry| entry["action"] == "identity_removed")
        .unwrap();
    assert_eq!((&removed["by"], &removed["kind"]), (&json!("admin"), &json!(PROVIDER)));
    assert_eq!(notices(&h, &user.email).last().unwrap(), &format!("{PROVIDER} removed"));
}

// --- at once -----------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn sign_ins_and_removals_at_once_hold_the_rules() {
    let h = harness!(|_| {}, None, WITH_PROVIDER);
    let (user, maker) = prepared(&h).await;

    // The owner twice at once: one links and locks the maker out, the other finds the account linked.
    let owner = named(&user, "owner");
    let (one, two) = tokio::join!(
        vouch(&h, &owner, &user.email, true),
        vouch(&h, &owner, &user.email, true)
    );
    assert_eq!(
        (one.status.as_u16(), two.status.as_u16()),
        (200, 200),
        "{} {}",
        one.text,
        two.text
    );
    assert_eq!(ways_in(&h, &user).await.0, [email_way(&user), provider_way(&owner)]);
    h.refresh(&maker["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
    let added = h.audit(&user.id).await;
    let owner_added = added
        .iter()
        .filter(|entry| entry["action"] == "identity_added" && entry["by"] == "sign_in")
        .count();
    assert_eq!(owner_added, 1);

    // Both ways in removed at once: one goes, the other is the last, and stays.
    let token = one.body["access_token"].as_str().unwrap().to_owned();
    let ids = ways_in(&h, &user).await.1;
    let remove = |id: String| {
        let (h, token) = (&h, token.clone());
        async move {
            h.as_user(&token, "DELETE", &format!("/me/identities/{id}"), json!(null))
                .await
        }
    };
    let (one, two) = tokio::join!(remove(ids[0].clone()), remove(ids[1].clone()));
    let mut statuses = [one.status.as_u16(), two.status.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [204, 409]);
    assert_eq!(ways_in(&h, &user).await.0.len(), 1);
}

// --- what the harness holds it to --------------------------------------------------------------------------

/// The provider's routes, probed by someone who has proved nothing: an account nobody has, with the
/// address unverified, and the link without a token.
struct ProviderPart;

impl Part for ProviderPart {
    fn method(&self, _: &Arc<Recording>, _: Arc<dyn Mailer>) -> Arc<dyn SignInMethod> {
        Arc::new(Provider { name: PROVIDER })
    }

    fn probes(&self, email: &str) -> Vec<Probe> {
        let vouched = json!({"subject": "nobody", "email": email, "email_verified": false});
        vec![
            Probe::new(Rule::Proof, "POST", "/test-provider/sign-in", Some(vouched)),
            Probe::new(
                Rule::Bearer,
                "POST",
                "/test-provider/link",
                Some(json!({"subject": "x"})),
            ),
        ]
    }
}

#[tokio::test]
async fn a_provider_s_routes_tell_nobody_who_has_an_account() {
    if database_url().is_none() {
        return;
    }
    if let Err(failures) = check(&[&ProviderPart]).await {
        panic!("{failures}");
    }
}

/// `email` is the kind of the user's own address, the core's: no method may own it.
#[tokio::test]
async fn a_method_named_as_the_address_s_kind_is_refused() {
    let options = sqlx::postgres::PgPoolOptions::new().acquire_timeout(Duration::from_millis(200));
    let pool = options.connect_lazy("postgresql://nobody@127.0.0.1:1/none").unwrap();
    let keys = JwkKeys::from_json(&Secret::new(JWKS.to_owned()), None).unwrap();
    let refused = AuthService::new(
        AuthConfig::new(ISSUER, SITE, AUDIENCE),
        Arc::new(PgStore::new(pool)),
        vec![Arc::new(Provider { name: "email" })],
        Arc::new(SystemClock),
        Arc::new(keys),
        Arc::new(NoHook),
        Arc::new(Later::default()),
        notice(Arc::new(Outbox::default())),
    );
    assert!(refused.err().unwrap().contains("can't be named email"));
}
