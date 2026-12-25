//! Clients of a user's: one made after a proof made again, or by an admin, listed and revoked; a key's
//! assertion and a CI job's token, each traded for a token that is the user's and no session's; every
//! refusal of either the same; what the token endpoint answers as OAuth says; and what none of it tells.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::harness;

use std::sync::Arc;

use crate::common::clients::*;
use crate::common::leaks::{Part, Probe, Recording, Rule, Situation, check};
use crate::common::*;
use aeacus::core::model::User as Account;
use aeacus::core::ports::{Clock, Keys, Mailer};
use aeacus::methods::clients::store::{ClientStore, Credential, NewClient};
use aeacus::methods::clients::{JWT_BEARER, TOKEN_EXCHANGE};
use aeacus::{Clients, Secret, SignInMethod};
use async_trait::async_trait;
use chrono::{Duration, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

/// The method on the server's database, for what a host's own route asks of it.
fn method(h: &Harness) -> Clients {
    Clients::new(Arc::new(h.store()), settings()).unwrap()
}

/// A refusal of the token endpoint: a problem, with OAuth's `error` its code, never cached.
fn refused_token<'a>(answer: &'a Answer, code: &str) -> &'a str {
    assert!(answer.not_stored(), "{}", answer.text);
    assert_eq!(answer.body["error"], code, "{}", answer.text);
    answer.refused(400, code)
}

/// The same from a user signed in: the user proving itself again, by an admin's link.
async fn again(h: &Harness, user: &User, token: &str) {
    h.advance(61);
    let link = h.generate(user).await;
    let body = json!({"token": link["token"]});
    h.as_user(token, "POST", "/magic-link/verify", body).await.ok();
}

/// A user signed in who has just proved itself again: its access token.
async fn fresh(h: &Harness, user: &User) -> String {
    h.advance(61);
    let session = h.sign_in(user).await;
    let token = session["access_token"].as_str().unwrap().to_owned();
    again(h, user, &token).await;
    token
}

/// A client of a user's with the tests' stranger key, made by an admin: its id.
async fn keyed(h: &Harness, user: &User, scope: &str) -> String {
    let body = json!({"name": "deploys", "scope": scope, "jwk": public(STRANGER_JWKS)});
    let made = h
        .admin("POST", &format!("/admin/users/{}/clients", user.id), body)
        .await;
    made.ok()["id"].as_str().unwrap().to_owned()
}

// --- a client's key ------------------------------------------------------------------------------------

#[tokio::test]
async fn a_client_s_key_gets_a_token_that_is_its_user_s_and_no_session_s() {
    let h = harness!(|_| {}, Some("public.token_hook"), CLIENTS);
    let user = h
        .user(json!({"user_metadata": {"first_name": "Maria", "team": "ops"}}))
        .await;
    let session = fresh(&h, &user).await;
    let body = json!({"name": "Deploys", "scope": "deploy", "jwk": public(STRANGER_JWKS), "expires_at": "2999-01-01T00:00:00Z"});
    let made = h.as_user(&session, "POST", "/clients", body).await.ok().clone();
    let id = made["id"].as_str().unwrap().to_owned();
    assert_eq!(made["name"], "Deploys");
    assert_eq!(made["scope"], "deploy");
    assert_eq!(made["jwk"], public(STRANGER_JWKS));
    assert_eq!(made["expires_at"], "2999-01-01T00:00:00Z");
    assert_eq!(made["used_at"], Value::Null);
    // Its user is told, as of a way in added.
    let notice = h.last_to(&user.email);
    assert_eq!(
        (notice.subject.as_str(), notice.html.expose().as_str()),
        (NOTICE_SUBJECT, "clients added")
    );

    let issued = by_key(&h, &signed(STRANGER_JWKS, &claims(&h, &id), None)).await;
    assert!(issued.not_stored());
    let issued = issued.ok().clone();
    let keys: Vec<&String> = issued.as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        ["access_token", "expires_in", "scope", "token_type"],
        "no refresh token"
    );
    assert_eq!(
        (&issued["token_type"], &issued["expires_in"], &issued["scope"]),
        (&json!("bearer"), &json!(3600), &json!("deploy"))
    );
    let access = issued["access_token"].as_str().unwrap();
    // The user's, by its client, signed as any token and checked as a host's service checks one.
    let verified = h
        .keys
        .verify(&Secret::new(access.to_owned()), ISSUER, AUDIENCE)
        .unwrap();
    let claims = verified.claims;
    assert_eq!((&claims["sub"], &claims["client_id"]), (&json!(user.id), &json!(id)));
    assert_eq!(claims["act"], json!({"sub": id}));
    assert_eq!(
        (&claims["scope"], &claims["iss"], &claims["aud"]),
        (&json!("deploy"), &json!(ISSUER), &json!(AUDIENCE))
    );
    for absent in ["sid", "auth_time", "amr", "acr"] {
        assert!(!claims.contains_key(absent), "a client's token has {absent}");
    }
    // The hook had its say, as over any token.
    assert_eq!(claims["user_metadata"], json!({"team": "ops"}));
    assert_eq!(claims["email"], json!(user.email));

    // The crate's own routes are the user's alone: a client changes nothing of the user's.
    for (verb, path, body) in [
        ("PATCH", "/me", json!({"user_metadata": {}})),
        ("GET", "/clients", json!({})),
        ("POST", "/clients", json!({"name": "another", "jwk": public(JWKS)})),
        ("GET", "/me/identities", json!({})),
        ("DELETE", "/session", json!({})),
    ] {
        h.as_user(access, verb, path, body).await.refused(403, "client_token");
    }
    // A host's own route takes it, with the client and its scope.
    let bearer = Secret::new(access.to_owned());
    let taken = method(&h).authenticate(h.service.core(), Some(&bearer)).await.unwrap();
    assert_eq!(
        (taken.user.id.to_string(), taken.client.id.to_string()),
        (user.id.clone(), id.clone())
    );
    assert_eq!(taken.scope, ["deploy"]);
    // A session's token is not a client's.
    let user_token = Secret::new(session.clone());
    let not_a_client = method(&h).authenticate(h.service.core(), Some(&user_token)).await;
    assert_eq!(not_a_client.unwrap_err().code, Some("token_invalid"));

    // The last use is stamped; the audit log says who did what.
    let listed = h.as_user(&session, "GET", "/clients", json!({})).await.ok().clone();
    assert_eq!(listed["clients"].as_array().unwrap().len(), 1);
    assert!(listed["clients"][0]["used_at"].is_string());
    let entries = h.audit(&user.id).await;
    let added = entries.iter().find(|entry| entry["action"] == "client_added").unwrap();
    assert_eq!(
        (&added["by"], &added["client_id"], &added["kind"]),
        (&json!("user"), &json!(id), &json!("key"))
    );
    let used = entries
        .iter()
        .find(|entry| entry["action"] == "client_token_issued")
        .unwrap();
    assert_eq!(
        (&used["method"], &used["grant"], &used["client_id"]),
        (&json!("clients"), &json!("client_credentials"), &json!(id))
    );
    let session_of_a_client = |entry: &Value| entry["action"] == "signed_in" && entry["method"] == "clients";
    assert!(!entries.iter().any(session_of_a_client), "a client made a session");
}

#[tokio::test]
async fn making_a_client_needs_a_proof_made_again() {
    let h = harness!(|_| {}, None, CLIENTS);
    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let token = session["access_token"].as_str().unwrap();
    let body = json!({"name": "deploys", "jwk": public(STRANGER_JWKS)});
    let stale = h.as_user(token, "POST", "/clients", body.clone()).await;
    stale.refused(401, "insufficient_user_authentication");
    assert!(
        stale.headers["www-authenticate"]
            .to_str()
            .unwrap()
            .contains("max_age=\"300\"")
    );
    again(&h, &user, token).await;
    h.as_user(token, "POST", "/clients", body).await.ok();
    assert_eq!(
        h.reasons(|entry| entry["action"] == "client_add_refused" && entry["user_id"] == user.id)
            .await,
        ["insufficient_user_authentication"]
    );
}

#[tokio::test]
async fn an_assertion_is_good_once_for_this_server_alone_and_not_for_long() {
    let h = harness!(|_| {}, None, CLIENTS);
    let user = h.user(json!({})).await;
    let id = keyed(&h, &user, "deploy").await;
    let one = signed(STRANGER_JWKS, &claims(&h, &id), Some("client-authentication+jwt"));
    by_key(&h, &one).await.ok();
    let replayed = by_key(&h, &one).await;
    let refusal = refused_token(&replayed, "invalid_client").to_owned();

    let with = |change: &dyn Fn(&mut Value)| {
        let mut said = claims(&h, &id);
        change(&mut said);
        signed(STRANGER_JWKS, &said, None)
    };
    // The client's id is a UUID, in either case, in `sub` and `iss` alike.
    let upper = id.to_uppercase();
    by_key(
        &h,
        &with(&|said| (said["iss"], said["sub"]) = (json!(upper), json!(upper))),
    )
    .await
    .ok();
    let now = h.clock.now().timestamp();
    let refused = [
        // RFC 10070: the issuer identifier, as the sole audience; never the token endpoint.
        (
            with(&|said| said["aud"] = json!(format!("{ISSUER}/clients/token"))),
            "wrong_audience",
        ),
        (with(&|said| said["aud"] = json!([ISSUER, AUDIENCE])), "wrong_audience"),
        (with(&|said| said["exp"] = json!(now + 3601)), "assertion_too_long"),
        (with(&|said| said["exp"] = json!(now)), "expired_assertion"),
        (with(&|said| said["nbf"] = json!(now + 10)), "not_yet"),
        (with(&|said| _ = said.as_object_mut().unwrap().remove("jti")), "no_jti"),
        (with(&|said| said["iss"] = json!("someone")), "wrong_issuer"),
        (signed(JWKS, &claims(&h, &id), None), "bad_signature"),
        (signed(STRANGER_JWKS, &claims(&h, &id), Some("at+jwt")), "wrong_type"),
    ];
    for (assertion, _) in &refused {
        let answer = by_key(&h, assertion).await;
        assert_eq!(
            refused_token(&answer, "invalid_client"),
            refusal,
            "the same refusal, to the byte"
        );
    }
    let mut expected: Vec<&str> = refused.iter().map(|(_, why)| *why).collect();
    expected.insert(0, "unknown_or_used");
    let reasons = h.reasons(|entry| entry["action"] == "client_token_refused" && entry["user_id"] == user.id);
    assert_eq!(reasons.await, expected);

    // The audience as a list of one, and the client named as it is, are taken.
    let listed = with(&|said| said["aud"] = json!([ISSUER]));
    by_key(&h, &listed).await.ok();
    let pairs = [
        ("grant_type", "client_credentials"),
        ("client_id", id.as_str()),
        ("client_assertion_type", JWT_BEARER),
        ("client_assertion", &signed(STRANGER_JWKS, &claims(&h, &id), None)),
    ];
    token(&h, &form(&pairs)).await.ok();
    let pairs = [
        ("grant_type", "client_credentials"),
        ("client_id", "another"),
        ("client_assertion_type", JWT_BEARER),
        ("client_assertion", &signed(STRANGER_JWKS, &claims(&h, &id), None)),
    ];
    refused_token(&token(&h, &form(&pairs)).await, "invalid_client");
}

#[tokio::test]
async fn every_refusal_of_a_client_s_key_is_the_same() {
    let h = harness!(|_| {}, None, CLIENTS);
    let (user, banned, gone) = (
        h.user(json!({})).await,
        h.user(json!({})).await,
        h.user(json!({})).await,
    );
    let nobody = Uuid::new_v4().to_string();
    let revoked = keyed(&h, &user, "").await;
    h.admin(
        "DELETE",
        &format!("/admin/users/{}/clients/{revoked}", user.id),
        json!({}),
    )
    .await;
    let body = json!({"name": "soon", "jwk": public(STRANGER_JWKS), "expires_at": (h.clock.now() + Duration::seconds(30)).to_rfc3339()});
    let ran_out = h
        .admin("POST", &format!("/admin/users/{}/clients", user.id), body)
        .await
        .ok()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let of_banned = keyed(&h, &banned, "").await;
    h.admin(
        "PATCH",
        &format!("/admin/users/{}", banned.id),
        json!({"banned": true, "ban_duration": "1h"}),
    )
    .await
    .ok();
    let of_gone = keyed(&h, &gone, "").await;
    h.admin("DELETE", &format!("/admin/users/{}", gone.id), json!({})).await;
    let good = keyed(&h, &user, "").await;
    h.advance(31);

    let mut answers = Vec::new();
    for id in [&nobody, &revoked, &ran_out, &of_banned, &of_gone] {
        answers.push(by_key(&h, &signed(STRANGER_JWKS, &claims(&h, id), None)).await);
    }
    answers.push(by_key(&h, &signed(JWKS, &claims(&h, &good), None)).await);
    answers.push(by_key(&h, "not.a.jwt").await);
    let first = (answers[0].status, answers[0].text.clone());
    for answer in &answers {
        refused_token(answer, "invalid_client");
        assert_eq!(
            (answer.status, answer.text.clone()),
            first,
            "the same refusal, to the byte"
        );
    }
    // The tests share a database: the entries about these clients alone.
    let ours = [&nobody, &revoked, &ran_out, &of_banned, &of_gone, &good];
    let reasons = h.reasons(|entry| {
        entry["action"] == "client_token_refused" && ours.iter().any(|id| entry["client_id"] == json!(id))
    });
    let expected = [
        "no_client",
        "revoked",
        "expired",
        "banned",
        "no_client",
        "bad_signature",
    ];
    assert_eq!(reasons.await, expected);
}

#[tokio::test]
async fn a_user_has_no_more_clients_than_the_most() {
    let h = harness!(|_| {}, None, CLIENTS);
    let user = h.user(json!({})).await;
    let path = format!("/admin/users/{}/clients", user.id);
    let body = || json!({"name": "a", "jwk": public(STRANGER_JWKS)});
    let mut last = String::new();
    for _ in 0..20 {
        last = h.admin("POST", &path, body()).await.ok()["id"]
            .as_str()
            .unwrap()
            .to_owned();
    }
    h.admin("POST", &path, body()).await.refused(409, "too_many_clients");
    // One revoked makes room for one.
    h.admin("DELETE", &format!("{path}/{last}"), json!({})).await;
    h.admin("POST", &path, body()).await.ok();
}

/// The client credentials grant with an assertion, asking for a scope.
async fn scoped(h: &Harness, id: &str, scope: &str) -> Answer {
    let assertion = signed(STRANGER_JWKS, &claims(h, id), None);
    let pairs = [
        ("grant_type", "client_credentials"),
        ("scope", scope),
        ("client_assertion_type", JWT_BEARER),
        ("client_assertion", &assertion),
    ];
    token(h, &form(&pairs)).await
}

#[tokio::test]
async fn a_token_s_scope_is_its_client_s_or_less() {
    let h = harness!(|_| {}, None, CLIENTS);
    let user = h.user(json!({})).await;
    let id = keyed(&h, &user, "deploy read").await;
    let whole = by_key(&h, &signed(STRANGER_JWKS, &claims(&h, &id), None)).await;
    assert_eq!(whole.ok()["scope"], "deploy read");
    let read = scoped(&h, &id, "read").await;
    assert_eq!(read.ok()["scope"], "read");
    assert_eq!(claims_of(read.body["access_token"].as_str().unwrap())["scope"], "read");
    refused_token(&scoped(&h, &id, "read admin").await, "invalid_scope");
    refused_token(&scoped(&h, &id, "Read!").await, "invalid_scope");
    // A client given no scope gets a token with none.
    let bare = keyed(&h, &user, "").await;
    let answer = by_key(&h, &signed(STRANGER_JWKS, &claims(&h, &bare), None)).await;
    assert!(answer.ok().get("scope").is_none());
    assert!(
        claims_of(answer.body["access_token"].as_str().unwrap())
            .get("scope")
            .is_none()
    );
}

// --- a user's clients ----------------------------------------------------------------------------------

#[tokio::test]
async fn a_client_is_listed_and_revoked_by_its_user_or_an_admin_and_stops_at_once() {
    let h = harness!(|_| {}, None, CLIENTS);
    let (user, stranger) = (h.user(json!({})).await, h.user(json!({})).await);
    let id = keyed(&h, &user, "read").await;
    let issued = by_key(&h, &signed(STRANGER_JWKS, &claims(&h, &id), None))
        .await
        .ok()
        .clone();
    let access = Secret::new(issued["access_token"].as_str().unwrap().to_owned());
    let session = h.sign_in(&user).await;
    let token = session["access_token"].as_str().unwrap();
    let listed = h.as_user(token, "GET", "/clients", json!({})).await.ok().clone();
    assert_eq!(listed["clients"][0]["id"], json!(id));
    let admin_listed = h
        .admin("GET", &format!("/admin/users/{}/clients", user.id), json!({}))
        .await;
    assert_eq!(admin_listed.ok(), &listed);
    // Another user's client is no client of the caller's.
    let other = h.sign_in(&stranger).await;
    let other = other["access_token"].as_str().unwrap();
    h.as_user(other, "DELETE", &format!("/clients/{id}"), json!({}))
        .await
        .refused(404, "client_not_found");

    // Revoked by its user, without a fresh proof: at once, for a token and for a host that asks.
    let revoked = h.as_user(token, "DELETE", &format!("/clients/{id}"), json!({})).await;
    assert_eq!(revoked.status.as_u16(), 204);
    assert_eq!(h.last_to(&user.email).html.expose(), "clients removed");
    refused_token(
        &by_key(&h, &signed(STRANGER_JWKS, &claims(&h, &id), None)).await,
        "invalid_client",
    );
    let taken = method(&h).authenticate(h.service.core(), Some(&access)).await;
    assert_eq!(taken.unwrap_err().code, Some("client_revoked"));
    let listed = h.as_user(token, "GET", "/clients", json!({})).await;
    assert_eq!(listed.ok()["clients"], json!([]));
    h.as_user(token, "DELETE", &format!("/clients/{id}"), json!({}))
        .await
        .refused(404, "client_not_found");

    // An admin's: made with no fresh proof, revoked the same.
    let id = keyed(&h, &user, "").await;
    let path = format!("/admin/users/{}/clients/{id}", user.id);
    assert_eq!(h.admin("DELETE", &path, json!({})).await.status.as_u16(), 204);
    h.admin("DELETE", &path, json!({}))
        .await
        .refused(404, "client_not_found");
    h.admin("GET", &format!("/admin/users/{}/clients", Uuid::new_v4()), json!({}))
        .await
        .refused(404, "user_not_found");
    let said: Vec<String> = h
        .audited(&user.id)
        .await
        .into_iter()
        .filter(|said| said.starts_with("client_"))
        .collect();
    assert_eq!(
        said,
        [
            "client_added",
            "client_added",
            "client_revoke_refused:client_not_found",
            "client_revoke_refused:client_not_found",
            "client_revoked",
            "client_revoked",
            "client_token_issued",
            "client_token_refused:revoked",
        ]
    );
}

#[tokio::test]
async fn what_a_client_is_made_with_is_checked() {
    let h = harness!(|_| {}, None, CLIENTS);
    let user = h.user(json!({})).await;
    let path = format!("/admin/users/{}/clients", user.id);
    let key = public(STRANGER_JWKS);
    let private = serde_json::from_str::<Vec<Value>>(STRANGER_JWKS).unwrap().remove(0);
    let mut curve = key.clone();
    curve["crv"] = json!("P-384");
    let mut off_curve = key.clone();
    off_curve["y"] = key["x"].clone();
    for body in [
        json!({"name": "a", "jwk": private}),
        json!({"name": "a", "jwk": curve}),
        json!({"name": "a", "jwk": off_curve}),
        json!({"name": "a", "jwk": {"kty": "RSA", "n": "AQAB", "e": "AQAB"}}),
        json!({"name": "a", "jwk": key, "scope": "admin"}),
        json!({"name": "a", "issuer": "https://ci.example.test", "subject": "job"}),
        json!({"name": "a", "jwk": key, "issuer": "https://ci.example.test", "subject": "job"}),
        json!({"name": "a"}),
        json!({"name": "", "jwk": key}),
        json!({"name": "a", "jwk": key, "expires_at": "2001-01-01T00:00:00Z"}),
        json!({"name": "a", "jwk": key, "expires_at": "tomorrow"}),
    ] {
        let refused = h.admin("POST", &path, body).await;
        refused.refused(400, "invalid_request");
        // A private key sent by mistake is kept nowhere and said nowhere.
        assert!(!refused.text.contains(private["d"].as_str().unwrap()));
    }
    let said = h.db.audit_log().await.iter().map(Value::to_string).collect::<String>();
    assert!(!said.contains(private["d"].as_str().unwrap()));
    assert_eq!(h.admin("GET", &path, json!({})).await.ok()["clients"], json!([]));
}

#[tokio::test]
async fn the_token_endpoint_answers_as_oauth_says() {
    let h = harness!(|_| {}, None, CLIENTS);
    for (sent, code) in [
        ("", "invalid_request"),
        ("grant_type=password&username=a&password=b", "unsupported_grant_type"),
        ("grant_type=authorization_code&code=x", "unsupported_grant_type"),
        (
            "grant_type=client_credentials&grant_type=client_credentials",
            "invalid_request",
        ),
        ("grant_type=client_credentials", "invalid_client"),
        (
            "grant_type=client_credentials&client_assertion_type=x&client_assertion=y",
            "invalid_client",
        ),
    ] {
        refused_token(&token(&h, sent).await, code);
    }
    // A token too long is said to be, not to be missing.
    let long = format!(
        "client_assertion_type={JWT_BEARER}&client_assertion={}",
        "a".repeat(16_385)
    );
    let long = token(&h, &format!("grant_type=client_credentials&{long}")).await;
    assert!(refused_token(&long, "invalid_client").contains("too long"));
    let settings = h.call("GET", "/settings", json!({})).await;
    let terms = &settings.ok()["methods"]["clients"];
    assert_eq!(terms["scopes"], json!(["deploy", "read"]));
    assert_eq!(terms["grant_types"][0], "client_credentials");
}

/// Moves a time of a client's, or of its assertions, back by `seconds`: the tests share a database, so
/// rows are aged rather than the clock moved.
async fn back(h: &Harness, table: &str, column: &str, by: &str, id: &str, seconds: i64) {
    let postgres =
        format!("UPDATE {table} SET {column} = {column} - interval '{seconds} seconds' WHERE {by} = $1::uuid");
    let sqlite = format!(
        "UPDATE auth_{table} SET {column} = {column} - {seconds} * 1000000 WHERE {by} = unhex(replace($1, '-', ''))"
    );
    assert_eq!(h.db.execute(&postgres, &sqlite, &[id]).await, 1);
}

#[tokio::test]
async fn a_client_revoked_or_run_out_is_deleted_after_a_while_and_an_assertion_as_it_runs_out() {
    let h = harness!(|_| {}, None, CLIENTS);
    let user = h.user(json!({})).await;
    let revoked = keyed(&h, &user, "").await;
    h.admin(
        "DELETE",
        &format!("/admin/users/{}/clients/{revoked}", user.id),
        json!({}),
    )
    .await;
    let body = json!({"name": "soon", "jwk": public(STRANGER_JWKS), "expires_at": (h.clock.now() + Duration::seconds(30)).to_rfc3339()});
    let ran_out = h
        .admin("POST", &format!("/admin/users/{}/clients", user.id), body)
        .await
        .ok()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let kept = keyed(&h, &user, "").await;
    by_key(&h, &signed(STRANGER_JWKS, &claims(&h, &kept), None)).await.ok();
    let count = |table: &'static str, by: &'static str, id: String| {
        let db = h.db.clone();
        async move { db.count(table, by, &id).await }
    };
    h.service.delete_expired(Duration::hours(1)).await.unwrap();
    assert_eq!(count("clients", "user_id", user.id.clone()).await, 3);
    assert_eq!(count("client_assertions", "client_id", kept.clone()).await, 1);
    // Its assertion run out, it is forgotten; revoked or run out a day ago and more, a client goes.
    back(&h, "client_assertions", "expires_at", "client_id", &kept, 61).await;
    back(&h, "clients", "revoked_at", "id", &revoked, 86_400 + 60).await;
    back(&h, "clients", "expires_at", "id", &ran_out, 86_400 + 60).await;
    let deleted = h.service.delete_expired(Duration::hours(1)).await.unwrap();
    assert!(deleted.methods["clients"] >= 3, "{deleted:?}");
    assert_eq!(count("client_assertions", "client_id", kept.clone()).await, 0);
    for gone in [revoked, ran_out] {
        assert_eq!(count("clients", "id", gone).await, 0);
    }
    assert_eq!(count("clients", "id", kept).await, 1);
}

// --- a CI job's token ----------------------------------------------------------------------------------

/// What a CI job's token says, as its platform signs it: about the job, for this server, for ten minutes.
#[cfg(feature = "oidc")]
fn job(h: &Harness, subject: &str) -> Value {
    let now = h.clock.now().timestamp();
    json!({"iss": ci(), "sub": subject, "aud": ISSUER, "iat": now, "exp": now + 600, "jti": Uuid::new_v4()})
}

/// The token exchange, for a client, with a subject token.
#[cfg(feature = "oidc")]
async fn exchange(h: &Harness, client: &str, subject_token: &str, more: &[(&str, &str)]) -> Answer {
    let mut pairs = vec![
        ("grant_type", TOKEN_EXCHANGE),
        ("client_id", client),
        ("subject_token", subject_token),
        ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
    ];
    pairs.extend_from_slice(more);
    token(h, &form(&pairs)).await
}

/// A client of a CI job's, made by an admin: its id.
#[cfg(feature = "oidc")]
async fn of_job(h: &Harness, user: &User, subject: &str) -> String {
    let body = json!({"name": "CI", "scope": "deploy", "issuer": ci(), "subject": subject});
    let made = h
        .admin("POST", &format!("/admin/users/{}/clients", user.id), body)
        .await;
    let made = made.ok();
    assert_eq!((&made["issuer"], &made["subject"]), (&json!(ci()), &json!(subject)));
    made["id"].as_str().unwrap().to_owned()
}

/// An issuer the host trusts that is down: a tenant of the test's provider, this backend's own.
#[cfg(feature = "oidc")]
fn down() -> String {
    let backend = if BACKEND.is_postgres() { "postgres" } else { "sqlite" };
    format!("down-clients-{backend}")
}

#[cfg(feature = "oidc")]
#[tokio::test]
async fn exchanges_at_once_share_one_fetch_of_an_issuer_that_is_down() {
    use crate::common::provider::{issuer, server};
    let methods = Methods {
        others: |store| {
            let mut settings = settings();
            settings.issuers.push(issuer(&down()));
            vec![Arc::new(Clients::new(store.clone(), settings).unwrap())]
        },
        ..Methods::BOTH
    };
    let h = harness!(|_| {}, None, methods);
    // Signed by anyone, for a client nobody has: the issuer is asked for its keys all the same.
    let now = h.clock.now().timestamp();
    let said = json!({"iss": issuer(&down()), "sub": "a-job", "aud": ISSUER, "exp": now + 600});
    let (job_token, nobody) = (signed(STRANGER_JWKS, &said, None), Uuid::new_v4().to_string());
    let trade = || exchange(&h, &nobody, &job_token, &[]);
    let (a, b, c, d) = tokio::join!(trade(), trade(), trade(), trade());
    for answer in [&a, &b, &c, &d] {
        refused_token(answer, "invalid_request");
        assert_eq!(answer.text, a.text, "the same refusal, to the byte");
    }
    // Those that waited on the fetch that failed made none of their own; the next tries again.
    assert_eq!(server().hits(&down(), "discovery"), 1);
    trade().await;
    assert_eq!(server().hits(&down(), "discovery"), 2);
}

#[cfg(feature = "oidc")]
#[tokio::test]
async fn a_ci_job_s_token_is_traded_for_a_token_of_its_client() {
    let h = harness!(|_| {}, None, CLIENTS);
    let user = h.user(json!({})).await;
    let subject = "project_path:group/app:ref_type:branch:ref:main";
    let id = of_job(&h, &user, subject).await;
    let job_token = signed(JWKS, &job(&h, subject), Some("JWT"));
    // The same job's token, traded twice: it is not this server's to use up.
    for _ in 0..2 {
        let issued = exchange(&h, &id, &job_token, &[]).await;
        assert!(issued.not_stored());
        let issued = issued.ok();
        assert_eq!(
            issued["issued_token_type"],
            "urn:ietf:params:oauth:token-type:access_token"
        );
        assert_eq!(
            (&issued["token_type"], &issued["scope"]),
            (&json!("bearer"), &json!("deploy"))
        );
        assert!(issued.get("refresh_token").is_none());
        let claims = claims_of(issued["access_token"].as_str().unwrap());
        assert_eq!((&claims["sub"], &claims["client_id"]), (&json!(user.id), &json!(id)));
    }
    // Asked for this server's services, and for an access token, it is the same.
    let more = [
        ("audience", AUDIENCE),
        ("resource", AUDIENCE),
        ("requested_token_type", "urn:ietf:params:oauth:token-type:access_token"),
    ];
    exchange(&h, &id, &job_token, &more).await.ok();
    let audited = h.audit(&user.id).await;
    let issued = audited
        .iter()
        .find(|entry| entry["action"] == "client_token_issued")
        .unwrap();
    assert_eq!(
        (&issued["grant"], &issued["issuer"]),
        (&json!(TOKEN_EXCHANGE), &json!(ci()))
    );
}

#[cfg(feature = "oidc")]
#[tokio::test]
async fn every_refusal_of_a_ci_job_s_token_is_the_same() {
    let h = harness!(|_| {}, None, CLIENTS);
    let (user, banned) = (h.user(json!({})).await, h.user(json!({})).await);
    let subject = "project_path:group/app:ref_type:branch:ref:main";
    let id = of_job(&h, &user, subject).await;
    let revoked = of_job(&h, &user, subject).await;
    h.admin(
        "DELETE",
        &format!("/admin/users/{}/clients/{revoked}", user.id),
        json!({}),
    )
    .await;
    let of_banned = of_job(&h, &banned, subject).await;
    h.admin(
        "PATCH",
        &format!("/admin/users/{}", banned.id),
        json!({"banned": true, "ban_duration": "1h"}),
    )
    .await
    .ok();
    let keyed = keyed(&h, &user, "").await;

    let with = |change: &dyn Fn(&mut Value)| {
        let mut said = job(&h, subject);
        change(&mut said);
        signed(JWKS, &said, None)
    };
    let good = with(&|_| {});
    let now = h.clock.now().timestamp();
    let refused = [
        (
            id.clone(),
            with(&|said| said["sub"] = json!("project_path:group/app:ref_type:branch:ref:feature")),
            "wrong_subject",
        ),
        (
            id.clone(),
            with(&|said| said["aud"] = json!("https://another.example.test")),
            "wrong_audience",
        ),
        (id.clone(), with(&|said| said["exp"] = json!(now)), "expired_token"),
        (
            id.clone(),
            with(&|said| said["iss"] = json!("https://ci.example.test")),
            "unknown_issuer",
        ),
        (
            id.clone(),
            signed(STRANGER_JWKS, &job(&h, subject), None),
            "bad_signature",
        ),
        (revoked, good.clone(), "revoked"),
        (of_banned, good.clone(), "banned"),
        (keyed, good.clone(), "wrong_kind"),
        (Uuid::new_v4().to_string(), good.clone(), "no_client"),
    ];
    let first = exchange(&h, &refused[0].0, &refused[0].1, &[]).await;
    let refusal = refused_token(&first, "invalid_request").to_owned();
    for (client, subject_token, _) in &refused[1..] {
        let answer = exchange(&h, client, subject_token, &[]).await;
        assert_eq!(
            refused_token(&answer, "invalid_request"),
            refusal,
            "the same refusal, to the byte"
        );
    }
    // The tests share a database: the entries about these clients alone.
    let ours: Vec<&String> = refused.iter().map(|(client, _, _)| client).collect();
    let reasons = h.reasons(|entry| {
        entry["action"] == "client_token_refused" && ours.iter().any(|id| entry["client_id"] == json!(id))
    });
    let expected: Vec<&str> = refused.iter().map(|(_, _, why)| *why).collect();
    assert_eq!(reasons.await, expected);

    // What the request is, not whose: told apart, before the store is asked.
    let other = exchange(&h, &id, &good, &[("resource", "https://another.example.test")]).await;
    refused_token(&other, "invalid_target");
    let actor = exchange(&h, &id, &good, &[("actor_token", "x"), ("actor_token_type", "y")]).await;
    assert_ne!(refused_token(&actor, "invalid_request"), refusal);
    let pairs = [
        ("grant_type", TOKEN_EXCHANGE),
        ("client_id", id.as_str()),
        ("subject_token", good.as_str()),
    ];
    assert_ne!(
        refused_token(&token(&h, &form(&pairs)).await, "invalid_request"),
        refusal
    );
    exchange(&h, &id, &good, &[]).await.ok();
}

/// A key of the issuer's that is not of its algorithm's length is left out as its keys are read: a token
/// that names one names none. An Ed25519 key is of 32 octets (RFC 8032 section 5.1.5), an RSA one of 2048
/// bits or more (RFC 7518 section 3.3).
#[cfg(feature = "oidc")]
#[tokio::test]
async fn an_issuer_s_key_of_the_wrong_length_is_no_key() {
    use crate::common::provider::{ODD_KEYS, RSA_1024, RSA_2048, Rsa};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use jsonwebtoken::{Algorithm, Header};
    let h = harness!(|_| {}, None, CLIENTS);
    let user = h.user(json!({})).await;
    let subject = "project_path:group/app:ref_type:branch:ref:odd-keys";
    let id = of_job(&h, &user, subject).await;
    for (kid, _, _) in ODD_KEYS {
        let header = json!({"alg": "EdDSA", "kid": kid}).to_string();
        let said = URL_SAFE_NO_PAD.encode(job(&h, subject).to_string());
        let signature = URL_SAFE_NO_PAD.encode([0; 64]);
        let odd = format!("{}.{said}.{signature}", URL_SAFE_NO_PAD.encode(header));
        refused_token(&exchange(&h, &id, &odd, &[]).await, "invalid_request");
    }
    let by = |key: Rsa| {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(key.kid.to_owned());
        jsonwebtoken::encode(&header, &job(&h, subject), &key.signer()).unwrap()
    };
    refused_token(&exchange(&h, &id, &by(RSA_1024), &[]).await, "invalid_request");
    let reasons = h.reasons(|entry| entry["action"] == "client_token_refused" && entry["client_id"] == json!(id));
    assert_eq!(reasons.await, ["unknown_key"; ODD_KEYS.len() + 1]);
    exchange(&h, &id, &by(RSA_2048), &[]).await.ok();
}

// --- what none of it tells ------------------------------------------------------------------------------

/// The client every probe names: the address's user has it, in each situation that has a user.
const CLIENT: &str = "00000000-0000-4000-8000-0000000000c1";
/// The same, of a CI job's.
#[cfg(feature = "oidc")]
const JOB: &str = "00000000-0000-4000-8000-0000000000c2";

/// Clients' part of the harness: their routes, probed by whoever holds no token, the token endpoint's
/// with a proof for a client the address's user has in some situations and nobody has in the others,
/// never a good one.
struct ClientsPart;

#[async_trait]
impl Part for ClientsPart {
    fn method(&self, store: &Arc<Recording>, _: Arc<dyn Mailer>) -> Arc<dyn SignInMethod> {
        Arc::new(Clients::new(store.clone(), settings()).unwrap())
    }

    fn probes(&self, _: &str) -> Vec<Probe> {
        let now = Utc::now().timestamp();
        let claims = json!({"iss": CLIENT, "sub": CLIENT, "aud": ISSUER, "exp": now + 600, "jti": "once"});
        // Signed by another key than the client's.
        let assertion = signed(JWKS, &claims, None);
        let by_key = form(&[
            ("grant_type", "client_credentials"),
            ("client_assertion_type", JWT_BEARER),
            ("client_assertion", &assertion),
        ]);
        let user = "/admin/users/00000000-0000-4000-8000-000000000000";
        #[allow(unused_mut)]
        let mut probes = vec![
            Probe::form(Rule::Proof, "POST", "/clients/token", by_key),
            Probe::new(Rule::Bearer, "GET", "/clients", None),
            Probe::new(Rule::Bearer, "POST", "/clients", Some(json!({"name": "a"}))),
            Probe::new(Rule::Bearer, "DELETE", "/clients/{id}", None).at(format!("/clients/{CLIENT}")),
            Probe::new(Rule::Admin, "GET", "/admin/users/{id}/clients", None).at(format!("{user}/clients")),
            Probe::new(
                Rule::Admin,
                "POST",
                "/admin/users/{id}/clients",
                Some(json!({"name": "a"})),
            )
            .at(format!("{user}/clients")),
            Probe::new(Rule::Admin, "DELETE", "/admin/users/{id}/clients/{client}", None)
                .at(format!("{user}/clients/{CLIENT}")),
        ];
        // A job's token, signed by its issuer, about another job.
        #[cfg(feature = "oidc")]
        {
            let said = json!({"iss": ci(), "sub": "another-job", "aud": ISSUER, "exp": now + 600});
            let exchange = form(&[
                ("grant_type", TOKEN_EXCHANGE),
                ("client_id", JOB),
                ("subject_token", &signed(JWKS, &said, None)),
                ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
            ]);
            probes.push(Probe::form(Rule::Proof, "POST", "/clients/token", exchange));
        }
        probes
    }

    async fn prepare(&self, _: Situation, user: Option<&Account>, store: &TestStore) {
        let Some(user) = user else { return };
        let keyed = NewClient {
            id: CLIENT.parse().unwrap(),
            name: "deploys".to_owned(),
            scope: Vec::new(),
            credential: Credential::Key(public(STRANGER_JWKS)),
            expires_at: None,
        };
        let added = store.add_client(user.id, &keyed, 20, Utc::now(), entry("client_added"));
        let added = added.await;
        assert!(added.unwrap().client().is_some());
        #[cfg(feature = "oidc")]
        {
            let job = NewClient {
                id: JOB.parse().unwrap(),
                credential: Credential::Issued {
                    issuer: ci(),
                    subject: "the-job".to_owned(),
                },
                ..keyed
            };
            let added = store.add_client(user.id, &job, 20, Utc::now(), entry("client_added"));
            let added = added.await;
            assert!(added.unwrap().client().is_some());
        }
    }
}

/// Nobody learns from a client's routes whether an address has a user, or whether a client is anyone's.
#[tokio::test]
async fn no_route_of_clients_tells_who_has_an_account() {
    if let Some(Err(failures)) = check(BACKEND, &[&ClientsPart]).await {
        panic!("{failures}");
    }
}

/// The hook has its say over a client's token, but never over whose client it is, what it may do, or an
/// authentication that did not happen: a hook that changes one is refused, and nothing is used up.
#[tokio::test]
async fn the_hook_may_not_change_who_a_client_is_or_what_it_may_do() {
    let h = harness!(|_| {}, Some("public.hook_takes_over"), CLIENTS);
    for take in ["client_id", "scope", "act", "sid", "amr", "acr"] {
        let user = h.user(json!({"app_metadata": {"take": take}})).await;
        let id = keyed(&h, &user, "read").await;
        let assertion = signed(STRANGER_JWKS, &claims(&h, &id), None);
        by_key(&h, &assertion).await.refused(500, "server_error");
        assert_eq!(h.db.count("client_assertions", "client_id", &id).await, 0, "{take}");
    }
}
