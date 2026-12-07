//! The host's back ends are told of every session that ends, however it ended, in a logout token
//! (OpenID Connect Back-Channel Logout 1.0); one that is away is told later, and the audit log says
//! what nobody could be told. In a test binary of its own, so a database of its own: whoever tells,
//! tells of every session that ended in the database.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use crate::harness;

use crate::common::*;
use aeacus::core::logout::{EVENT, TRIES};
use aeacus::core::ports::Undelivered;
use serde_json::{Value, json};

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

const DAY: i64 = 86_400;
const HOUR: chrono::Duration = chrono::Duration::hours(1);
/// The least wait between two tries to tell of a session.
const WAIT: i64 = 60;

/// One test at a time: each tells of whatever ended.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A server that tells the test's receiver.
const TOLD: Methods = Methods {
    told: true,
    ..Methods::BOTH
};

/// Forgets what tests before left to tell of.
async fn start(h: &Harness) {
    h.service.delete_expired(HOUR).await.unwrap();
    h.received.tokens.lock().unwrap().clear();
    h.received.asked.store(0, Ordering::SeqCst);
}

fn sid(session: &Value) -> String {
    claims_of(session["access_token"].as_str().unwrap())["sid"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// The sessions the receiver was told of since it was last asked, each once.
fn told(h: &Harness) -> BTreeSet<String> {
    let tokens = std::mem::take(&mut *h.received.tokens.lock().unwrap());
    let sids: Vec<String> = tokens
        .iter()
        .map(|token| claims_of(token)["sid"].as_str().unwrap().to_owned())
        .collect();
    let once: BTreeSet<String> = sids.iter().cloned().collect();
    assert_eq!(once.len(), sids.len(), "a session was told of twice: {sids:?}");
    once
}

fn set<const N: usize>(sessions: [&Value; N]) -> BTreeSet<String> {
    sessions.into_iter().map(sid).collect()
}

async fn left_to_tell(h: &Harness, user: &User) -> i64 {
    h.db.count("ended_sessions", "user_id", &user.id).await
}

/// Section 2.4: what a logout token is, signed with the key the access tokens are, and never taken
/// for one.
#[tokio::test]
async fn a_logout_token_is_what_the_specification_says_and_no_access_token() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!(|_| {}, None, TOLD);
    start(&h).await;
    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let refresh = session["refresh_token"].as_str().unwrap();
    h.revoke(&format!("token={refresh}")).await;

    let tokens = h.received.tokens.lock().unwrap().clone();
    assert_eq!(tokens.len(), 1, "{tokens:?}");
    let header = jsonwebtoken::decode_header(&tokens[0]).unwrap();
    assert_eq!(header.typ.as_deref(), Some("logout+jwt"));
    assert_eq!(header.alg, jsonwebtoken::Algorithm::ES256);
    // Its signature holds by the key the server publishes, and its `iss` and `aud` are checked.
    let key = h.service.jwks()["keys"][0].clone();
    assert_eq!(key["kid"].as_str(), header.kid.as_deref());
    let key: jsonwebtoken::jwk::Jwk = serde_json::from_value(key).unwrap();
    let key = jsonwebtoken::DecodingKey::from_jwk(&key).unwrap();
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::ES256);
    validation.set_issuer(&[ISSUER]);
    // The host's application: the one client there is, the site unless named.
    validation.set_audience(&[SITE]);
    validation.validate_exp = false;
    let claims: Value = jsonwebtoken::decode(&tokens[0], &key, &validation).unwrap().claims;

    let names: Vec<&String> = claims.as_object().unwrap().keys().collect();
    assert_eq!(names, ["aud", "events", "exp", "iat", "iss", "jti", "sid", "sub"]);
    assert_eq!(claims["events"], json!({ EVENT: {} }));
    assert_eq!(EVENT, "http://schemas.openid.net/event/backchannel-logout");
    assert_eq!(
        (&claims["sub"], claims["sid"].as_str()),
        (&json!(user.id), Some(sid(&session).as_str()))
    );
    // Section 4: "preferably at most two minutes in the future".
    assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 120);
    assert!(claims["jti"].as_str().is_some_and(|jti| jti.len() == 36));
    // It holds nothing of the session's tokens.
    for secret in [refresh, session["access_token"].as_str().unwrap()] {
        assert!(!tokens[0].contains(secret) && !claims.to_string().contains(secret));
    }

    // A logout token is no access token: its type says so.
    h.as_user(&tokens[0], "PATCH", "/me", json!({}))
        .await
        .refused(401, "token_invalid");
    h.admin("GET", "/admin/users", Value::Null).await.ok();
    let as_admin = h.as_user(&tokens[0], "GET", "/admin/users", Value::Null).await;
    assert!(as_admin.status.is_client_error(), "{}", as_admin.text);
}

#[tokio::test]
async fn every_session_that_ends_is_told_of_however_it_ended() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!(|config| config.max_sessions = Some(3), None, TOLD);
    start(&h).await;
    let user = h.user(json!({})).await;
    let token = |session: &Value| session["access_token"].as_str().unwrap().to_owned();
    let (a, b, c) = (h.sign_in(&user).await, h.sign_in(&user).await, h.sign_in(&user).await);
    assert!(told(&h).is_empty(), "a live session was told of as ended");

    // Revoked by its own token.
    h.revoke(&format!("token={}", a["refresh_token"].as_str().unwrap()))
        .await;
    assert_eq!(told(&h), set([&a]));
    // The caller's others.
    h.prove_again(&token(&b), &user).await;
    let ended = h
        .as_user(&token(&b), "DELETE", "/session?scope=others", Value::Null)
        .await;
    assert_eq!(ended.status, 204);
    assert_eq!(told(&h), set([&c]));
    // Given way to a sign-in past the limit: the one used longest ago.
    h.advance(60);
    let (d, e) = (h.sign_in(&user).await, h.sign_in(&user).await);
    h.advance(60);
    let d = h.refresh(&d["refresh_token"]).await.ok().clone();
    let e = h.refresh(&e["refresh_token"]).await.ok().clone();
    let f = h.sign_in(&user).await;
    assert_eq!(told(&h), set([&b]));
    // A refresh token used twice.
    let first = d["refresh_token"].clone();
    let d = h.refresh(&first).await.ok().clone();
    h.refresh(&d["refresh_token"]).await.ok();
    h.advance(11);
    h.refresh(&first).await.refused(401, "refresh_token_reused");
    assert_eq!(told(&h), set([&d]));
    // Unrenewed for longer than it may be, at its renewal; and at a run, with nobody trying it.
    h.advance(7 * DAY + 1);
    h.refresh(&e["refresh_token"]).await.refused(401, "session_ended");
    assert_eq!(told(&h), set([&e]));
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(told(&h), set([&f]));

    // By an admin: one user's, a ban's, a deletion's; and each of everyone's.
    let path = format!("/admin/users/{}", user.id);
    let (g, i) = (h.sign_in(&user).await, h.sign_in(&user).await);
    h.admin("DELETE", &format!("{path}/sessions"), Value::Null).await.ok();
    assert_eq!(told(&h), set([&g, &i]));
    let j = h.sign_in(&user).await;
    h.admin("PATCH", &path, json!({"banned": true, "ban_duration": "1h"}))
        .await
        .ok();
    assert_eq!(told(&h), set([&j]));
    h.admin("PATCH", &path, json!({"banned": false})).await.ok();
    let k = h.sign_in(&user).await;
    assert_eq!(h.admin("DELETE", &path, Value::Null).await.status, 204);
    assert_eq!(told(&h), set([&k]));
    let (other, third) = (h.user(json!({})).await, h.user(json!({})).await);
    let (l, m) = (h.sign_in(&other).await, h.sign_in(&third).await);
    h.admin("DELETE", "/admin/sessions", Value::Null).await.ok();
    assert_eq!(told(&h), set([&l, &m]));
    // One of its own, by its id, after a fresh proof.
    let (here, there) = (h.sign_in(&other).await, h.sign_in(&other).await);
    h.as_user(&token(&here), "POST", "/email-code", json!({"email": other.email}))
        .await
        .ok();
    let again = json!({"email": other.email, "code": h.code_to(&other.email)});
    h.as_user(&token(&here), "POST", "/email-code/verify", again).await.ok();
    let ended = format!("/session/{}", sid(&there));
    assert_eq!(
        h.as_user(&token(&here), "DELETE", &ended, Value::Null).await.status,
        204
    );
    assert_eq!(told(&h), set([&there]));
    // Told of, a session is forgotten: nothing is kept of it.
    assert_eq!((left_to_tell(&h, &other).await, left_to_tell(&h, &third).await), (0, 0));
}

/// Section 2.5: a request is sent again only when its failure may pass, and then after a wait.
#[tokio::test]
async fn a_receiver_that_is_away_is_told_later_and_one_that_refuses_is_not() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!(|_| {}, None, TOLD);
    start(&h).await;
    let user = h.user(json!({})).await;
    let revoke = |session: Value| {
        let h = &h;
        async move {
            let form = format!("token={}", session["refresh_token"].as_str().unwrap());
            h.revoke(&form).await;
        }
    };
    let asked = || h.received.asked.swap(0, Ordering::SeqCst);
    let answers = |answer: Option<Undelivered>| *h.received.answers.lock().unwrap() = answer;
    let away = || Some(Undelivered::Later("away".to_owned()));

    // Away: the session is kept to tell of, and not tried again within the minute, whatever else
    // ends meanwhile.
    answers(away());
    let (first, second) = (h.sign_in(&user).await, h.sign_in(&user).await);
    revoke(first.clone()).await;
    assert_eq!((asked(), left_to_tell(&h, &user).await), (1, 1));
    h.advance(WAIT);
    revoke(second.clone()).await;
    assert_eq!((asked(), left_to_tell(&h, &user).await), (1, 2));
    // After it, at the host's next run: a receiver found away is asked once in a run, not once for
    // each session.
    h.advance(1);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!((asked(), left_to_tell(&h, &user).await), (1, 2));
    // Back, it is told of both, and they are forgotten.
    answers(None);
    h.advance(WAIT + 1);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(told(&h), set([&first, &second]));
    assert_eq!((asked(), left_to_tell(&h, &user).await), (2, 0));

    // Away for good: given up after the tries allowed, and the audit log says which session nobody
    // was told of.
    answers(away());
    let third = h.sign_in(&user).await;
    revoke(third.clone()).await;
    for _ in 1..TRIES {
        assert_eq!(left_to_tell(&h, &user).await, 1);
        h.advance(WAIT + 1);
        h.service.delete_expired(HOUR).await.unwrap();
    }
    assert_eq!((asked(), left_to_tell(&h, &user).await), (TRIES as usize, 0));
    let entries = h.audit(&user.id).await;
    let entry = entries
        .iter()
        .rfind(|entry| entry["action"] == "logout_not_told")
        .unwrap();
    assert_eq!(
        (&entry["reason"], entry["session_id"].as_str()),
        (&json!("unreachable"), Some(sid(&third).as_str()))
    );

    // Refused: not sent again, and said with the receiver's name.
    answers(Some(Undelivered::Refused("no".to_owned())));
    let fourth = h.sign_in(&user).await;
    revoke(fourth.clone()).await;
    assert_eq!((asked(), left_to_tell(&h, &user).await), (1, 0));
    h.advance(WAIT + 1);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(asked(), 0);
    let entries = h.audit(&user.id).await;
    let entry = entries
        .iter()
        .rfind(|entry| entry["action"] == "logout_not_told")
        .unwrap();
    assert_eq!(
        (&entry["reason"], &entry["receiver"], entry["session_id"].as_str()),
        (
            &json!("refused"),
            &json!("the-test-s-back-end"),
            Some(sid(&fourth).as_str())
        )
    );
    assert!(told(&h).is_empty());
}

#[tokio::test]
async fn with_no_receiver_what_ended_is_forgotten_at_the_next_run() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!();
    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    h.revoke(&format!("token={}", session["refresh_token"].as_str().unwrap()))
        .await;
    assert_eq!(left_to_tell(&h, &user).await, 1);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(left_to_tell(&h, &user).await, 0);
}

/// Section 2.5: "an HTTP POST to the RP's back-channel logout URI", the body a form with
/// `logout_token`; section 2.8: 200 or 204 for a logout that succeeded, 400 for one that did not.
#[cfg(all(feature = "logout", feature = "oidc"))]
#[tokio::test]
async fn a_back_end_over_https_is_sent_the_token_as_a_form_and_its_answer_is_read() {
    use aeacus::Secret;
    use aeacus::core::ports::LogoutReceiver;
    use aeacus::logout::HttpLogoutReceiver;

    let server = provider::server();
    let receiver = |answer: &str| {
        let uri = format!("{}/logout/{answer}", server.base);
        HttpLogoutReceiver::new(&uri, Some(&server.roots)).unwrap()
    };
    // The backend's name in it: both copies of this test send to the one server.
    let sent = format!("eyJ.a-token_of.{BACKEND:?}");
    let token = Secret::new(sent.clone());
    assert_eq!(receiver("200").ended(&token).await, Ok(()));
    assert_eq!(receiver("204").ended(&token).await, Ok(()));
    let refused = receiver("400").ended(&token).await;
    assert_eq!(refused, Err(Undelivered::Refused("answered 400".to_owned())));
    // Any other answer may pass, a redirect too: it is not followed.
    for status in ["500", "503", "302", "404"] {
        let later = receiver(status).ended(&token).await;
        assert_eq!(later, Err(Undelivered::Later(format!("answered {status}"))));
    }
    let mut got = server.logouts.lock().unwrap().clone();
    got.retain(|(_, _, body)| body.ends_with(&sent));
    assert_eq!(got.len(), 7);
    for (_, content_type, body) in got {
        assert_eq!(content_type, "application/x-www-form-urlencoded");
        assert_eq!(body, format!("logout_token={sent}"));
    }
    // Nobody listening: later. Its name is its URL.
    let nobody = HttpLogoutReceiver::new("https://127.0.0.1:1/logout", Some(&server.roots)).unwrap();
    assert!(matches!(nobody.ended(&token).await, Err(Undelivered::Later(_))));
    assert_eq!(nobody.name(), "https://127.0.0.1:1/logout");
    // Only HTTPS, and no fragment (section 2.2).
    for uri in ["http://back.example/logout", "https://back.example/logout#x", "back"] {
        assert!(HttpLogoutReceiver::new(uri, None).is_err(), "{uri}");
    }
}
