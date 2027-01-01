//! Proving oneself again by e-mail, signed in: the code or the link is sent at once, outside the
//! address's interval, so a user who has just signed up adds a way in at once; it is taken only with
//! the session that asked, so strangers' tries reach nothing; its codes' tries are counted for the
//! user, across codes; the hour's allowance refuses the caller with a 429 and a wait, and strangers in
//! silence, as before.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::harness;

use crate::common::totp::{code_at, totp, unbase32};
use crate::common::*;
use aeacus::core::ports::Clock;
use serde_json::{Value, json};
use uuid::Uuid;

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

/// Both ways by e-mail, sign-up on, and a second step to turn on: a way in to add.
const OFFERED: Methods = Methods {
    second: |store| Some(totp(store.clone(), false)),
    ..Methods::BOTH
};

macro_rules! open {
    () => {
        open!(1000)
    };
    ($per_hour:expr) => {
        harness!(
            |config| {
                config.sign_up = SignUp::Public;
                config.emails_per_hour = $per_hour;
            },
            None,
            OFFERED
        )
    };
}

fn new_address() -> String {
    format!("again-{}@example.test", Uuid::new_v4().simple())
}

/// An address signed up by code and signed in: the user, and its session.
async fn signed_up(h: &Harness) -> (User, Value) {
    let email = new_address();
    assert_eq!(h.ask_code(&email).await.ok(), &code_terms());
    let session = h.verify_code(&email, &h.code_to(&email)).await.ok().clone();
    let id = session["user"]["id"].as_str().unwrap().to_owned();
    (User { id, email }, session)
}

fn token(session: &Value) -> String {
    session["access_token"].as_str().unwrap().to_owned()
}

async fn verify_again(h: &Harness, token: &str, email: &str, code: &str) -> Answer {
    h.as_user(token, "POST", "/email-code/verify", h.typed(email, code))
        .await
}

/// The second step turned on: a way in added, which needs a fresh proof.
async fn turn_on(h: &Harness, token: &str) -> Answer {
    let enrolled = h.as_user(token, "POST", "/totp/enroll", json!({})).await;
    if enrolled.status != 200 {
        return enrolled;
    }
    let secret = unbase32(enrolled.ok()["secret"].as_str().unwrap());
    let code = code_at(&secret, h.clock.now().as_second());
    h.as_user(token, "POST", "/totp/verify", json!({"code": code})).await
}

/// A wrong code: anything but the one sent.
fn wrong(code: &str) -> String {
    if code == "000000" { "000001" } else { "000000" }.to_owned()
}

async fn email_sent_at(h: &Harness, user: &User) -> Option<i64> {
    let sent = h.db.the_cell("users", "email_sent_at", "id", &user.id).await;
    sent.as_i64().map(|micros| micros / 1_000_000)
}

#[tokio::test]
async fn a_user_just_signed_up_proves_itself_again_by_code_and_adds_a_way_in_at_once() {
    let h = open!();
    let (user, session) = signed_up(&h).await;
    let token = token(&session);
    let stamped = email_sent_at(&h, &user).await;
    // The same second: the sign-up's e-mail is no reason to wait.
    turn_on(&h, &token)
        .await
        .refused(401, "insufficient_user_authentication");
    assert_eq!(h.ask_code_again(&token, &user.email).await.ok(), &code_terms());
    assert_eq!(h.emails_to(&user.email), 2);
    let proved = verify_again(&h, &token, &user.email, &h.code_to(&user.email)).await;
    assert_eq!(proved.ok(), &json!({"auth_time": h.clock.now().as_second()}));
    let on = turn_on(&h, &token).await;
    assert_eq!(on.ok()["recovery_codes"].as_array().unwrap().len(), 10);
    // The address's interval was neither claimed nor moved.
    assert_eq!(email_sent_at(&h, &user).await, stamped);
    let asked: Vec<Value> = h.audit(&user.id).await;
    let again: Vec<&Value> = asked
        .iter()
        .filter(|entry| entry["action"] == "sign_in_requested" && entry["again"] == true)
        .collect();
    assert_eq!(again.len(), 1);
    assert_eq!(again[0]["method"], "email_code");
}

#[tokio::test]
async fn a_user_just_signed_up_proves_itself_again_by_link_and_adds_a_way_in_at_once() {
    let h = open!();
    let email = new_address();
    let (verifier, challenge) = pkce();
    assert_eq!(h.ask_link(&email, &challenge).await.ok(), &link_terms());
    let (_, query, _) = h.open(&h.link_to(&email)).await.landing();
    let session = h.exchange(&query["code"], &verifier).await.ok().clone();
    let token = token(&session);

    let (verifier, challenge) = pkce();
    let body =
        json!({"email": email, "code_challenge": challenge, "code_challenge_method": "S256", "redirect_to": LANDING});
    assert_eq!(h.as_user(&token, "POST", "/magic-link", body).await.ok(), &link_terms());
    assert_eq!(h.emails_to(&email), 2);
    let (_, query, _) = h.open(&h.link_to(&email)).await.landing();
    let traded = json!({"code": query["code"], "code_verifier": verifier});
    let proved = h.as_user(&token, "POST", "/magic-link/session", traded).await;
    assert_eq!(proved.ok(), &json!({"auth_time": h.clock.now().as_second()}));
    turn_on(&h, &token).await.ok();
}

#[tokio::test]
async fn a_bearer_that_is_no_good_is_no_bearer_and_the_interval_holds_in_silence() {
    let h = open!();
    let (user, session) = signed_up(&h).await;
    let (other, theirs) = signed_up(&h).await;
    let expired_later = token(&session);
    // Garbage, a token of another user (its address not this one), and a session ended: each is the
    // anonymous request, answered the same, held by the address's interval, and nothing sent.
    let ended = h.sign_in(&user).await;
    h.revoke(&format!("token={}", ended["refresh_token"].as_str().unwrap()))
        .await;
    // An e-mail not used yet: the interval runs.
    h.ask_code(&user.email).await.ok();
    for bearer in ["not-a-token".to_owned(), token(&theirs), token(&ended)] {
        assert_eq!(h.ask_code_again(&bearer, &user.email).await.ok(), &code_terms());
        let link = json!({"email": user.email, "code_challenge": pkce().1, "code_challenge_method": "S256"});
        assert_eq!(
            h.as_user(&bearer, "POST", "/magic-link", link).await.ok(),
            &link_terms()
        );
    }
    assert_eq!(h.emails_to(&user.email), 2);
    let too_soon = h
        .audited(&user.id)
        .await
        .into_iter()
        .filter(|said| said == "sign_in_request_refused:too_soon")
        .count();
    assert_eq!(too_soon, 6);
    assert_eq!(h.emails_to(&other.email), 1);

    // Expired: the access token's lifetime passes, an e-mail is asked anonymously, then with the token.
    h.advance(3601);
    h.ask_code(&user.email).await.ok();
    assert_eq!(h.emails_to(&user.email), 3);
    assert_eq!(h.ask_code_again(&expired_later, &user.email).await.ok(), &code_terms());
    assert_eq!(h.emails_to(&user.email), 3);
}

#[tokio::test]
async fn the_anonymous_interval_still_holds_right_after_an_e_mail_to_prove_oneself_again() {
    let h = open!();
    let (user, session) = signed_up(&h).await;
    // One not used yet: the sign-up's own ended its interval.
    h.ask_code(&user.email).await.ok();
    let stamped = email_sent_at(&h, &user).await;
    h.ask_code_again(&token(&session), &user.email).await.ok();
    assert_eq!(h.emails_to(&user.email), 3);
    h.advance(30);
    assert_eq!(h.ask_code(&user.email).await.ok(), &code_terms());
    assert_eq!(h.emails_to(&user.email), 3);
    assert_eq!(email_sent_at(&h, &user).await, stamped);
    assert!(
        h.audited(&user.id)
            .await
            .contains(&"sign_in_request_refused:too_soon".to_owned())
    );
    // Once the interval from the anonymous e-mail is out, one goes as before.
    h.advance(31);
    h.ask_code(&user.email).await.ok();
    assert_eq!(h.emails_to(&user.email), 4);
}

#[tokio::test]
async fn an_e_mail_that_signed_its_user_in_holds_back_no_other() {
    let h = open!();
    let (user, session) = signed_up(&h).await;
    // Signed out at once, and back by either method within the same second.
    h.revoke(&format!("token={}", session["refresh_token"].as_str().unwrap()))
        .await;
    h.ask_code(&user.email).await.ok();
    assert_eq!(h.emails_to(&user.email), 2);
    h.verify_code(&user.email, &h.code_to(&user.email)).await.ok();
    let (verifier, challenge) = pkce();
    h.ask_link(&user.email, &challenge).await.ok();
    assert_eq!(h.emails_to(&user.email), 3);
    // A link only opened still holds the next; traded, it no longer does.
    let (_, query, _) = h.open(&h.link_to(&user.email)).await.landing();
    h.ask_code(&user.email).await.ok();
    assert_eq!(h.emails_to(&user.email), 3);
    h.exchange(&query["code"], &verifier).await.ok();
    h.ask_code(&user.email).await.ok();
    assert_eq!(h.emails_to(&user.email), 4);
}

#[tokio::test]
async fn tries_at_codes_to_prove_oneself_again_are_the_user_s_across_codes_until_a_quiet_spell() {
    let h = open!();
    let (user, session) = signed_up(&h).await;
    let token = token(&session);
    // Three wrong tries at one code, two at the next: five, the user's all.
    h.ask_code_again(&token, &user.email).await.ok();
    let first = h.code_to(&user.email);
    for _ in 0..3 {
        verify_again(&h, &token, &user.email, &wrong(&first))
            .await
            .refused(401, "code_invalid");
    }
    h.ask_code_again(&token, &user.email).await.ok();
    let second = h.code_to(&user.email);
    for _ in 0..2 {
        verify_again(&h, &token, &user.email, &wrong(&second))
            .await
            .refused(401, "code_invalid");
    }
    // A new code is no way round them: the right one is refused, the same to the byte, until no try was
    // made for the quiet spell (five minutes). Without the token the code is not reached at all.
    h.ask_code_again(&token, &user.email).await.ok();
    let third = h.code_to(&user.email);
    let refused = verify_again(&h, &token, &user.email, &third).await;
    let wrong_one = verify_again(&h, &token, &user.email, &wrong(&third)).await;
    assert_eq!(refused.text, wrong_one.text);
    refused.refused(401, "code_invalid");
    let anonymous = h.verify_code(&user.email, &third).await;
    assert_eq!(anonymous.text, wrong_one.text);
    h.advance(299);
    h.ask_code_again(&token, &user.email).await.ok();
    let fourth = h.code_to(&user.email);
    verify_again(&h, &token, &user.email, &fourth)
        .await
        .refused(401, "code_invalid");
    h.advance(301);
    h.ask_code_again(&token, &user.email).await.ok();
    let fifth = h.code_to(&user.email);
    let proved = verify_again(&h, &token, &user.email, &fifth).await;
    assert_eq!(proved.ok(), &json!({"auth_time": h.clock.now().as_second()}));
    let spent = h
        .audited(&user.id)
        .await
        .into_iter()
        .filter(|said| said.ends_with(":too_many_attempts_again"))
        .count();
    // The right third code, a wrong one, and the fourth; the third without the token reached nothing.
    assert_eq!(spent, 3);
    let other = h.audited(&user.id).await;
    assert!(other.contains(&"sign_in_refused:other_session".to_owned()));
    // The right code started the count over.
    let tries = h.db.count("email_code_tries", "user_id", &user.id).await;
    assert_eq!(tries, 0);
}

#[tokio::test]
async fn the_hour_s_allowance_refuses_the_caller_with_a_wait_and_strangers_in_silence() {
    let h = open!(2);
    let (user, session) = signed_up(&h).await;
    let token = token(&session);
    h.advance(10);
    h.ask_code_again(&token, &user.email).await.ok();
    // Spent: RFC 6585 section 4's 429, with how long until the oldest e-mail leaves the hour (RFC 9110
    // section 10.2.3's delay-seconds).
    let refused = h.ask_code_again(&token, &user.email).await;
    assert_eq!(
        refused.refused(429, "too_many_emails"),
        "Too many e-mails were sent: try later"
    );
    assert_eq!(refused.body["title"], "Too Many Requests");
    assert_eq!(refused.headers["retry-after"], "3590");
    let link = json!({"email": user.email, "code_challenge": pkce().1, "code_challenge_method": "S256"});
    let refused = h.as_user(&token, "POST", "/magic-link", link.clone()).await;
    refused.refused(429, "too_many_emails");
    assert_eq!(refused.headers["retry-after"], "3590");
    assert_eq!(h.emails_to(&user.email), 2);
    assert!(
        h.audited(&user.id)
            .await
            .contains(&"sign_in_request_refused:hourly_limit".to_owned())
    );

    // Anonymous, past the interval: the same answer as ever, and nothing sent.
    h.advance(61);
    assert_eq!(h.ask_code(&user.email).await.ok(), &code_terms());
    assert_eq!(h.call("POST", "/magic-link", link).await.ok(), &link_terms());
    assert_eq!(h.emails_to(&user.email), 2);
    let stranger = new_address();
    assert_eq!(h.ask_code(&stranger).await.ok(), &code_terms());
    assert_eq!(h.emails_to(&stranger), 0);
}

/// The user's tries at codes to prove itself again, as the store holds them.
async fn again_tries(h: &Harness, user: &User) -> Option<i64> {
    let tries = h.db.cells("email_code_tries", "attempts", "user_id", &user.id).await;
    tries.first().and_then(serde_json::Value::as_i64)
}

/// How many of the user's refusals say the proof waits for another session.
async fn other_session(h: &Harness, user: &User) -> usize {
    let said = h.audited(&user.id).await;
    said.iter().filter(|said| said.ends_with(":other_session")).count()
}

#[tokio::test]
async fn strangers_tries_while_a_code_to_prove_oneself_again_waits_reach_nothing_and_lock_nobody_out() {
    let h = open!();
    let (user, session) = signed_up(&h).await;
    let (nobody_waiting, _) = signed_up(&h).await;
    let mine = token(&session);
    h.ask_code_again(&mine, &user.email).await.ok();
    let code = h.code_to(&user.email);
    // Far past the user's tries, anonymously, by someone who has its request even: each refused as at a
    // request whose code was used, or that never was, to the byte, and none counted.
    let no_code = h.verify_code(&nobody_waiting.email, &code).await;
    no_code.refused(401, "code_invalid");
    assert_eq!(h.verify_code(&new_address(), &code).await.text, no_code.text);
    for _ in 0..12 {
        assert_eq!(h.verify_code(&user.email, &wrong(&code)).await.text, no_code.text);
    }
    assert_eq!(again_tries(&h, &user).await, None);
    assert_eq!(other_session(&h, &user).await, 12);
    let proved = verify_again(&h, &mine, &user.email, &code).await;
    assert_eq!(proved.ok(), &json!({"auth_time": h.clock.now().as_second()}));
}

#[tokio::test]
async fn a_code_to_prove_oneself_again_is_taken_only_with_the_session_that_asked() {
    let h = open!();
    let (user, session) = signed_up(&h).await;
    let (_, theirs) = signed_up(&h).await;
    let mine = token(&session);
    let another = token(&h.sign_in(&user).await);
    h.ask_code_again(&mine, &user.email).await.ok();
    let code = h.code_to(&user.email);
    let wrong_one = verify_again(&h, &mine, &user.email, &wrong(&code)).await;
    wrong_one.refused(401, "code_invalid");
    // The right code without a token, with garbage, with another session of the user's, and with
    // another user's: each the refusal of a wrong code, to the byte.
    assert_eq!(h.verify_code(&user.email, &code).await.text, wrong_one.text);
    for bearer in ["not-a-token".to_owned(), another, token(&theirs)] {
        assert_eq!(verify_again(&h, &bearer, &user.email, &code).await.text, wrong_one.text);
    }
    assert_eq!(other_session(&h, &user).await, 4);
    // Only the wrong try with the session that asked counted for the user.
    assert_eq!(again_tries(&h, &user).await, Some(1));

    // A code to sign in with, asked for elsewhere, takes the waiting one away no more, and tries at it
    // count for it alone.
    h.advance(61);
    let elsewhere = h.call("POST", "/email-code", json!({"email": user.email})).await;
    let request = &elsewhere.ok()["request"];
    let tried = json!({"request": request, "code": wrong(&h.code_to(&user.email))});
    h.call("POST", "/email-code/verify", tried)
        .await
        .refused(401, "code_invalid");
    assert_eq!(again_tries(&h, &user).await, Some(1));
    let proved = verify_again(&h, &mine, &user.email, &code).await;
    assert_eq!(proved.ok(), &json!({"auth_time": h.clock.now().as_second()}));
    turn_on(&h, &mine).await.ok();
}

#[tokio::test]
async fn a_link_to_prove_oneself_again_is_traded_only_with_the_session_that_asked() {
    let h = open!();
    let (user, session) = signed_up(&h).await;
    let mine = token(&session);
    let another = token(&h.sign_in(&user).await);
    let (verifier, challenge) = pkce();
    let body = json!({"email": user.email, "code_challenge": challenge, "code_challenge_method": "S256"});
    h.as_user(&mine, "POST", "/magic-link", body).await.ok();
    // Opened in a browser, which has no token: the code is given, as for any link.
    let (_, query, _) = h.open(&h.link_to(&user.email)).await.landing();
    let traded = json!({"code": query["code"], "code_verifier": verifier});
    let unknown = h.exchange(&"0".repeat(64), &verifier).await;
    unknown.refused(400, "invalid_grant");
    // Traded without the session that asked: refused as an unknown code, and not used up.
    let anonymous = h.call("POST", "/magic-link/session", traded.clone()).await;
    assert_eq!(anonymous.text, unknown.text);
    for bearer in ["not-a-token".to_owned(), another] {
        let refused = h.as_user(&bearer, "POST", "/magic-link/session", traded.clone()).await;
        assert_eq!(refused.text, unknown.text);
    }
    assert_eq!(other_session(&h, &user).await, 3);
    let proved = h.as_user(&mine, "POST", "/magic-link/session", traded).await;
    assert_eq!(proved.ok(), &json!({"auth_time": h.clock.now().as_second()}));
}

/// A store that fails as it is asked whose session a bearer is has not said that it is nobody's: a right
/// code or link is not refused as wrong, nor a request to prove oneself again answered as a stranger's.
#[tokio::test]
async fn a_caller_that_could_not_be_looked_up_is_not_taken_for_a_stranger() {
    let h = open!();
    let (user, session) = signed_up(&h).await;
    let mine = token(&session);
    let sid = claims_of(&mine)["sid"].as_str().unwrap().to_owned();
    h.ask_code_again(&mine, &user.email).await.ok();
    let code = h.code_to(&user.email);
    let (verifier, challenge) = pkce();
    let link = json!({"email": user.email, "code_challenge": challenge, "code_challenge_method": "S256"});
    h.as_user(&mine, "POST", "/magic-link", link.clone()).await.ok();
    let (_, query, _) = h.open(&h.link_to(&user.email)).await.landing();
    let traded = json!({"code": query["code"], "code_verifier": verifier});
    let sent = h.emails_to(&user.email);

    // The session's row can't be read.
    let steps = h.db.the_cell("sessions", "amr", "id", &sid).await;
    let set = async |steps: &str| {
        let postgres = "UPDATE auth.sessions SET amr = $1::jsonb WHERE id = $2::uuid";
        let sqlite = "UPDATE auth_sessions SET amr = $1 WHERE id = unhex(replace($2, '-', ''))";
        assert_eq!(h.db.execute(postgres, sqlite, &[steps, &sid]).await, 1);
    };
    set("\"no steps\"").await;
    for (path, body) in [
        ("/email-code/verify", h.typed(&user.email, &code)),
        ("/magic-link/session", traded.clone()),
        ("/email-code", json!({"email": user.email})),
        ("/magic-link", link),
    ] {
        let failed = h.as_user(&mine, "POST", path, body).await;
        failed.refused(500, "server_error");
    }
    assert_eq!(h.emails_to(&user.email), sent);
    assert_eq!(other_session(&h, &user).await, 0);

    // Neither proof was used up by it.
    let steps = steps.as_str().map_or_else(|| steps.to_string(), str::to_owned);
    set(&steps).await;
    let proved = json!({"auth_time": h.clock.now().as_second()});
    assert_eq!(verify_again(&h, &mine, &user.email, &code).await.ok(), &proved);
    let by_link = h.as_user(&mine, "POST", "/magic-link/session", traded).await;
    assert_eq!(by_link.ok(), &proved);
}

/// OWASP ASVS 5.0, 7.5.2: "users are able to view and (having authenticated again with at least one
/// factor) terminate any or all currently active sessions".
#[tokio::test]
async fn a_user_sees_its_sessions_and_ends_any_one_after_proving_itself_again() {
    let h = open!();
    let (user, here) = signed_up(&h).await;
    let (_, theirs) = signed_up(&h).await;
    h.advance(60);
    let second = h.sign_in(&user).await;
    h.advance(60);
    let third = h.sign_in(&user).await;
    let third = h.refresh(&third["refresh_token"]).await.ok().clone();
    let sid = |session: &Value| claims_of(&token(session))["sid"].clone();

    // Its own, the newest made first, as their tokens say them; never another user's.
    let listed = h.as_user(&token(&here), "GET", "/session", Value::Null).await;
    let listed = listed.ok()["sessions"].as_array().unwrap().clone();
    let ids: Vec<&Value> = listed.iter().map(|session| &session["id"]).collect();
    assert_eq!(ids, [&sid(&third), &sid(&second), &sid(&here)]);
    let current: Vec<&Value> = listed.iter().map(|session| &session["current"]).collect();
    assert_eq!(current, [false, false, true]);
    let claims = claims_of(&token(&third));
    assert_eq!(
        (&listed[0]["amr"], &listed[0]["auth_time"]),
        (&claims["amr"], &claims["auth_time"])
    );
    assert!(listed[0]["created_at"].is_string() && listed[0]["refreshed_at"].is_string());
    assert!(listed[2]["refreshed_at"].is_null(), "{listed:?}");
    // Nothing of a session but these: no token, no hash.
    let keys: Vec<&String> = listed[0].as_object().unwrap().keys().collect();
    assert_eq!(
        keys,
        ["amr", "auth_time", "created_at", "current", "id", "refreshed_at"]
    );
    let seen = h.as_user(&token(&theirs), "GET", "/session", Value::Null).await;
    assert_eq!(seen.ok()["sessions"].as_array().unwrap().len(), 1);

    // To end one, the caller proves itself again first (RFC 9470 section 3 says how it is refused).
    let ending = |from: &Value, id: &Value| {
        let (from, path) = (token(from), format!("/session/{}", id.as_str().unwrap()));
        let h = &h;
        async move { h.as_user(&from, "DELETE", &path, Value::Null).await }
    };
    let stale = ending(&here, &sid(&second)).await;
    stale.refused(401, "insufficient_user_authentication");
    let challenge = stale.headers["www-authenticate"].to_str().unwrap();
    assert!(challenge.contains(r#"max_age="300""#), "{challenge}");
    h.as_user(&token(&second), "PATCH", "/me", json!({})).await.ok();
    h.ask_code_again(&token(&here), &user.email).await.ok();
    verify_again(&h, &token(&here), &user.email, &h.code_to(&user.email))
        .await
        .ok();

    // Another user's session is no session at all, and stays.
    ending(&here, &sid(&theirs)).await.refused(404, "session_not_found");
    ending(&here, &json!("not-an-id"))
        .await
        .refused(404, "session_not_found");
    h.as_user(&token(&theirs), "PATCH", "/me", json!({})).await.ok();

    // Any one of its own: ended with its refresh tokens, the others left.
    assert_eq!(ending(&here, &sid(&second)).await.status, 204);
    h.as_user(&token(&second), "PATCH", "/me", json!({}))
        .await
        .refused(401, "session_ended");
    h.refresh(&second["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
    ending(&here, &sid(&second)).await.refused(404, "session_not_found");
    h.as_user(&token(&third), "PATCH", "/me", json!({})).await.ok();
    let listed = h.as_user(&token(&here), "GET", "/session", Value::Null).await;
    assert_eq!(listed.ok()["sessions"].as_array().unwrap().len(), 2);
    // The audit log says which session was ended, and from which; and what was refused.
    let entries = h.audit(&user.id).await;
    let ended = entries.iter().rfind(|entry| entry["action"] == "signed_out").unwrap();
    assert_eq!(
        (&ended["session_id"], &ended["by_session"]),
        (&sid(&second), &sid(&here))
    );
    let refused: Vec<&Value> = entries
        .iter()
        .filter(|entry| entry["action"] == "sign_out_refused")
        .map(|entry| &entry["reason"])
        .collect();
    assert_eq!(
        refused,
        [
            "insufficient_user_authentication",
            "session_not_found",
            "session_not_found",
            "session_not_found"
        ]
    );

    // The caller's own too.
    assert_eq!(ending(&here, &sid(&here)).await.status, 204);
    h.as_user(&token(&here), "GET", "/session", Value::Null)
        .await
        .refused(401, "session_ended");
}
