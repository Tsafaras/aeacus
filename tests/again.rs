//! Proving oneself again by e-mail, signed in: the code or the link is sent at once, outside the
//! address's interval, so a user who has just signed up adds a way in at once; it is taken only with
//! the session that asked, so strangers' tries reach nothing; its codes' tries are counted for the
//! user, across codes; the hour's allowance refuses the caller with a 429 and a wait, and strangers in
//! silence, as before.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use aeacus::core::ports::Clock;
use common::totp::{code_at, totp, unbase32};
use common::*;
use serde_json::{Value, json};
use uuid::Uuid;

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
                config.sign_up = true;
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

/// A code asked for with the caller's token.
async fn ask_code_again(h: &Harness, token: &str, email: &str) -> Answer {
    h.as_user(token, "POST", "/email-code", json!({"email": email})).await
}

async fn verify_again(h: &Harness, token: &str, email: &str, code: &str) -> Answer {
    let body = json!({"email": email, "code": code});
    h.as_user(token, "POST", "/email-code/verify", body).await
}

/// The second step turned on: a way in added, which needs a fresh proof.
async fn turn_on(h: &Harness, token: &str) -> Answer {
    let enrolled = h.as_user(token, "POST", "/totp/enroll", json!({})).await;
    if enrolled.status != 200 {
        return enrolled;
    }
    let secret = unbase32(enrolled.ok()["secret"].as_str().unwrap());
    let code = code_at(&secret, h.clock.now().timestamp());
    h.as_user(token, "POST", "/totp/verify", json!({"code": code})).await
}

/// A wrong code: anything but the one sent.
fn wrong(code: &str) -> String {
    if code == "000000" { "000001" } else { "000000" }.to_owned()
}

async fn email_sent_at(h: &Harness, user: &User) -> Option<i64> {
    sqlx::query_scalar("SELECT extract(epoch FROM email_sent_at)::bigint FROM users WHERE id = $1::uuid")
        .bind(&user.id)
        .fetch_one(&h.pool)
        .await
        .unwrap()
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
    assert_eq!(ask_code_again(&h, &token, &user.email).await.ok(), &code_terms());
    assert_eq!(h.emails_to(&user.email), 2);
    let proved = verify_again(&h, &token, &user.email, &h.code_to(&user.email)).await;
    assert_eq!(proved.ok(), &json!({"auth_time": h.clock.now().timestamp()}));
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
    assert_eq!(proved.ok(), &json!({"auth_time": h.clock.now().timestamp()}));
    turn_on(&h, &token).await.ok();
}

#[tokio::test]
async fn a_bearer_that_is_no_good_is_no_bearer_and_the_interval_holds_in_silence() {
    let h = open!();
    let (user, session) = signed_up(&h).await;
    let (other, theirs) = signed_up(&h).await;
    let expired_later = token(&session);
    // Garbage, a token of another user (its address not this one), and a session ended: each is the
    // anonymous request, answered the same, held by the sign-up's interval, and nothing sent.
    let ended = h.sign_in(&user).await;
    h.revoke(&format!("token={}", ended["refresh_token"].as_str().unwrap()))
        .await;
    for bearer in ["not-a-token".to_owned(), token(&theirs), token(&ended)] {
        assert_eq!(ask_code_again(&h, &bearer, &user.email).await.ok(), &code_terms());
        let link = json!({"email": user.email, "code_challenge": pkce().1, "code_challenge_method": "S256"});
        assert_eq!(
            h.as_user(&bearer, "POST", "/magic-link", link).await.ok(),
            &link_terms()
        );
    }
    assert_eq!(h.emails_to(&user.email), 1);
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
    assert_eq!(h.emails_to(&user.email), 2);
    assert_eq!(
        ask_code_again(&h, &expired_later, &user.email).await.ok(),
        &code_terms()
    );
    assert_eq!(h.emails_to(&user.email), 2);
}

#[tokio::test]
async fn the_anonymous_interval_still_holds_right_after_an_e_mail_to_prove_oneself_again() {
    let h = open!();
    let (user, session) = signed_up(&h).await;
    let stamped = email_sent_at(&h, &user).await;
    ask_code_again(&h, &token(&session), &user.email).await.ok();
    assert_eq!(h.emails_to(&user.email), 2);
    h.advance(30);
    assert_eq!(h.ask_code(&user.email).await.ok(), &code_terms());
    assert_eq!(h.emails_to(&user.email), 2);
    assert_eq!(email_sent_at(&h, &user).await, stamped);
    assert!(
        h.audited(&user.id)
            .await
            .contains(&"sign_in_request_refused:too_soon".to_owned())
    );
    // Once the interval from the anonymous e-mail is out, one goes as before.
    h.advance(31);
    h.ask_code(&user.email).await.ok();
    assert_eq!(h.emails_to(&user.email), 3);
}

#[tokio::test]
async fn tries_at_codes_to_prove_oneself_again_are_the_user_s_across_codes_until_a_quiet_spell() {
    let h = open!();
    let (user, session) = signed_up(&h).await;
    let token = token(&session);
    // Three wrong tries at one code, two at the next: five, the user's all.
    ask_code_again(&h, &token, &user.email).await.ok();
    let first = h.code_to(&user.email);
    for _ in 0..3 {
        verify_again(&h, &token, &user.email, &wrong(&first))
            .await
            .refused(401, "code_invalid");
    }
    ask_code_again(&h, &token, &user.email).await.ok();
    let second = h.code_to(&user.email);
    for _ in 0..2 {
        verify_again(&h, &token, &user.email, &wrong(&second))
            .await
            .refused(401, "code_invalid");
    }
    // A new code is no way round them: the right one is refused, the same to the byte, until no try was
    // made for the quiet spell (five minutes). Without the token the code is not reached at all.
    ask_code_again(&h, &token, &user.email).await.ok();
    let third = h.code_to(&user.email);
    let refused = verify_again(&h, &token, &user.email, &third).await;
    let wrong_one = verify_again(&h, &token, &user.email, &wrong(&third)).await;
    assert_eq!(refused.text, wrong_one.text);
    refused.refused(401, "code_invalid");
    let anonymous = h.verify_code(&user.email, &third).await;
    assert_eq!(anonymous.text, wrong_one.text);
    h.advance(299);
    ask_code_again(&h, &token, &user.email).await.ok();
    let fourth = h.code_to(&user.email);
    verify_again(&h, &token, &user.email, &fourth)
        .await
        .refused(401, "code_invalid");
    h.advance(301);
    ask_code_again(&h, &token, &user.email).await.ok();
    let fifth = h.code_to(&user.email);
    let proved = verify_again(&h, &token, &user.email, &fifth).await;
    assert_eq!(proved.ok(), &json!({"auth_time": h.clock.now().timestamp()}));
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
    let tries: i64 = sqlx::query_scalar("SELECT count(*) FROM email_code_tries WHERE user_id = $1::uuid")
        .bind(&user.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(tries, 0);
}

#[tokio::test]
async fn the_hour_s_allowance_refuses_the_caller_with_a_wait_and_strangers_in_silence() {
    let h = open!(2);
    let (user, session) = signed_up(&h).await;
    let token = token(&session);
    h.advance(10);
    ask_code_again(&h, &token, &user.email).await.ok();
    // Spent: RFC 6585 section 4's 429, with how long until the oldest e-mail leaves the hour (RFC 9110
    // section 10.2.3's delay-seconds).
    let refused = ask_code_again(&h, &token, &user.email).await;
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
async fn again_tries(h: &Harness, user: &User) -> Option<i16> {
    sqlx::query_scalar("SELECT attempts FROM email_code_tries WHERE user_id = $1::uuid")
        .bind(&user.id)
        .fetch_optional(&h.pool)
        .await
        .unwrap()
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
    ask_code_again(&h, &mine, &user.email).await.ok();
    let code = h.code_to(&user.email);
    // Far past the user's tries, anonymously: each refused as at an address with no code waiting, or
    // with no user, to the byte, and none counted.
    let no_code = h.verify_code(&nobody_waiting.email, &code).await;
    no_code.refused(401, "code_invalid");
    assert_eq!(h.verify_code(&new_address(), &code).await.text, no_code.text);
    for _ in 0..12 {
        assert_eq!(h.verify_code(&user.email, &wrong(&code)).await.text, no_code.text);
    }
    assert_eq!(again_tries(&h, &user).await, None);
    assert_eq!(other_session(&h, &user).await, 12);
    let proved = verify_again(&h, &mine, &user.email, &code).await;
    assert_eq!(proved.ok(), &json!({"auth_time": h.clock.now().timestamp()}));
}

#[tokio::test]
async fn a_code_to_prove_oneself_again_is_taken_only_with_the_session_that_asked() {
    let h = open!();
    let (user, session) = signed_up(&h).await;
    let (_, theirs) = signed_up(&h).await;
    let mine = token(&session);
    let another = token(&h.sign_in(&user).await);
    ask_code_again(&h, &mine, &user.email).await.ok();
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

    // A request for a sign-in code takes the waiting one away no more, and tries at it count for it
    // alone.
    h.advance(61);
    h.ask_code(&user.email).await.ok();
    let sign_in = h.code_to(&user.email);
    h.verify_code(&user.email, &wrong(&sign_in))
        .await
        .refused(401, "code_invalid");
    assert_eq!(again_tries(&h, &user).await, Some(1));
    let proved = verify_again(&h, &mine, &user.email, &code).await;
    assert_eq!(proved.ok(), &json!({"auth_time": h.clock.now().timestamp()}));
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
    assert_eq!(proved.ok(), &json!({"auth_time": h.clock.now().timestamp()}));
}
