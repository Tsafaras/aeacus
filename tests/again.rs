//! Proving oneself again by e-mail, signed in: the code or the link is sent at once, outside the
//! address's interval, so a user who has just signed up adds a way in at once; its codes' tries are
//! counted for the user, across codes; the hour's allowance refuses the caller with a 429 and a wait,
//! and strangers in silence, as before.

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
    // A new code is no way round them: the right one is refused, the same to the byte, without the token
    // too, until no try was made for the quiet spell (five minutes).
    ask_code_again(&h, &token, &user.email).await.ok();
    let third = h.code_to(&user.email);
    let refused = verify_again(&h, &token, &user.email, &third).await;
    let wrong_one = verify_again(&h, &token, &user.email, &wrong(&third)).await;
    assert_eq!(refused.text, wrong_one.text);
    refused.refused(401, "code_invalid");
    h.verify_code(&user.email, &third).await.refused(401, "code_invalid");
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
    // The right third code, a wrong one, the third without the token, and the fourth.
    assert_eq!(spent, 4);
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
