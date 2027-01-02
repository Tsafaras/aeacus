//! The second step by an authenticator app: turned on and off, asked at sign-in with a ticket in place
//! of a session, its codes good once and for a step either side, its tries counted, its recovery codes,
//! an admin's removal, and what none of it tells.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::harness;

use std::sync::Arc;
use std::time::Duration;

use crate::common::leaks::{EmailCodePart, Part, Probe, Recording, Rule, Situation, check};
use crate::common::totp::{KEY, code_at, totp, totp_with, unbase32};
use crate::common::*;
use aeacus::core::model::{AmrEntry, User as Account};
use aeacus::core::ports::Clock;
use aeacus::methods::totp::store::{Code, Confirm, Sealed, TotpStore, Use};
use aeacus::store::{Grant, NewTicket};
use aeacus::{SecondStep, Secret, SignInMethod};
use async_trait::async_trait;
use jiff::Timestamp;
use serde_json::{Value, json};
use uuid::Uuid;

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

// --- a server with the second step ------------------------------------------------------------------------

const OFFERED: Methods = Methods {
    second: |store| Some(totp(store.clone(), false)),
    ..Methods::BOTH
};

const REQUIRED: Methods = Methods {
    second: |store| Some(totp(store.clone(), true)),
    ..Methods::BOTH
};

/// The one refusal of the step.
const REFUSED: &str = "second_step_invalid";

// --- an authenticator app -----------------------------------------------------------------------------------

/// The code the user's app shows now, or so many time steps from now.
fn code(h: &Harness, secret: &[u8], steps: i64) -> String {
    code_at(secret, h.clock.now().as_second() + steps * 30)
}

/// A code that is none of the three a server would take now.
fn wrong(h: &Harness, secret: &[u8]) -> String {
    let near: Vec<String> = (-1..=1).map(|steps| code(h, secret, steps)).collect();
    let mut guess = 0;
    loop {
        let text = format!("{guess:06}");
        if !near.contains(&text) {
            return text;
        }
        guess += 1;
    }
}

// --- what the tests share ---------------------------------------------------------------------------------

/// A first step, a minute after the last (the address's interval): an admin's link, traded. A session,
/// or a ticket.
async fn first(h: &Harness, user: &User) -> Value {
    h.advance(61);
    h.sign_in(user).await
}

/// The same from a user signed in: the user proving itself again.
async fn again(h: &Harness, user: &User, token: &str) -> Answer {
    h.advance(61);
    let link = h.generate(user).await;
    h.as_user(token, "POST", "/magic-link/verify", json!({"token": link["token"]}))
        .await
}

async fn trade(h: &Harness, ticket: &Value, code: &str) -> Answer {
    h.call("POST", "/totp/verify", json!({"ticket": ticket, "code": code}))
        .await
}

/// A user's ticket: its first step passed.
async fn ticket(h: &Harness, user: &User) -> Value {
    let asked = first(h, user).await;
    assert!(asked.get("access_token").is_none(), "{asked}");
    asked["ticket"].clone()
}

struct On {
    /// The session the user turned its second step on from.
    token: String,
    secret: Vec<u8>,
    recovery_codes: Vec<String>,
}

/// A user signs in, proves itself again, and turns its second step on.
async fn turn_on(h: &Harness, user: &User) -> On {
    let session = first(h, user).await;
    let token = session["access_token"].as_str().unwrap().to_owned();
    again(h, user, &token).await.ok();
    let enrolled = h.as_user(&token, "POST", "/totp/enroll", json!({})).await.ok().clone();
    let secret = unbase32(enrolled["secret"].as_str().unwrap());
    let on = h
        .as_user(&token, "POST", "/totp/verify", json!({"code": code(h, &secret, 0)}))
        .await;
    let recovery_codes = on.ok()["recovery_codes"].as_array().unwrap();
    On {
        token,
        secret,
        recovery_codes: recovery_codes
            .iter()
            .map(|code| code.as_str().unwrap().to_owned())
            .collect(),
    }
}

async fn count(h: &Harness, table: &str, user: &User) -> i64 {
    h.db.count(table, "user_id", &user.id).await
}

fn notices(h: &Harness, email: &str) -> Vec<String> {
    let sent = h.outbox.sent.lock().unwrap();
    let notices = sent
        .iter()
        .filter(|message| message.to == email && message.subject == NOTICE_SUBJECT);
    notices.map(|message| message.html.expose().clone()).collect()
}

// --- turning it on, and signing in --------------------------------------------------------------------------

#[tokio::test]
async fn it_is_turned_on_after_a_proof_made_again_and_asked_at_the_next_sign_in() {
    let h = harness!(|_| {}, None, OFFERED);
    let user = h.user(json!({})).await;
    let settings = h.send("GET", "/settings", &[], None).await.ok().clone();
    assert_eq!(
        settings["second_step"],
        json!({"totp": {"required": false, "digits": 6, "period": 30, "max_attempts": 5, "ticket_lifetime": 300}})
    );
    assert!(settings["methods"].get("totp").is_none());

    // Not turned on: the first step is the session, with one step and no `acr`.
    let session = first(&h, &user).await;
    let token = session["access_token"].as_str().unwrap().to_owned();
    let claims = claims_of(&token);
    assert_eq!(claims["amr"], json!(["otp"]));
    assert!(claims.get("acr").is_none());

    // A secret is shown only to a user who has just proved itself again (RFC 9470 section 3).
    let stale = h.as_user(&token, "POST", "/totp/enroll", json!({})).await;
    stale.refused(401, "insufficient_user_authentication");
    assert!(
        stale.headers["www-authenticate"]
            .to_str()
            .unwrap()
            .ends_with(r#"max_age="300""#)
    );
    h.call("POST", "/totp/enroll", json!({}))
        .await
        .refused(401, "token_missing");
    again(&h, &user, &token).await.ok();
    let enrolled = h.as_user(&token, "POST", "/totp/enroll", json!({})).await;
    assert!(enrolled.not_stored());
    let enrolled = enrolled.ok().clone();
    let text = enrolled["secret"].as_str().unwrap();
    // 160 bits, as text and as the URI of a QR code.
    assert_eq!(text.len(), 32);
    let uri = format!(
        "otpauth://totp/Test%20App%3A{}?secret={text}&issuer=Test%20App&algorithm=SHA1&digits=6&period=30",
        user.email.replace('@', "%40")
    );
    assert_eq!(enrolled["uri"], uri);
    let secret = unbase32(text);

    // It counts only once a code made from it is typed: until then a first step is still the session.
    assert!(first(&h, &user).await["access_token"].is_string());
    let guess = json!({"code": wrong(&h, &secret)});
    h.as_user(&token, "POST", "/totp/verify", guess)
        .await
        .refused(401, REFUSED);
    let typed = json!({"code": code(&h, &secret, 0)});
    let on = h.as_user(&token, "POST", "/totp/verify", typed).await;
    assert!(on.not_stored());
    assert_eq!(on.ok()["auth_time"], h.clock.now().as_second());
    // Ten recovery codes, shown this once.
    let recovery_codes = on.ok()["recovery_codes"].as_array().unwrap().clone();
    assert_eq!(recovery_codes.len(), 10);
    // A second secret is not made over one turned on, even by the user proved again, by both steps now.
    let asked = again(&h, &user, &token).await.ok().clone();
    trade(&h, &asked["ticket"], &code(&h, &secret, 0)).await.ok();
    let over = h.as_user(&token, "POST", "/totp/enroll", json!({})).await;
    over.refused(409, "second_step_on");

    // What is kept: the secret encrypted, the recovery codes as hashes.
    let kept = bytes_of(&h.db.the_cell("totp_secrets", "secret", "user_id", &user.id).await);
    assert_eq!(kept.len(), 24 + 20 + 16);
    assert!(!kept.windows(20).any(|window| window == secret));
    let hashes =
        h.db.cells("totp_recovery_codes", "code_hash", "user_id", &user.id)
            .await;
    assert_eq!(hashes.len(), 10);
    assert!(hashes.iter().all(|hash| hash.as_str().unwrap().len() == 64));
    assert_eq!(notices(&h, &user.email), ["Authenticator app added"]);

    // Signing in: the first step makes a ticket and no session, nothing a host could take for one.
    let sessions = count(&h, "sessions", &user).await;
    let asked = first(&h, &user).await;
    assert_eq!(
        asked,
        json!({"second_step": "totp", "ticket": asked["ticket"], "expires_in": 300, "enroll": false})
    );
    assert_eq!(count(&h, "sessions", &user).await, sessions);
    let held = asked["ticket"].as_str().unwrap();
    assert_eq!(held.len(), 64);
    h.as_user(held, "GET", "/me/identities", json!(null))
        .await
        .refused(401, "token_invalid");
    h.refresh(&asked["ticket"]).await.refused(401, "refresh_token_invalid");
    let stored =
        h.db.cells("second_step_tickets", "token_hash", "user_id", &user.id)
            .await;
    assert!(!stored.is_empty() && !stored.iter().any(|hash| hash == held));
    // The ticket turns no second secret on, and is told nothing of the one there is.
    let over = h.call("POST", "/totp/enroll", json!({"ticket": held})).await;
    over.refused(401, REFUSED);

    // Traded with a code: the session, of both steps in order.
    let session = trade(&h, &asked["ticket"], &code(&h, &secret, 0)).await;
    assert!(session.not_stored());
    let session = session.ok().clone();
    assert_eq!(session["user"]["id"], user.id.as_str());
    assert!(session.get("recovery_codes").is_none());
    let claims = claims_of(session["access_token"].as_str().unwrap());
    assert_eq!(claims["amr"], json!(["otp", "otp"]));
    assert_eq!(claims["acr"], format!("{ISSUER}/acr/second-step"));
    assert_eq!(claims["auth_time"], h.clock.now().as_second());
    let steps =
        h.db.the_cell("sessions", "amr", "id", claims["sid"].as_str().unwrap())
            .await;
    let now = h.clock.now().as_second();
    assert_eq!(
        steps,
        json!([
            {"method": "totp", "amr": "otp", "at": now, "factor": "second"},
            {"method": "magic_link", "amr": "otp", "at": now},
        ])
    );
    // A renewal says the same.
    let renewed = h.refresh(&session["refresh_token"]).await.ok().clone();
    let renewed = claims_of(renewed["access_token"].as_str().unwrap());
    assert_eq!((&renewed["amr"], &renewed["acr"]), (&claims["amr"], &claims["acr"]));
    // The ticket is used up.
    h.advance(31);
    trade(&h, &asked["ticket"], &code(&h, &secret, 0))
        .await
        .refused(401, REFUSED);

    let told = h.told(&user.id).await;
    for said in [
        "second_step_add_refused:insufficient_user_authentication",
        "second_step_added",
        "second_step_asked",
        "proved_again",
        "proof_again_refused:wrong_code",
    ] {
        assert!(told.contains(&said.to_owned()), "{said} in {told:?}");
    }
    let audit = h.audit(&user.id).await;
    let asked = audit
        .iter()
        .find(|entry| entry["action"] == "second_step_asked")
        .unwrap();
    assert_eq!(
        (&asked["method"], &asked["second_step"]),
        (&json!("magic_link"), &json!("totp"))
    );
    let last = audit.iter().rfind(|entry| entry["action"] == "signed_in").unwrap();
    assert_eq!(last["method"], "totp");
}

/// Where it is required, a user without one turns it on with the ticket of its first step, before any
/// session.
#[tokio::test]
async fn where_it_is_required_a_user_turns_it_on_before_any_session() {
    let h = harness!(|_| {}, None, REQUIRED);
    let user = h.user(json!({})).await;
    let asked = first(&h, &user).await;
    assert_eq!(
        asked,
        json!({"second_step": "totp", "ticket": asked["ticket"], "expires_in": 300, "enroll": true})
    );
    assert_eq!(count(&h, "sessions", &user).await, 0);
    // No code is right before a secret is made.
    trade(&h, &asked["ticket"], "000000").await.refused(401, REFUSED);
    let nobody = h.call("POST", "/totp/enroll", json!({"ticket": "ab".repeat(32)})).await;
    nobody.refused(401, REFUSED);
    let enrolled = h.call("POST", "/totp/enroll", json!({"ticket": asked["ticket"]})).await;
    let secret = unbase32(enrolled.ok()["secret"].as_str().unwrap());
    assert_eq!(count(&h, "sessions", &user).await, 0);

    let session = trade(&h, &asked["ticket"], &code(&h, &secret, 0)).await.ok().clone();
    assert_eq!(session["recovery_codes"].as_array().unwrap().len(), 10);
    let claims = claims_of(session["access_token"].as_str().unwrap());
    assert_eq!(claims["amr"], json!(["otp", "otp"]));
    assert_eq!(claims["acr"], format!("{ISSUER}/acr/second-step"));
    assert_eq!(count(&h, "sessions", &user).await, 1);

    // From then on it is asked, as of anyone who has it.
    let next = first(&h, &user).await;
    assert_eq!(next["enroll"], false);
    trade(&h, &next["ticket"], &code(&h, &secret, 0)).await.ok();
    assert!(h.told(&user.id).await.contains(&"second_step_added".to_owned()));
}

/// Nothing is made of a first step the hook refuses: the user made as the code was asked for stays
/// unconfirmed, and is deleted as any never confirmed.
#[tokio::test]
async fn where_it_is_required_a_new_user_the_hook_refuses_is_not_confirmed() {
    let h = harness!(|config| config.sign_up = SignUp::Public, Some(ALLOW_LIST), REQUIRED);
    let outsider = format!("new-{}@example.test", Uuid::new_v4().simple());
    h.ask_code(&outsider).await.ok();
    let refused = h.verify_code(&outsider, &h.code_to(&outsider)).await;
    refused.refused(403, "hook_refused");
    let confirmed = h.db.the_cell("users", "confirmed_at", "email", &outsider).await;
    assert!(confirmed.is_null(), "{confirmed}");
}

/// The hook is asked before the second step of the token that follows it, so one that lets nobody in
/// without a second step still signs up whoever is to make one.
#[tokio::test]
async fn where_it_is_required_a_hook_that_wants_it_lets_a_new_user_turn_it_on() {
    let h = harness!(
        |config| config.sign_up = SignUp::Public,
        Some(SECOND_STEP_ONLY),
        REQUIRED
    );
    let email = format!("new-{}@example.test", Uuid::new_v4().simple());
    h.ask_code(&email).await.ok();
    let asked = h.verify_code(&email, &h.code_to(&email)).await.ok().clone();
    assert_eq!(asked["enroll"], true);
    let enrolled = h.call("POST", "/totp/enroll", json!({"ticket": asked["ticket"]})).await;
    let secret = unbase32(enrolled.ok()["secret"].as_str().unwrap());
    let session = trade(&h, &asked["ticket"], &code(&h, &secret, 0)).await.ok().clone();
    let claims = claims_of(session["access_token"].as_str().unwrap());
    // What the hook was told each time: the same, but for the token's own id, session and times.
    assert_eq!(claims["asked"], json!(["totp", ["otp", "otp"]]));
}

// --- a code -------------------------------------------------------------------------------------------------

/// RFC 6238 section 5.2: a code is accepted once, even inside its thirty seconds; and one of the step
/// before or after the server's is accepted, no more. Every refusal is the same to the byte.
#[tokio::test]
async fn a_code_is_good_once_and_for_a_step_either_side_and_every_refusal_is_the_same() {
    let h = harness!(|_| {}, None, OFFERED);
    let user = h.user(json!({})).await;
    let on = turn_on(&h, &user).await;
    let (one, two) = (ticket(&h, &user).await, ticket(&h, &user).await);

    let typed = code(&h, &on.secret, 0);
    trade(&h, &one, &typed).await.ok();
    // The same code, the same second, another ticket: refused.
    let replayed = trade(&h, &two, &typed).await;
    replayed.refused(401, REFUSED);
    assert!(replayed.not_stored());
    // So is the code of the step before, and a wrong one, and a right one with a ticket nobody has.
    let before = trade(&h, &two, &code(&h, &on.secret, -1)).await;
    let guessed = trade(&h, &two, &wrong(&h, &on.secret)).await;
    let nobody = trade(&h, &json!("ab".repeat(32)), &code(&h, &on.secret, 1)).await;
    for other in [&before, &guessed, &nobody] {
        assert_eq!((other.status, &other.text), (replayed.status, &replayed.text));
        assert_eq!(other.headers, replayed.headers);
    }
    // A step behind the server (the code typed late) is taken, and a step ahead (the app's clock runs
    // fast); two steps either way are not.
    let late = ticket(&h, &user).await;
    trade(&h, &late, &code(&h, &on.secret, -1)).await.ok();
    let ahead = ticket(&h, &user).await;
    trade(&h, &ahead, &code(&h, &on.secret, 1)).await.ok();
    let far = ticket(&h, &user).await;
    for steps in [-2, 2] {
        let refused = trade(&h, &far, &code(&h, &on.secret, steps)).await;
        assert_eq!(refused.text, replayed.text);
    }
    // A ticket runs out in five minutes, the right code or not.
    h.advance(301);
    let expired = trade(&h, &far, &code(&h, &on.secret, 0)).await;
    assert_eq!(expired.text, replayed.text);

    let told = h.told(&user.id).await;
    let said = |reason: &str| {
        told.iter()
            .filter(|said| **said == format!("sign_in_refused:{reason}"))
            .count()
    };
    assert_eq!(
        (said("code_reused"), said("wrong_code"), said("no_ticket")),
        (2, 3, 0),
        "{told:?}"
    );
    // A ticket nobody has names nobody.
    let entries = h.db.audit_log().await;
    let unknown =
        |entry: &&Value| entry["reason"] == "no_ticket" && entry["method"] == "totp" && entry["user_id"].is_null();
    assert!(entries.iter().filter(unknown).count() >= 1);
}

/// Tries made at the same moment are each counted, before anything is compared, and for the user, not
/// the ticket (RFC 4226 section 7.3: "across login sessions").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tries_made_at_once_are_each_counted_and_one_code_gives_one_session() {
    let h = Arc::new(harness!(|_| {}, None, OFFERED));
    let at_once = |ticket: Value, code: String, times: usize| {
        let h = h.clone();
        async move {
            let mut tries = tokio::task::JoinSet::new();
            for _ in 0..times {
                let (h, ticket, code) = (h.clone(), ticket.clone(), code.clone());
                tries.spawn(async move { trade(&h, &ticket, &code).await.status.as_u16() });
            }
            let mut statuses = tries.join_all().await;
            statuses.sort_unstable();
            statuses
        }
    };

    // A hundred wrong guesses at once: all refused, all counted, five compared.
    let user = h.user(json!({})).await;
    let on = turn_on(&h, &user).await;
    let held = ticket(&h, &user).await;
    assert_eq!(at_once(held.clone(), wrong(&h, &on.secret), 100).await, vec![401; 100]);
    let counted = h.db.the_cell("totp_secrets", "attempts", "user_id", &user.id).await;
    assert_eq!(counted, 100);
    let told = h.told(&user.id).await;
    let said = |told: &[String], reason: &str| {
        let reason = format!("sign_in_refused:{reason}");
        told.iter().filter(|said| **said == reason).count()
    };
    assert_eq!((said(&told, "wrong_code"), said(&told, "too_many_attempts")), (5, 95));
    // The ticket is dead: the right code is refused too. So is another ticket's, a minute on.
    trade(&h, &held, &code(&h, &on.secret, 0)).await.refused(401, REFUSED);
    let next = ticket(&h, &user).await;
    trade(&h, &next, &code(&h, &on.secret, 0)).await.refused(401, REFUSED);
    assert_eq!(said(&h.told(&user.id).await, "too_many_attempts"), 97);
    // Once no try was made for as long as a ticket lasts, the user has its tries again.
    h.advance(301);
    let fresh = ticket(&h, &user).await;
    trade(&h, &fresh, &code(&h, &on.secret, 0)).await.ok();

    // The right code twenty times at once: one session.
    let other = h.user(json!({})).await;
    let on = turn_on(&h, &other).await;
    let sessions = count(&h, "sessions", &other).await;
    let held = ticket(&h, &other).await;
    let statuses = at_once(held, code(&h, &on.secret, 0), 20).await;
    assert_eq!(
        statuses.iter().filter(|status| **status == 200).count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(statuses.iter().filter(|status| **status == 401).count(), 19);
    assert_eq!(count(&h, "sessions", &other).await, sessions + 1);
}

// --- recovery codes -------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_code_works_once_in_place_of_a_code() {
    let h = Arc::new(harness!(|_| {}, None, OFFERED));
    let user = h.user(json!({})).await;
    let on = turn_on(&h, &user).await;
    let recover = |ticket: Value, code: String| {
        let h = h.clone();
        async move {
            let body = json!({"ticket": ticket, "recovery_code": code});
            h.call("POST", "/totp/verify", body).await
        }
    };

    // However it is typed.
    let typed = on.recovery_codes[0].to_lowercase().replace('-', " ");
    let session = recover(ticket(&h, &user).await, typed).await.ok().clone();
    let claims = claims_of(session["access_token"].as_str().unwrap());
    assert_eq!(claims["amr"], json!(["otp", "otp"]));
    assert_eq!(count(&h, "totp_recovery_codes", &user).await, 9);
    // Used twice: refused, as a wrong code is.
    let again = recover(ticket(&h, &user).await, on.recovery_codes[0].clone()).await;
    again.refused(401, REFUSED);
    let nobody_s = recover(json!("ab".repeat(32)), on.recovery_codes[1].clone()).await;
    assert_eq!(again.text, nobody_s.text);
    // A code and a recovery code together are neither.
    let both = json!({"ticket": "x", "code": "000000", "recovery_code": "x"});
    h.call("POST", "/totp/verify", both)
        .await
        .refused(400, "invalid_request");

    // One recovery code three times at once, from the user signed in: one is taken.
    h.advance(301);
    let mut tries = tokio::task::JoinSet::new();
    for _ in 0..3 {
        let (h, token, code) = (h.clone(), on.token.clone(), on.recovery_codes[1].clone());
        tries.spawn(async move {
            let body = json!({"recovery_code": code});
            h.as_user(&token, "POST", "/totp/verify", body).await.status.as_u16()
        });
    }
    let mut statuses = tries.join_all().await;
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 401, 401]);
    assert_eq!(count(&h, "totp_recovery_codes", &user).await, 8);

    let audit = h.audit(&user.id).await;
    let with = |action: &str| {
        let by_recovery = |entry: &&Value| entry["action"] == action && entry["with"] == "recovery_code";
        audit.iter().filter(by_recovery).count()
    };
    assert_eq!((with("signed_in"), with("proved_again")), (1, 1));
}

// --- turning it off -------------------------------------------------------------------------------------------

#[tokio::test]
async fn turning_it_off_needs_a_code_or_a_recovery_code_not_just_a_session() {
    let h = harness!(|_| {}, None, OFFERED);
    let user = h.user(json!({})).await;
    let on = turn_on(&h, &user).await;
    let off = |body: Value| h.as_user(&on.token, "POST", "/totp/disable", body);

    // A session alone turns nothing off, nor does a fresh proof by one factor, made before the step was on.
    let stale = off(json!({})).await;
    stale.refused(401, "insufficient_user_authentication");
    assert!(
        stale.headers["www-authenticate"]
            .to_str()
            .unwrap()
            .contains("max_age=\"300\"")
    );
    off(json!({"code": ""})).await.refused(400, "invalid_request");
    h.call("POST", "/totp/disable", json!({"code": "000000"}))
        .await
        .refused(401, "token_missing");
    off(json!({"code": wrong(&h, &on.secret)})).await.refused(401, REFUSED);
    // Nor does the code that turned it on, sent again.
    off(json!({"code": code(&h, &on.secret, 0)}))
        .await
        .refused(401, REFUSED);
    assert!(first(&h, &user).await["ticket"].is_string());

    let done = off(json!({"code": code(&h, &on.secret, 0)})).await;
    assert_eq!((done.status.as_u16(), done.text.as_str()), (204, ""));
    assert!(done.not_stored());
    assert_eq!(count(&h, "totp_secrets", &user).await, 0);
    assert_eq!(count(&h, "totp_recovery_codes", &user).await, 0);
    // The first step is the session again, and there is nothing left to turn off.
    assert!(first(&h, &user).await["access_token"].is_string());
    off(json!({"code": code(&h, &on.secret, 0)}))
        .await
        .refused(401, REFUSED);
    assert_eq!(
        notices(&h, &user.email),
        ["Authenticator app added", "Authenticator app removed"]
    );
    let audit = h.audit(&user.id).await;
    let removed = audit
        .iter()
        .find(|entry| entry["action"] == "second_step_removed")
        .unwrap();
    assert_eq!(removed["by"], "user");
    let told = h.told(&user.id).await;
    for reason in ["wrong_code", "code_reused", "no_second_step"] {
        let said = format!("second_step_remove_refused:{reason}");
        assert!(told.contains(&said), "{said} in {told:?}");
    }

    // By a recovery code.
    let other = h.user(json!({})).await;
    let on = turn_on(&h, &other).await;
    let body = json!({"recovery_code": on.recovery_codes[3]});
    let done = h.as_user(&on.token, "POST", "/totp/disable", body).await;
    assert_eq!(done.status.as_u16(), 204);
    assert_eq!(count(&h, "totp_secrets", &other).await, 0);
}

#[tokio::test]
async fn an_admin_removes_a_user_s_second_step_and_the_audit_log_says_so() {
    let h = harness!(|_| {}, None, OFFERED);
    let user = h.user(json!({})).await;
    let on = turn_on(&h, &user).await;
    let path = format!("/admin/users/{}/totp", user.id);

    // A user's token is no admin key, the user's own included.
    h.as_user(&on.token, "DELETE", &path, json!(null))
        .await
        .refused(403, "not_admin");
    let removed = h.admin("DELETE", &path, json!(null)).await;
    assert_eq!((removed.status.as_u16(), removed.text.as_str()), (204, ""));
    assert_eq!(count(&h, "totp_secrets", &user).await, 0);
    assert_eq!(count(&h, "totp_recovery_codes", &user).await, 0);
    let audit = h.audit(&user.id).await;
    let entry = audit
        .iter()
        .find(|entry| entry["action"] == "second_step_removed")
        .unwrap();
    assert_eq!(entry["by"], "admin");
    assert_eq!(
        notices(&h, &user.email),
        ["Authenticator app added", "Authenticator app removed"]
    );

    // A secret never confirmed is no second step: there is none to remove, and nobody is told of one.
    let other = h.user(json!({})).await;
    let session = first(&h, &other).await;
    let token = session["access_token"].as_str().unwrap();
    again(&h, &other, token).await.ok();
    h.as_user(token, "POST", "/totp/enroll", json!({})).await.ok();
    h.admin("DELETE", &format!("/admin/users/{}/totp", other.id), json!(null))
        .await
        .refused(404, "second_step_not_found");
    assert_eq!(notices(&h, &other.email), [""; 0]);

    // The phone lost, the user signs in by its first step, and may turn a second on again.
    assert!(first(&h, &user).await["access_token"].is_string());
    h.admin("DELETE", &path, json!(null))
        .await
        .refused(404, "second_step_not_found");
    let nobody = format!("/admin/users/{}/totp", Uuid::new_v4());
    h.admin("DELETE", &nobody, json!(null))
        .await
        .refused(404, "user_not_found");
    let again = turn_on(&h, &user).await;
    assert_ne!(again.secret, on.secret);
}

// --- knowing and keeping it -----------------------------------------------------------------------------------

/// Whether a user has a second step, and its recovery codes left, are told to the user signed in alone:
/// not to a ticket, which is no token, nor to anyone without one (`no_route_tells_who_has_a_second_step`).
#[tokio::test]
async fn a_user_signed_in_is_told_whether_it_has_a_second_step_and_its_codes_left() {
    let h = harness!(|_| {}, None, OFFERED);
    let user = h.user(json!({})).await;
    let status = |token: &str| {
        let token = token.to_owned();
        let h = &h;
        async move { h.as_user(&token, "GET", "/totp", json!(null)).await }
    };
    let session = first(&h, &user).await;
    let token = session["access_token"].as_str().unwrap().to_owned();
    let off = json!({"on": false, "recovery_codes": 0});
    assert_eq!(status(&token).await.ok(), &off);
    // A secret made and never confirmed is no second step yet.
    again(&h, &user, &token).await.ok();
    h.as_user(&token, "POST", "/totp/enroll", json!({})).await.ok();
    assert_eq!(status(&token).await.ok(), &off);
    h.send("GET", "/totp", &[], None).await.refused(401, "token_missing");

    let on = turn_on(&h, &user).await;
    assert_eq!(status(&on.token).await.ok(), &json!({"on": true, "recovery_codes": 10}));
    let held = ticket(&h, &user).await;
    status(held.as_str().unwrap()).await.refused(401, "token_invalid");
    let body = json!({"ticket": held, "recovery_code": on.recovery_codes[0]});
    let session = h.call("POST", "/totp/verify", body).await.ok().clone();
    let token = session["access_token"].as_str().unwrap().to_owned();
    assert_eq!(status(&token).await.ok(), &json!({"on": true, "recovery_codes": 9}));
}

/// Ten new recovery codes need a code or a recovery code, as turning it off does, and the old ones stop
/// in the same step.
#[tokio::test]
async fn new_recovery_codes_need_a_code_and_the_old_ones_stop() {
    let h = harness!(|_| {}, None, OFFERED);
    let user = h.user(json!({})).await;
    let on = turn_on(&h, &user).await;
    let renew = |body: Value| h.as_user(&on.token, "POST", "/totp/recovery-codes", body);

    renew(json!({})).await.refused(401, "insufficient_user_authentication");
    renew(json!({"recovery_code": ""}))
        .await
        .refused(400, "invalid_request");
    h.call("POST", "/totp/recovery-codes", json!({"code": "000000"}))
        .await
        .refused(401, "token_missing");
    renew(json!({"code": wrong(&h, &on.secret)}))
        .await
        .refused(401, REFUSED);
    // The code that turned it on, sent again.
    let replayed = renew(json!({"code": code(&h, &on.secret, 0)})).await;
    assert_eq!(replayed.text, renew(json!({"recovery_code": "AAAA"})).await.text);
    assert_eq!(count(&h, "totp_recovery_codes", &user).await, 10);

    h.advance(30);
    let renewed = renew(json!({"code": code(&h, &on.secret, 0)})).await;
    assert!(renewed.not_stored());
    let fresh: Vec<String> = renewed.ok()["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|code| code.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(fresh.len(), 10);
    // The user is told, and of no refusal.
    assert_eq!(
        notices(&h, &user.email),
        ["Authenticator app added", "Authenticator app renewed"]
    );
    assert!(fresh.iter().all(|code| !on.recovery_codes.contains(code)));
    assert_eq!(count(&h, "totp_recovery_codes", &user).await, 10);
    // The old ones are refused at sign-in, the new work.
    let held = ticket(&h, &user).await;
    let recover =
        |ticket: &Value, code: &str| h.call("POST", "/totp/verify", json!({"ticket": ticket, "recovery_code": code}));
    recover(&held, &on.recovery_codes[1]).await.refused(401, REFUSED);
    recover(&held, &fresh[0]).await.ok();

    // With a recovery code, which is used up with the rest.
    let next = renew(json!({"recovery_code": fresh[1]})).await.ok().clone();
    assert_eq!(next["recovery_codes"].as_array().unwrap().len(), 10);
    assert_eq!(count(&h, "totp_recovery_codes", &user).await, 10);
    renew(json!({"recovery_code": fresh[2]})).await.refused(401, REFUSED);

    // A user without a second step gets none, as for a wrong code; nor does one never confirmed.
    let other = h.user(json!({})).await;
    let session = first(&h, &other).await;
    let token = session["access_token"].as_str().unwrap();
    let none = h
        .as_user(token, "POST", "/totp/recovery-codes", json!({"code": "123456"}))
        .await;
    assert_eq!(none.text, replayed.text);
    again(&h, &other, token).await.ok();
    let enrolled = h.as_user(token, "POST", "/totp/enroll", json!({})).await.ok().clone();
    let secret = unbase32(enrolled["secret"].as_str().unwrap());
    let body = json!({"code": code(&h, &secret, 0)});
    let pending = h.as_user(token, "POST", "/totp/recovery-codes", body).await;
    assert_eq!(pending.text, replayed.text);

    let told = h.told(&user.id).await;
    for said in [
        "recovery_codes_renewed",
        "recovery_codes_renew_refused:wrong_code",
        "recovery_codes_renew_refused:code_reused",
    ] {
        assert!(told.contains(&said.to_owned()), "{said} in {told:?}");
    }
    let told = h.told(&other.id).await;
    assert!(
        told.contains(&"recovery_codes_renew_refused:no_second_step".to_owned()),
        "{told:?}"
    );
}

// --- the key changes ------------------------------------------------------------------------------------------

/// Keys of this test alone, so that the counts by key are its own.
const OLD: (&str, [u8; 32]) = ("turn-old", [1; 32]);
const NEW: (&str, [u8; 32]) = ("turn-new", [2; 32]);

/// A server on these keys, its clock where `after`'s is: the tests share a database, and a code of a
/// step already accepted would be refused.
async fn keyed(after: Option<&Harness>, keys: fn(&Arc<TestStore>) -> Option<Arc<dyn SecondStep>>) -> Option<Harness> {
    let methods = Methods {
        second: keys,
        ..Methods::BOTH
    };
    let h = Harness::with_methods(BACKEND, |_| {}, None, methods).await?;
    if let Some(after) = after {
        *h.clock.0.lock().unwrap() = after.clock.now();
    }
    Some(h)
}

/// The counts by key of this test's keys.
async fn by_key(h: &Harness) -> Vec<(String, u64)> {
    let method = totp_with(Arc::new(h.store()), false, &[OLD, NEW]);
    let mut counts = method.secrets_by_key().await.unwrap();
    counts.retain(|(id, _)| id.starts_with("turn-"));
    counts
}

/// A key turned over: secrets made under the old are sealed again under the new as a code from each is
/// accepted, and from then on the old key is not needed.
#[tokio::test]
async fn a_key_is_turned_over() {
    let Some(old) = keyed(None, |store| Some(totp_with(store.clone(), false, &[OLD]))).await else {
        return;
    };
    let (one, two) = (old.user(json!({})).await, old.user(json!({})).await);
    let (on_one, on_two) = (turn_on(&old, &one).await, turn_on(&old, &two).await);
    let key_of = |user: &User| {
        let (db, id) = (old.db.clone(), user.id.clone());
        async move { db.the_cell("totp_secrets", "key_id", "user_id", &id).await }
    };
    assert_eq!(key_of(&one).await, OLD.0);
    assert_eq!(by_key(&old).await, [(OLD.0.to_owned(), 2)]);

    // The new key given, newest: each secret is read with its key and sealed again as it is used.
    let both = keyed(Some(&old), |store| Some(totp_with(store.clone(), false, &[OLD, NEW])))
        .await
        .unwrap();
    for (user, on) in [(&one, &on_one), (&two, &on_two)] {
        let held = ticket(&both, user).await;
        trade(&both, &held, &code(&both, &on.secret, 0)).await.ok();
        assert_eq!(key_of(user).await, NEW.0.to_owned());
    }
    assert_eq!(by_key(&both).await, [(NEW.0.to_owned(), 2)]);
    // A secret made now is under the newest.
    let three = both.user(json!({})).await;
    turn_on(&both, &three).await;
    assert_eq!(key_of(&three).await, NEW.0.to_owned());

    // The old key dropped: the same apps' codes still work. Given alone, it opens none of them.
    let new = keyed(Some(&both), |store| Some(totp_with(store.clone(), false, &[NEW])))
        .await
        .unwrap();
    let held = ticket(&new, &one).await;
    trade(&new, &held, &code(&new, &on_one.secret, 0)).await.ok();
    let gone = keyed(Some(&new), |store| Some(totp_with(store.clone(), false, &[OLD])))
        .await
        .unwrap();
    let held = ticket(&gone, &two).await;
    trade(&gone, &held, &code(&gone, &on_two.secret, 0))
        .await
        .refused(401, REFUSED);
}

// --- proving oneself again ------------------------------------------------------------------------------------

/// A user with a second step proves itself again as it signs in: by both steps, added to its session
/// together. Neither alone is the proof a change to its ways in needs.
#[tokio::test]
async fn a_user_with_a_second_step_proves_itself_again_by_both() {
    let h = harness!(|_| {}, None, OFFERED);
    let user = h.user(json!({})).await;
    let on = turn_on(&h, &user).await;
    let listed = h.as_user(&on.token, "GET", "/me/identities", json!(null)).await;
    let address = listed.ok()["identities"][0]["id"].as_str().unwrap().to_owned();
    let path = format!("/me/identities/{address}");
    let remove = || h.as_user(&on.token, "DELETE", &path, json!(null));
    let steps = || async {
        let sid = claims_of(&on.token)["sid"].as_str().unwrap().to_owned();
        h.db.the_cell("sessions", "amr", "id", &sid).await
    };

    // Stale, five minutes after it turned its second step on.
    h.advance(301);
    remove().await.refused(401, "insufficient_user_authentication");
    // The second step alone, from the session, is a step of it and no such proof.
    let typed = json!({"code": code(&h, &on.secret, 0)});
    let stepped = h.as_user(&on.token, "POST", "/totp/verify", typed).await;
    assert_eq!(stepped.ok(), &json!({"auth_time": h.clock.now().as_second()}));
    remove().await.refused(401, "insufficient_user_authentication");

    // The first step again, with its token: a ticket for the second, and nothing added yet.
    let before = steps().await;
    let asked = again(&h, &user, &on.token).await.ok().clone();
    assert_eq!(asked["second_step"], "totp");
    assert_eq!(steps().await, before);
    remove().await.refused(401, "insufficient_user_authentication");
    let sessions = count(&h, "sessions", &user).await;
    let proved = trade(&h, &asked["ticket"], &code(&h, &on.secret, 0)).await;
    let now = h.clock.now().as_second();
    assert_eq!(proved.ok(), &json!({"auth_time": now}));
    assert_eq!(count(&h, "sessions", &user).await, sessions);
    assert_eq!(
        steps().await,
        json!([
            {"method": "totp", "amr": "otp", "at": now, "again": true, "factor": "second"},
            {"method": "magic_link", "amr": "otp", "at": now, "again": true},
        ])
    );
    // Proved: the change is refused for another reason now, the address being the user's last way in.
    remove().await.refused(409, "last_identity");
}

// --- what has run out -----------------------------------------------------------------------------------------

#[tokio::test]
async fn a_ticket_run_out_and_a_secret_never_confirmed_are_deleted() {
    let h = harness!(|_| {}, None, OFFERED);
    let started = h.clock.now();
    let user = h.user(json!({})).await;
    turn_on(&h, &user).await;
    ticket(&h, &user).await;
    let pending = h.user(json!({})).await;
    let session = first(&h, &pending).await;
    let token = session["access_token"].as_str().unwrap();
    again(&h, &pending, token).await.ok();
    h.as_user(token, "POST", "/totp/enroll", json!({})).await.ok();
    // The steps above moved this clock on by five minutes, a ticket's life. Other tests' tickets are in the
    // same database, and would be deleted as run out: back to where it started.
    h.advance((started - h.clock.now()).as_secs());
    let run = || async { h.service.delete_expired(Duration::from_hours(1)).await.unwrap() };

    // Neither has run out.
    run().await;
    assert_eq!(count(&h, "second_step_tickets", &user).await, 1);
    assert_eq!(count(&h, "totp_secrets", &pending).await, 1);
    // Made long ago, both go; a secret turned on never does. (The rows are aged, not the clock: the
    // tests share a database.)
    for table in ["second_step_tickets", "totp_secrets"] {
        for aged in [&user, &pending] {
            h.db.age(table, "user_id", &aged.id, 2 * 86_400).await;
        }
    }
    let deleted = run().await;
    assert!(deleted.tickets >= 1 && deleted.methods["totp"] >= 1, "{deleted:?}");
    assert_eq!(count(&h, "second_step_tickets", &user).await, 0);
    assert_eq!(count(&h, "totp_secrets", &pending).await, 0);
    assert_eq!(count(&h, "totp_secrets", &user).await, 1);
}

// --- what none of it tells ------------------------------------------------------------------------------------

/// The second step's part of the harness, after e-mailed codes as the first: its routes, probed by
/// whoever holds no ticket and no token, and a second step turned on for the address's user in some of
/// its situations and not in others, so that a first step's route is held to telling neither apart.
struct TotpPart;

#[async_trait]
impl Part for TotpPart {
    fn method(&self, store: &Arc<Recording>) -> Arc<dyn SignInMethod> {
        EmailCodePart.method(store)
    }

    fn second_step(&self, store: &Arc<Recording>) -> Option<Arc<dyn SecondStep>> {
        Some(totp(store.clone(), false))
    }

    fn probes(&self, email: &str) -> Vec<Probe> {
        let ticket = "ab".repeat(32);
        let user = "/admin/users/00000000-0000-4000-8000-000000000000/totp";
        let mut probes = EmailCodePart.probes(email);
        probes.extend([
            Probe::new(Rule::Bearer, "GET", "/totp", None),
            Probe::new(
                Rule::Bearer,
                "POST",
                "/totp/recovery-codes",
                Some(json!({"code": "000000"})),
            ),
            Probe::new(Rule::Bearer, "POST", "/totp/enroll", Some(json!({}))),
            Probe::new(Rule::Proof, "POST", "/totp/enroll", Some(json!({"ticket": ticket}))),
            Probe::new(Rule::Bearer, "POST", "/totp/verify", Some(json!({"code": "000000"}))),
            Probe::new(
                Rule::Proof,
                "POST",
                "/totp/verify",
                Some(json!({"ticket": ticket, "code": "000000"})),
            ),
            Probe::new(
                Rule::Proof,
                "POST",
                "/totp/verify",
                Some(json!({"ticket": ticket, "recovery_code": "AAAA-AAAA"})),
            ),
            Probe::new(Rule::Bearer, "POST", "/totp/disable", Some(json!({"code": "000000"}))),
            Probe::new(Rule::Admin, "DELETE", "/admin/users/{id}/totp", None).at(user),
        ]);
        probes
    }

    async fn prepare(&self, situation: Situation, user: Option<&Account>, store: &TestStore) {
        EmailCodePart.prepare(situation, user, store).await;
        let Some(user) = user else { return };
        if situation == Situation::User {
            return;
        }
        // Turned on, through the store: a secret, confirmed by a first code, with a ticket waiting.
        let now = Timestamp::now();
        let sealed = Sealed {
            key_id: KEY.0.to_owned(),
            secret: vec![0; 60],
        };
        assert!(store.save_secret(user.id, &sealed, now).await.unwrap());
        let used = Use {
            user_id: user.id,
            sealed: sealed.secret,
            code: Code::Step(1),
            ticket_hash: None,
            confirm: Some(Confirm {
                recovery_codes: vec![Secret::new("0".repeat(64))],
                entry: entry("second_step_on"),
            }),
            reseal: None,
        };
        let waiting = Grant::Ticket(NewTicket {
            token_hash: Secret::new(Uuid::new_v4().simple().to_string()),
            user_id: user.id,
            session_id: None,
            step: AmrEntry::default(),
            account_role: None,
            entry: entry("second_step_asked"),
        });
        assert!(TotpStore::redeem(store, used, waiting, now).await.unwrap().is_some());
        assert!(store.is_on(user.id).await.unwrap());
        if situation == Situation::OutOfTries {
            for _ in 0..6 {
                store
                    .attempt(user.id, None, now, now - Duration::from_mins(5))
                    .await
                    .unwrap();
            }
        }
    }
}

/// That a user has a second step is told only to whoever passed the first: no route, the first step's
/// included, answers differently for it.
#[tokio::test]
async fn no_route_tells_who_has_a_second_step() {
    if let Some(Err(failures)) = check(BACKEND, &[&TotpPart]).await {
        panic!("{failures}");
    }
}

// --- what a user is told of (OWASP ASVS 5.0, 6.3.5) ---------------------------------------------------------

#[tokio::test]
async fn a_second_step_failed_is_told_once_in_a_run() {
    let h = harness!(|_| {}, None, OFFERED);
    let user = h.user(json!({})).await;
    let on = turn_on(&h, &user).await;
    assert!(h.attempts_to(&user.email).is_empty());

    // The first step passed and the second failed: told at the first wrong code, not at each.
    let held = ticket(&h, &user).await;
    for _ in 0..3 {
        trade(&h, &held, &wrong(&h, &on.secret)).await.refused(401, REFUSED);
    }
    assert_eq!(
        h.attempts_to(&user.email),
        ["The second step was tried with a wrong code. Authenticator app"]
    );
    // The right code after them tells nothing more: the user has heard of the run.
    trade(&h, &held, &code(&h, &on.secret, 1)).await.ok();
    assert_eq!(
        h.attempts_to(&user.email),
        ["The second step was tried with a wrong code. Authenticator app"]
    );

    // A right code starts a new run: the next wrong one is told again, a wrong recovery code as a code.
    let held = ticket(&h, &user).await;
    let guess = json!({"ticket": held, "recovery_code": "aaaa-bbbb-cccc"});
    h.call("POST", "/totp/verify", guess).await.refused(401, REFUSED);
    assert_eq!(h.attempts_to(&user.email).len(), 2);
}

#[tokio::test]
async fn a_host_turns_the_notice_of_a_second_step_failed_off() {
    let h = harness!(|config| config.notify_second_step_failed = false, None, OFFERED);
    let user = h.user(json!({})).await;
    let on = turn_on(&h, &user).await;
    let held = ticket(&h, &user).await;
    trade(&h, &held, &wrong(&h, &on.secret)).await.refused(401, REFUSED);
    assert!(h.attempts_to(&user.email).is_empty());
}
