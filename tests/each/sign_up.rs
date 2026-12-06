//! Signing up: an address no user has, asking for a code or a link with sign-up on, gets an unconfirmed
//! user, which the proof e-mailed to it confirms.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::harness;

use std::sync::atomic::Ordering;

use crate::common::*;
use serde_json::json;
use uuid::Uuid;

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

macro_rules! open {
    () => {
        harness!(|config| config.sign_up = true, None)
    };
}

fn new_address() -> String {
    format!("new-{}@example.test", Uuid::new_v4().simple())
}

/// The users with this address: their ids, and whether each is confirmed.
async fn users(h: &Harness, email: &str) -> Vec<(String, bool)> {
    let mut users = Vec::new();
    for id in h.db.cells("users", "id", "email", email).await {
        let id = id.as_str().unwrap().to_owned();
        let confirmed = h.db.the_cell("users", "confirmed_at", "id", &id).await;
        users.push((id, !confirmed.is_null()));
    }
    users
}

#[tokio::test]
async fn an_address_signs_up_by_code_and_the_code_confirms_it() {
    let h = open!();
    let settings = h.send("GET", "/settings", &[], None).await.ok().clone();
    assert_eq!(settings["sign_up"], true);
    let email = new_address();

    // The answer is the one every address gets.
    assert_eq!(h.ask_code(&email).await.ok(), &code_terms());
    let [(id, confirmed)] = &users(&h, &email).await[..] else {
        panic!("one user")
    };
    assert!(!confirmed);
    assert_eq!(h.told(id).await, ["sign_in_requested", "signed_up"]);
    assert_eq!(h.audit(id).await[1]["method"], "email_code");
    // Its address is its way in.
    let identities = h
        .admin("GET", &format!("/admin/users/{id}/identities"), json!({}))
        .await;
    assert_eq!(identities.ok()["identities"][0]["subject"], email.as_str());

    let session = h.verify_code(&email, &h.code_to(&email)).await.ok().clone();
    assert_eq!(session["user"]["id"], id.as_str());
    assert!(session["user"]["confirmed_at"].is_string());
    assert_eq!(users(&h, &email).await, [(id.clone(), true)]);
}

#[tokio::test]
async fn an_address_signs_up_by_link_and_the_link_confirms_it() {
    let h = open!();
    let email = new_address();
    let (verifier, challenge) = pkce();
    assert_eq!(h.ask_link(&email, &challenge).await.ok(), &link_terms());
    let [(id, false)] = &users(&h, &email).await[..] else {
        panic!("one unconfirmed user")
    };
    let (_, query, _) = h.open(&h.link_to(&email)).await.landing();
    let session = h.exchange(&query["code"], &verifier).await.ok().clone();
    assert_eq!(session["user"]["id"], id.as_str());
    assert_eq!(users(&h, &email).await, [(id.clone(), true)]);
}

#[tokio::test]
async fn an_address_that_asks_again_keeps_its_one_user() {
    let h = open!();
    let email = new_address();
    h.ask_code(&email).await.ok();
    // Inside the interval: nothing more is sent, and no second user is made.
    h.ask_code(&email).await.ok();
    assert_eq!(h.emails_to(&email), 1);
    let first = h.code_to(&email);
    // After it, a user never confirmed is sent a new code, which replaces the one before.
    h.advance(61);
    h.ask_code(&email).await.ok();
    assert_eq!(h.emails_to(&email), 2);
    let [(id, false)] = &users(&h, &email).await[..] else {
        panic!("one unconfirmed user")
    };
    assert_eq!(
        h.told(id).await,
        [
            "sign_in_request_refused:too_soon",
            "sign_in_requested",
            "sign_in_requested",
            "signed_up"
        ]
    );
    let second = h.code_to(&email);
    if first != second {
        h.verify_code(&email, &first).await.refused(401, "code_invalid");
    }
    h.verify_code(&email, &second).await.ok();
}

#[tokio::test]
async fn requests_at_once_for_a_new_address_make_one_user_and_one_e_mail() {
    let h = open!();
    let email = new_address();
    h.later.held.store(true, Ordering::SeqCst);
    let origin = aeacus::core::audit::Origin::default();
    let (code, link, core) = (h.code.clone().unwrap(), h.link.clone().unwrap(), h.service.core());
    for _ in 0..8 {
        let by_code = serde_json::from_value(json!({"email": email})).unwrap();
        code.request(core, origin, by_code).unwrap();
        let by_link = json!({"email": email, "code_challenge": pkce().1, "code_challenge_method": "S256"});
        link.request(core, origin, serde_json::from_value(by_link).unwrap(), None)
            .unwrap();
    }
    let work = std::mem::take(&mut *h.later.work.lock().unwrap());
    let running: Vec<_> = work.into_iter().map(tokio::spawn).collect();
    for task in running {
        task.await.unwrap();
    }
    let [(id, false)] = &users(&h, &email).await[..] else {
        panic!("one unconfirmed user")
    };
    assert_eq!(h.emails_to(&email), 1);
    let told = h.told(id).await;
    assert_eq!(told.iter().filter(|said| *said == "signed_up").count(), 1);
    assert_eq!(told.iter().filter(|said| *said == "sign_in_requested").count(), 1);
}

#[tokio::test]
async fn no_user_is_made_past_the_hour_s_allowance_or_for_a_confirmation() {
    let h = harness!(
        |config| {
            config.sign_up = true;
            config.emails_per_hour = 1;
        },
        None
    );
    let (first, second) = (new_address(), new_address());
    h.ask_code(&first).await.ok();
    assert_eq!(h.ask_code(&second).await.ok(), &code_terms());
    assert_eq!(users(&h, &first).await.len(), 1);
    assert!(users(&h, &second).await.is_empty());
    assert_eq!(h.told(&second).await, ["sign_in_request_refused:hourly_limit"]);

    // A confirmation is resent only to a user waiting for one: it signs nobody up.
    let third = new_address();
    h.call("POST", "/email-code/resend", json!({"email": third})).await.ok();
    assert!(users(&h, &third).await.is_empty());
    assert_eq!(h.told(&third).await, ["sign_in_request_refused:nothing_to_confirm"]);
}

#[tokio::test]
async fn a_request_that_finds_the_address_taken_gives_its_e_mail_back() {
    let h = harness!(
        |config| {
            config.sign_up = true;
            config.emails_per_hour = 2;
        },
        None
    );
    let email = new_address();
    h.later.held.store(true, Ordering::SeqCst);
    let origin = aeacus::core::audit::Origin::default();
    let (code, core) = (h.code.clone().unwrap(), h.service.core());
    for _ in 0..8 {
        let by_code = serde_json::from_value(json!({"email": email})).unwrap();
        code.request(core, origin, by_code).unwrap();
    }
    let work = std::mem::take(&mut *h.later.work.lock().unwrap());
    let running: Vec<_> = work.into_iter().map(tokio::spawn).collect();
    for task in running {
        task.await.unwrap();
    }
    h.later.held.store(false, Ordering::SeqCst);
    assert_eq!(h.emails_to(&email), 1);
    // One e-mail of the two went out: the other is still there for the next address.
    let next = new_address();
    h.ask_code(&next).await.ok();
    assert_eq!(h.emails_to(&next), 1);
}
