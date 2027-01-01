//! Signing up: an address no user has, asking for a code or a link, gets an unconfirmed user, which the proof
//! e-mailed to it confirms. By invitation, only one the host says is invited, asked until it is confirmed;
//! and whoever asks learns nothing of it (a provider's addresses are in `oidc.rs`).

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
        harness!(|config| config.sign_up = SignUp::Public, None)
    };
}

macro_rules! by_invitation {
    () => {
        harness!(|config| config.sign_up = SignUp::Invitation, None)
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
    assert_eq!(settings["sign_up"], "public");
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
    requests_at_once(SignUp::Public).await;
    requests_at_once(SignUp::Invitation).await;
}

async fn requests_at_once(sign_up: SignUp) {
    let h = harness!(|config| config.sign_up = sign_up, None);
    let email = new_address();
    h.db.host_says(&email, Some(true)).await;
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
            config.sign_up = SignUp::Public;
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
            config.sign_up = SignUp::Public;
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

#[tokio::test]
async fn by_invitation_only_an_invited_address_signs_up() {
    // One e-mail an hour, of which an address not invited takes nothing.
    let configure = |config: &mut aeacus::AuthConfig| {
        config.sign_up = SignUp::Invitation;
        config.emails_per_hour = 1;
    };
    let h = harness!(configure, None);
    let settings = h.send("GET", "/settings", &[], None).await.ok().clone();
    assert_eq!(settings["sign_up"], "invitation");
    let (stranger, invited) = (new_address(), new_address());
    h.db.host_says(&invited, Some(true)).await;

    assert_eq!(h.ask_code(&stranger).await.ok(), &code_terms());
    assert_eq!(h.ask_link(&stranger, &pkce().1).await.ok(), &link_terms());
    assert!(users(&h, &stranger).await.is_empty());
    assert_eq!(h.told(&stranger).await, ["sign_in_request_refused:not_invited"; 2]);
    // A confirmation signs nobody up, so the host is asked nothing.
    h.call("POST", "/email-code/resend", json!({"email": invited}))
        .await
        .ok();
    assert_eq!(h.told(&invited).await, ["sign_in_request_refused:nothing_to_confirm"]);

    h.ask_code(&invited).await.ok();
    let session = h.verify_code(&invited, &h.code_to(&invited)).await.ok().clone();
    assert!(session["user"]["confirmed_at"].is_string());
    assert_eq!(h.emails_to(&stranger), 0);
}

/// The proof is not held to an invitation taken back: the next request is, until the user is confirmed.
#[tokio::test]
async fn an_invitation_taken_back_holds_the_next_e_mail_and_not_the_proof() {
    let h = by_invitation!();
    let (by_code, by_link) = (new_address(), new_address());
    let (verifier, challenge) = pkce();
    for email in [&by_code, &by_link] {
        h.db.host_says(email, Some(true)).await;
    }
    h.ask_code(&by_code).await.ok();
    h.ask_link(&by_link, &challenge).await.ok();
    for email in [&by_code, &by_link] {
        h.db.host_says(email, Some(false)).await;
    }
    h.advance(61);
    for email in [&by_code, &by_link] {
        let [(id, false)] = &users(&h, email).await[..] else {
            panic!("one unconfirmed user")
        };
        let stamped = h.db.the_cell("users", "email_sent_at", "id", id).await;
        h.ask_code(email).await.ok();
        h.ask_link(email, &pkce().1).await.ok();
        h.call("POST", "/email-code/resend", json!({"email": email})).await.ok();
        assert_eq!(h.emails_to(email), 1);
        let refused = "sign_in_request_refused:not_invited";
        assert_eq!(
            h.told(id).await,
            [refused, refused, refused, "sign_in_requested", "signed_up"]
        );
        // Nothing else is done to the user: deleted when it would have been (`expiry.rs`).
        assert_eq!(h.db.the_cell("users", "email_sent_at", "id", id).await, stamped);
    }

    // Invited again, it is as it was.
    h.db.host_says(&by_link, Some(true)).await;
    h.ask_link(&by_link, &challenge).await.ok();
    assert_eq!(h.emails_to(&by_link), 2);
    h.db.host_says(&by_link, Some(false)).await;
    // What was e-mailed is good, and confirms the user.
    h.verify_code(&by_code, &h.code_to(&by_code)).await.ok();
    let (_, query, _) = h.open(&h.link_to(&by_link)).await.landing();
    h.exchange(&query["code"], &verifier).await.ok();
    // From then on the host is not asked: it would fail.
    h.advance(61);
    for (email, sent) in [(&by_code, 1), (&by_link, 2)] {
        h.db.host_says(email, None).await;
        h.ask_code(email).await.ok();
        assert_eq!(h.emails_to(email), sent + 1);
    }
}

#[tokio::test]
async fn the_host_is_not_asked_about_a_user_an_admin_made() {
    let h = by_invitation!();
    for confirmed in [true, false] {
        let user = h.user(json!({"confirmed": confirmed})).await;
        h.db.host_says(&user.email, None).await;
        h.ask_code(&user.email).await.ok();
        h.verify_code(&user.email, &h.code_to(&user.email)).await.ok();
    }
}

/// A host that fails to say is no refusal, and signs nobody up.
#[tokio::test]
async fn where_the_host_can_t_say_nobody_signs_up() {
    let h = by_invitation!();
    let email = new_address();
    h.db.host_says(&email, None).await;
    assert_eq!(h.ask_code(&email).await.ok(), &code_terms());
    assert!(users(&h, &email).await.is_empty());
    assert_eq!(h.emails_to(&email), 0);
    assert_eq!(h.told(&email).await, ["sign_in_request_refused:server_error"]);

    // PostgreSQL's function that is not there, that answers null, or something else than a boolean.
    #[cfg(feature = "postgres")]
    if let Db::Postgres(pool) = &h.db {
        use aeacus::core::ports::Invitations;
        let made = "CREATE FUNCTION public.says_null(text) RETURNS boolean LANGUAGE sql AS 'SELECT NULL::boolean';
            CREATE FUNCTION public.says_text(text) RETURNS text LANGUAGE sql AS $$SELECT 'true'$$";
        sqlx::raw_sql(made).execute(pool).await.unwrap();
        for function in ["public.says_nothing", "public.says_null", "public.says_text"] {
            let hook = aeacus::store::postgres::PgFunctionHook::new(pool.clone(), function).unwrap();
            assert!(hook.invited(&email).await.is_err(), "{function}");
        }
    }
}

/// The answer to an invited address, to any other, and to one that has a user is the same to the byte, and
/// made before the host is asked.
#[tokio::test]
async fn the_answer_does_not_tell_who_is_invited() {
    let h = by_invitation!();
    let (invited, stranger, taken_back, unsaid) = (new_address(), new_address(), new_address(), new_address());
    for email in [&invited, &taken_back] {
        h.db.host_says(email, Some(true)).await;
    }
    h.ask_code(&taken_back).await.ok();
    h.db.host_says(&taken_back, Some(false)).await;
    h.db.host_says(&unsaid, None).await;
    let user = h.user(json!({})).await.email;

    h.later.held.store(true, Ordering::SeqCst);
    let request = "ab".repeat(32);
    for route in ["/email-code", "/email-code/resend", "/magic-link", "/magic-link/resend"] {
        let mut answers = Vec::new();
        for email in [&invited, &stranger, &taken_back, &unsaid, &user] {
            let asked = json!({
                "email": email, "request": request, "code_challenge": pkce().1, "code_challenge_method": "S256",
            });
            let answer = h.call("POST", route, asked).await;
            assert_eq!(answer.status.as_u16(), 200, "{route}");
            answers.push((answer.headers, answer.text));
        }
        assert!(
            answers.iter().all(|answer| *answer == answers[0]),
            "{route}: {answers:?}"
        );
    }
    assert!(
        users(&h, &invited).await.is_empty(),
        "the host was asked before the answer"
    );
    h.finish_work().await;
    assert_eq!(users(&h, &invited).await.len(), 1);
    assert!(users(&h, &stranger).await.is_empty());
}
