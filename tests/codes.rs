//! Signing in by an e-mailed code, end to end against a real PostgreSQL, and what keeps six digits
//! safe: most of these try to get a session without the code, or more tries at it than it allows.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;

use aeacus::EmailSignIn;
use aeacus::core::ports::EmailKind;
use common::*;
use serde_json::{Value, json};
use sha2::{Digest, Sha224};

const REFUSED: &str = "Token has expired or is invalid";

/// A server whose way to sign in by e-mail is the code.
macro_rules! by_code {
    () => {
        harness!(
            |config| config.email_sign_in = EmailSignIn::Code,
            Some("public.token_hook")
        )
    };
}

/// A code that is not `right`.
fn wrong(right: &str) -> String {
    format!("{:06}", (right.parse::<u32>().unwrap() + 1) % 1_000_000)
}

async fn stored(h: &Harness, login: &Login) -> Vec<(String, i16)> {
    sqlx::query_as("SELECT token_hash, attempts FROM one_time_tokens WHERE user_id = $1::uuid")
        .bind(&login.id)
        .fetch_all(&h.pool)
        .await
        .unwrap()
}

fn sha224(text: &str) -> String {
    Sha224::digest(text).iter().map(|byte| format!("{byte:02x}")).collect()
}

#[tokio::test]
async fn a_code_is_e_mailed_typed_and_gives_a_session_once() {
    let h = by_code!();
    let login = h.login(json!({})).await;
    let account = h.add_account(&login, "student").await;

    // Asked for as a client made for links asks, with a PKCE challenge and a page: both are left unused.
    assert_eq!(h.ask_link(&login.email, &pkce().1).await.ok(), &code_terms());
    let message = h.outbox.sent.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        (message.kind, message.to.as_str()),
        (EmailKind::Code, login.email.as_str())
    );
    // The e-mail has the code, six digits, and no link or anything a link could be made of.
    let code = message.otp.expose().clone();
    assert!(code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()), "{code}");
    assert_eq!(
        (message.link.expose().as_str(), message.token_hash.expose().as_str()),
        ("", "")
    );
    assert_eq!(message.redirect_to, "");
    // Only its hash is kept, marked as a code's; no flow waits for a browser.
    let kept = stored(&h, &login).await;
    assert_eq!(
        kept,
        [(format!("code_{}", sha224(&format!("{}{code}", login.email))), 0)]
    );
    let flows: i64 = sqlx::query_scalar("SELECT count(*) FROM flow_state WHERE user_id = $1::uuid")
        .bind(&login.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(flows, 0);

    // Typed, with the role the session is for, and a field the server doesn't know, which it ignores: a
    // session like any other, with the hook's say.
    let body = json!({"email": login.email, "token": code, "type": "email", "redirect_to": null,
        "unknown": {"field": null}, "account_role": "student"});
    let session = h.call("POST", "/verify", body).await.ok().clone();
    let keys: Vec<&str> = session.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "access_token",
            "expires_at",
            "expires_in",
            "refresh_token",
            "token_type",
            "user"
        ]
    );
    assert_eq!(session["user"]["id"], login.id.as_str());
    let claims = claims_of(session["access_token"].as_str().unwrap());
    assert_eq!(claims["amr"][0]["method"], "otp");
    assert_eq!(
        (&claims["account_id"], &claims["account_role"]),
        (&json!(account), &json!("student"))
    );
    h.refresh(&session["refresh_token"]).await.ok();

    // Once: the code is used up, and nothing of it is left.
    assert_eq!(
        h.verify_code(&login.email, &code).await.refused(403, "otp_expired"),
        REFUSED
    );
    assert!(stored(&h, &login).await.is_empty());
    assert_eq!(
        h.audited(&login.id).await,
        [
            "login_created",
            "sign_in_refused:no_code",
            "sign_in_requested",
            "signed_in",
            "token_refreshed"
        ]
    );
    assert_eq!(h.audit(&login.id).await[1]["method"], "email_code");
}

#[tokio::test]
async fn a_code_allows_five_tries_and_then_even_the_right_one_is_refused() {
    let h = by_code!();
    // Four wrong tries leave one: the right code on the fifth is a session.
    let patient = h.login(json!({})).await;
    h.ask_code(&patient.email).await.ok();
    let code = h.code_to(&patient.email);
    for _ in 0..4 {
        h.verify_code(&patient.email, &wrong(&code))
            .await
            .refused(403, "otp_expired");
    }
    assert_eq!(stored(&h, &patient).await[0].1, 4);
    h.verify_code(&patient.email, &code).await.ok();

    // Five wrong tries and the code is dead: the right one is refused like any other, in the same words.
    let login = h.login(json!({})).await;
    h.ask_code(&login.email).await.ok();
    let code = h.code_to(&login.email);
    for guess in ["000000", "12345", "1234567", "abcdef", ""] {
        let guess = if guess == code { wrong(&code) } else { guess.to_owned() };
        let tried = h
            .call(
                "POST",
                "/verify",
                json!({"type": "email", "email": login.email, "token": guess}),
            )
            .await;
        if guess.is_empty() {
            // Nothing typed is not a try.
            tried.refused(400, "validation_failed");
            h.verify_code(&login.email, &wrong(&code))
                .await
                .refused(403, "otp_expired");
        } else {
            assert_eq!(tried.refused(403, "otp_expired"), REFUSED);
        }
    }
    for _ in 0..3 {
        assert_eq!(
            h.verify_code(&login.email, &code).await.refused(403, "otp_expired"),
            REFUSED
        );
    }
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1::uuid")
        .bind(&login.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
    let said = h.audited(&login.id).await;
    assert_eq!(
        said.iter().filter(|said| *said == "sign_in_refused:wrong_code").count(),
        5
    );
    assert_eq!(
        said.iter()
            .filter(|said| *said == "sign_in_refused:too_many_attempts")
            .count(),
        3
    );

    // A new code must be asked for: it has its own five tries, and the dead one stays dead.
    h.advance(61);
    h.ask_code(&login.email).await.ok();
    let new = h.code_to(&login.email);
    if new != code {
        h.verify_code(&login.email, &code).await.refused(403, "otp_expired");
    }
    h.verify_code(&login.email, &new).await.ok();
}

/// Tries made at the same moment are each counted: a hundred guesses at once get five comparisons,
/// not a hundred.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tries_made_at_once_are_each_counted_and_one_code_gives_one_session() {
    let h = Arc::new(by_code!());
    let at_once = |email: String, code: String, times: usize| {
        let h = h.clone();
        async move {
            let mut tries = tokio::task::JoinSet::new();
            for _ in 0..times {
                let (h, email, code) = (h.clone(), email.clone(), code.clone());
                tries.spawn(async move { h.verify_code(&email, &code).await.status.as_u16() });
            }
            let mut statuses = tries.join_all().await;
            statuses.sort_unstable();
            statuses
        }
    };

    // A hundred wrong guesses at once: all refused, all counted, and the code is dead after them.
    let login = h.login(json!({})).await;
    h.ask_code(&login.email).await.ok();
    let code = h.code_to(&login.email);
    assert_eq!(at_once(login.email.clone(), wrong(&code), 100).await, vec![403; 100]);
    assert_eq!(stored(&h, &login).await[0].1, 100);
    h.verify_code(&login.email, &code).await.refused(403, "otp_expired");
    let compared = h.audited(&login.id).await;
    assert_eq!(
        compared
            .iter()
            .filter(|said| *said == "sign_in_refused:wrong_code")
            .count(),
        5
    );

    // The right code twenty times at once: one session.
    let other = h.login(json!({})).await;
    h.ask_code(&other.email).await.ok();
    let statuses = at_once(other.email.clone(), h.code_to(&other.email), 20).await;
    assert_eq!(
        statuses.iter().filter(|status| **status == 200).count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(statuses.iter().filter(|status| **status == 403).count(), 19);
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1::uuid")
        .bind(&other.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(sessions, 1);
}

#[tokio::test]
async fn a_code_lasts_its_lifetime_and_a_new_one_replaces_it() {
    let h = by_code!();
    // Good to the last second of its ten minutes, and not a second after.
    let (in_time, late) = (h.login(json!({})).await, h.login(json!({})).await);
    h.ask_code(&in_time.email).await.ok();
    h.ask_code(&late.email).await.ok();
    h.advance(600);
    h.verify_code(&in_time.email, &h.code_to(&in_time.email)).await.ok();
    h.advance(1);
    let code = h.code_to(&late.email);
    assert_eq!(
        h.verify_code(&late.email, &code).await.refused(403, "otp_expired"),
        REFUSED
    );
    assert!(
        h.audited(&late.id)
            .await
            .contains(&"sign_in_refused:expired".to_owned())
    );

    // A new code makes the one before worthless, used or not.
    let login = h.login(json!({})).await;
    h.ask_code(&login.email).await.ok();
    let first = h.code_to(&login.email);
    h.advance(61);
    h.ask_code(&login.email).await.ok();
    let second = h.code_to(&login.email);
    assert_eq!(stored(&h, &login).await.len(), 1);
    if first != second {
        h.verify_code(&login.email, &first).await.refused(403, "otp_expired");
    }
    h.verify_code(&login.email, &second).await.ok();
}

#[tokio::test]
async fn codes_are_e_mailed_no_oftener_than_links() {
    let h = harness!(
        |config| {
            config.email_sign_in = EmailSignIn::Code;
            config.emails_per_hour = 2;
        },
        None
    );
    let login = h.login(json!({})).await;
    // One e-mail to an address a minute; the code already sent stays good.
    h.ask_code(&login.email).await.ok();
    h.advance(1);
    // Asked again too soon, nothing is sent and nothing said.
    assert_eq!(h.ask_code(&login.email).await.ok(), &code_terms());
    assert_eq!(h.emails_to(&login.email), 1);
    h.verify_code(&login.email, &h.code_to(&login.email)).await.ok();
    // Two an hour, all addresses together.
    h.ask_code(&h.login(json!({})).await.email).await.ok();
    let third = h.login(json!({})).await;
    assert_eq!(h.ask_code(&third.email).await.ok(), &code_terms());
    assert_eq!(h.emails_to(&third.email), 0);
    // Sign-up is closed, as for links, and a mail server may be away: the answer is the same.
    let nobody = format!("nobody-{}@example.test", uuid::Uuid::new_v4().simple());
    assert_eq!(h.ask_code(&nobody).await.ok(), &code_terms());
    h.outbox.broken.store(true, std::sync::atomic::Ordering::SeqCst);
    h.advance(3601);
    assert_eq!(h.ask_code(&third.email).await.ok(), &code_terms());
    assert_eq!(h.emails_to(&third.email) + h.emails_to(&nobody), 0);
    // The audit log says what happened to each.
    assert_eq!(
        h.audited(&login.id).await[1..=2],
        ["sign_in_request_refused:too_soon", "sign_in_requested"]
    );
    assert_eq!(
        h.audited(&third.id).await[1..],
        [
            "sign_in_request_refused:hourly_limit",
            "sign_in_request_refused:send_failed"
        ]
    );
    assert_eq!(h.audited(&nobody).await, ["sign_in_request_refused:no_login"]);
}

/// A guess learns nothing from how it is refused: no login for the address, no code waiting, a wrong
/// code, an expired one, a dead one and a used one are answered alike, to the byte.
#[tokio::test]
async fn every_refusal_of_a_code_reads_the_same() {
    let h = by_code!();
    let mut refusals = Vec::new();
    let mut refused = async |email: &str, code: &str| {
        let answer = h.verify_code(email, code).await;
        answer.refused(403, "otp_expired");
        refusals.push((answer.status, answer.text.clone(), answer.headers.len()));
    };
    // No login has the address.
    refused(
        &format!("nobody-{}@example.test", uuid::Uuid::new_v4().simple()),
        "123456",
    )
    .await;
    // A login, and no code waiting; a login whose address was never confirmed.
    let idle = h.login(json!({})).await;
    refused(&idle.email, "123456").await;
    let unconfirmed = h.login(json!({"email_confirm": false})).await;
    refused(&unconfirmed.email, "123456").await;
    // A wrong code; an expired one; a used one; a dead one.
    let login = h.login(json!({})).await;
    h.ask_code(&login.email).await.ok();
    let code = h.code_to(&login.email);
    refused(&login.email, &wrong(&code)).await;
    h.advance(601);
    refused(&login.email, &code).await;
    h.ask_code(&login.email).await.ok();
    let code = h.code_to(&login.email);
    h.verify_code(&login.email, &code).await.ok();
    refused(&login.email, &code).await;
    h.advance(61);
    h.ask_code(&login.email).await.ok();
    let code = h.code_to(&login.email);
    for _ in 0..5 {
        h.verify_code(&login.email, &wrong(&code))
            .await
            .refused(403, "otp_expired");
    }
    refused(&login.email, &code).await;

    assert_eq!(refusals.len(), 7);
    assert!(refusals.iter().all(|refusal| refusal == &refusals[0]), "{refusals:#?}");
    assert_eq!(
        refusals[0].1,
        json!({"code": 403, "error_code": "otp_expired", "msg": REFUSED}).to_string()
    );
    // The audit log is where the difference is kept.
    assert_eq!(h.audited(&idle.id).await, ["login_created", "sign_in_refused:no_code"]);
    assert!(
        h.audited(&unconfirmed.id)
            .await
            .contains(&"sign_in_refused:no_code".to_owned())
    );
    for reason in ["wrong_code", "expired", "no_code", "too_many_attempts"] {
        let said = format!("sign_in_refused:{reason}");
        assert!(h.audited(&login.id).await.contains(&said), "{said}");
    }
}

#[tokio::test]
async fn a_banned_login_gets_no_session_for_the_right_code() {
    let h = by_code!();
    let login = h.login(json!({})).await;
    h.ask_code(&login.email).await.ok();
    let code = h.code_to(&login.email);
    h.admin(
        "PUT",
        &format!("/admin/users/{}", login.id),
        json!({"ban_duration": "1h"}),
    )
    .await
    .ok();
    // A wrong code is told nothing of the ban; the right one is told, and gets nothing.
    assert_eq!(
        h.verify_code(&login.email, &wrong(&code))
            .await
            .refused(403, "otp_expired"),
        REFUSED
    );
    assert_eq!(
        h.verify_code(&login.email, &code).await.refused(403, "user_banned"),
        "User is banned"
    );
    assert_eq!(
        h.verify_code(&login.email, &code).await.refused(403, "user_banned"),
        "User is banned"
    );
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1::uuid")
        .bind(&login.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
    assert!(
        h.audited(&login.id)
            .await
            .contains(&"sign_in_refused:banned".to_owned())
    );
    // The ban lifted, the code is as good as it was (it has tries left).
    h.admin(
        "PUT",
        &format!("/admin/users/{}", login.id),
        json!({"ban_duration": "none"}),
    )
    .await
    .ok();
    h.verify_code(&login.email, &code).await.ok();
}

/// A hook that refuses, or breaks, gives no session; the code is not used up by that, but the try is spent.
#[tokio::test]
async fn the_hook_has_its_say_over_a_code_s_session() {
    let h = harness!(
        |config| config.email_sign_in = EmailSignIn::Code,
        Some("public.hook_takes_over")
    );
    let login = h.login(json!({})).await;
    h.ask_code(&login.email).await.ok();
    let code = h.code_to(&login.email);
    h.verify_code(&login.email, &code)
        .await
        .refused(500, "unexpected_failure");
    assert_eq!(stored(&h, &login).await.len(), 1);
    assert_eq!(stored(&h, &login).await[0].1, 1);
}

/// The other doors stay shut: a code's hash is no link token, an admin's link is no code, and no link is
/// opened in a browser where sign-in is by code. An admin's link verified by its token works as ever.
#[tokio::test]
async fn a_code_s_hash_is_not_a_link_and_a_link_is_not_a_code() {
    let h = by_code!();
    let login = h.login(json!({})).await;
    h.ask_code(&login.email).await.ok();
    let code = h.code_to(&login.email);

    // Whoever could post the hash of a guess would have a million tries: the hash route takes no code's.
    let hash = sha224(&format!("{}{code}", login.email));
    for token in [hash.clone(), format!("code_{hash}"), format!("pkce_{hash}")] {
        for verification_type in ["magiclink", "email", "recovery"] {
            let posted = h
                .call(
                    "POST",
                    "/verify",
                    json!({"type": verification_type, "token_hash": token}),
                )
                .await;
            assert!(matches!(posted.status.as_u16(), 400 | 403), "{}", posted.text);
            let (_, _, fragment) = h
                .open(&format!("/verify?token={token}&type={verification_type}"))
                .await
                .landing();
            assert!(fragment.contains_key("error_code") && !fragment.contains_key("access_token"));
        }
    }
    // None of that was a try at the code, which is still good.
    assert_eq!(stored(&h, &login).await[0].1, 0);
    h.verify_code(&login.email, &code).await.ok();

    // An admin's link: its token verified is a session, here too.
    let generate = || {
        h.admin(
            "POST",
            "/admin/generate_link",
            json!({"type": "magiclink", "email": login.email}),
        )
    };
    let link = generate().await.ok().clone();
    assert!(link["hashed_token"].as_str().unwrap().len() == 56);
    // Its six digits are no code to type.
    let otp = link["email_otp"].as_str().unwrap();
    assert_eq!(
        h.verify_code(&login.email, otp).await.refused(403, "otp_expired"),
        REFUSED
    );
    // Opened in a browser it lands refused, and is not used up by that.
    let path = link["action_link"].as_str().unwrap().strip_prefix(ISSUER).unwrap();
    let (page, query, fragment) = h.open(path).await.landing();
    assert_eq!((page.as_str(), query.len()), (SITE, 0));
    assert_eq!(
        (fragment["error_code"].as_str(), fragment["error_description"].as_str()),
        ("otp_disabled", "Sign-in by e-mailed link is not enabled")
    );
    let verified = h
        .call(
            "POST",
            "/verify",
            json!({"type": "magiclink", "token_hash": link["hashed_token"]}),
        )
        .await;
    assert_eq!(verified.ok()["user"]["id"], login.id.as_str());
    // (A link nobody may open names nobody in the audit log: it was never looked up.)
    let refused: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log_entries WHERE payload ->> 'reason' = 'links_off'")
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert!(refused >= 1);
    // A link's token is nothing its six digits could give away: it is not their hash.
    let link = generate().await.ok().clone();
    let from_digits = sha224(&format!("{}{}", login.email, link["email_otp"].as_str().unwrap()));
    assert_ne!(link["hashed_token"], from_digits.as_str());
    h.call(
        "POST",
        "/verify",
        json!({"type": "magiclink", "token_hash": from_digits}),
    )
    .await
    .refused(403, "otp_expired");
}

#[tokio::test]
async fn an_address_is_confirmed_by_a_code_too() {
    let h = by_code!();
    let login = h.login(json!({"email_confirm": false})).await;
    // Not confirmed: no code to sign in with, and nothing said of it.
    assert_eq!(h.ask_code(&login.email).await.ok(), &code_terms());
    assert_eq!(h.emails_to(&login.email), 0);
    let resent = h
        .call("POST", "/resend", json!({"type": "signup", "email": login.email}))
        .await;
    assert_eq!(resent.ok(), &code_terms());
    let message = h.outbox.sent.lock().unwrap().last().unwrap().clone();
    assert_eq!((message.kind, message.link.expose().as_str()), (EmailKind::Code, ""));
    let code = message.otp.expose().clone();
    // The confirmation's code confirms; it is not a sign-in code.
    h.verify_code(&login.email, &code).await.refused(403, "otp_expired");
    let confirmed = h
        .call(
            "POST",
            "/verify",
            json!({"type": "signup", "email": login.email, "token": code}),
        )
        .await
        .ok()
        .clone();
    assert!(confirmed["user"]["email_confirmed_at"].is_string());
    assert_eq!(confirmed["user"]["user_metadata"]["email_verified"], Value::Bool(true));
    // Confirmed, it signs in by code like any other.
    h.advance(61);
    h.ask_code(&login.email).await.ok();
    h.verify_code(&login.email, &h.code_to(&login.email)).await.ok();
    // A request that is not one.
    h.call(
        "POST",
        "/verify",
        json!({"type": "sms", "email": login.email, "token": "123456"}),
    )
    .await
    .refused(400, "validation_failed");
    h.call(
        "POST",
        "/verify",
        json!({"type": "email", "phone": "+30", "email": login.email, "token": "1"}),
    )
    .await
    .refused(400, "validation_failed");
    h.call("POST", "/verify", json!({"type": "email", "token": "123456"}))
        .await
        .refused(400, "validation_failed");
}
