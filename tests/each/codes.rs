//! Signing in by an e-mailed code, end to end against a real database, and what keeps six digits
//! safe: most of these try to get a session without the code, or more tries at it than it allows.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::harness;

use std::sync::Arc;

use crate::common::*;
use serde_json::json;
use sha2::{Digest, Sha224};

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

const REFUSED: &str = "The code is wrong or has run out";

/// A server with codes, and links beside them.
macro_rules! by_code {
    () => {
        harness!()
    };
}

/// A code that is not `right`.
fn wrong(right: &str) -> String {
    format!("{:06}", (right.parse::<u32>().unwrap() + 1) % 1_000_000)
}

async fn stored(h: &Harness, user: &User) -> Vec<(String, i64)> {
    let mut stored = Vec::new();
    for hash in h.db.cells("email_codes", "code_hash", "user_id", &user.id).await {
        let hash = hash.as_str().unwrap().to_owned();
        let attempts = h.db.the_cell("email_codes", "attempts", "code_hash", &hash).await;
        stored.push((hash, attempts.as_i64().unwrap()));
    }
    stored
}

fn sha224(text: &str) -> String {
    Sha224::digest(text).iter().map(|byte| format!("{byte:02x}")).collect()
}

#[tokio::test]
async fn a_code_is_e_mailed_typed_and_gives_a_session_once() {
    let h = by_code!();
    let user = h.user(json!({})).await;
    let account = h.add_account(&user, "student").await;

    // Asked for with fields the route doesn't take (a PKCE challenge, a page): they are left unused.
    let asked = json!({"email": user.email, "code_challenge": pkce().1, "code_challenge_method": "S256",
        "redirect_to": LANDING});
    assert_eq!(h.call("POST", "/email-code", asked).await.ok(), &code_terms());
    let message = h.outbox.sent.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        (message.subject.as_str(), message.to.as_str()),
        (CODE_SUBJECT, user.email.as_str())
    );
    // The e-mail has the code, six digits (the test's template is the code alone): no link.
    let code = message.html.expose().clone();
    assert!(code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()), "{code}");
    // Only its hash is kept; no link, and no flow waits for a browser.
    let kept = stored(&h, &user).await;
    assert_eq!(kept, [(sha224(&format!("{}{code}", user.email)), 0)]);
    let links = h.db.count("magic_link_flows", "user_id", &user.id).await
        + h.db.count("magic_link_tokens", "user_id", &user.id).await;
    assert_eq!(links, 0);

    // Typed, with the role the session is for, and a field the server doesn't know, which it ignores: a
    // session like any other, with the hook's say.
    let body = json!({"email": user.email, "code": code, "confirmation": false, "redirect_to": null,
        "unknown": {"field": null}, "account_role": "student"});
    let session = h.call("POST", "/email-code/verify", body).await.ok().clone();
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
    assert_eq!(session["user"]["id"], user.id.as_str());
    let claims = claims_of(session["access_token"].as_str().unwrap());
    // A code used once: RFC 8176's `otp`.
    assert_eq!(claims["amr"], json!(["otp"]));
    assert_eq!(
        (&claims["account_id"], &claims["account_role"]),
        (&json!(account), &json!("student"))
    );
    h.refresh(&session["refresh_token"]).await.ok();

    // Once: the code is used up, and nothing of it is left.
    assert_eq!(
        h.verify_code(&user.email, &code).await.refused(401, "code_invalid"),
        REFUSED
    );
    assert!(stored(&h, &user).await.is_empty());
    assert_eq!(
        h.audited(&user.id).await,
        [
            "sign_in_refused:no_code",
            "sign_in_requested",
            "signed_in",
            "token_refreshed",
            "user_created"
        ]
    );
    let audit = h.audit(&user.id).await;
    assert_eq!(
        (audit[1]["method"].as_str(), audit[2]["method"].as_str()),
        (Some("email_code"), Some("email_code"))
    );
}

#[tokio::test]
async fn a_code_allows_five_tries_and_then_even_the_right_one_is_refused() {
    let h = by_code!();
    // Four wrong tries leave one: the right code on the fifth is a session.
    let patient = h.user(json!({})).await;
    h.ask_code(&patient.email).await.ok();
    let code = h.code_to(&patient.email);
    for _ in 0..4 {
        h.verify_code(&patient.email, &wrong(&code))
            .await
            .refused(401, "code_invalid");
    }
    assert_eq!(stored(&h, &patient).await[0].1, 4);
    h.verify_code(&patient.email, &code).await.ok();

    // Five wrong tries and the code is dead: the right one is refused like any other, in the same words.
    let user = h.user(json!({})).await;
    h.ask_code(&user.email).await.ok();
    let code = h.code_to(&user.email);
    for guess in ["000000", "12345", "1234567", "abcdef", ""] {
        let guess = if guess == code { wrong(&code) } else { guess.to_owned() };
        let tried = h.verify_code(&user.email, &guess).await;
        if guess.is_empty() {
            // Nothing typed is not a try.
            tried.refused(400, "invalid_request");
            h.verify_code(&user.email, &wrong(&code))
                .await
                .refused(401, "code_invalid");
        } else {
            assert_eq!(tried.refused(401, "code_invalid"), REFUSED);
        }
    }
    for _ in 0..3 {
        assert_eq!(
            h.verify_code(&user.email, &code).await.refused(401, "code_invalid"),
            REFUSED
        );
    }
    let sessions = h.db.count("sessions", "user_id", &user.id).await;
    assert_eq!(sessions, 0);
    let said = h.audited(&user.id).await;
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
    h.ask_code(&user.email).await.ok();
    let new = h.code_to(&user.email);
    if new != code {
        h.verify_code(&user.email, &code).await.refused(401, "code_invalid");
    }
    h.verify_code(&user.email, &new).await.ok();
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
    let user = h.user(json!({})).await;
    h.ask_code(&user.email).await.ok();
    let code = h.code_to(&user.email);
    assert_eq!(at_once(user.email.clone(), wrong(&code), 100).await, vec![401; 100]);
    assert_eq!(stored(&h, &user).await[0].1, 100);
    h.verify_code(&user.email, &code).await.refused(401, "code_invalid");
    let compared = h.audited(&user.id).await;
    assert_eq!(
        compared
            .iter()
            .filter(|said| *said == "sign_in_refused:wrong_code")
            .count(),
        5
    );

    // The right code twenty times at once: one session.
    let other = h.user(json!({})).await;
    h.ask_code(&other.email).await.ok();
    let statuses = at_once(other.email.clone(), h.code_to(&other.email), 20).await;
    assert_eq!(
        statuses.iter().filter(|status| **status == 200).count(),
        1,
        "{statuses:?}"
    );
    assert_eq!(statuses.iter().filter(|status| **status == 401).count(), 19);
    let sessions = h.db.count("sessions", "user_id", &other.id).await;
    assert_eq!(sessions, 1);
}

#[tokio::test]
async fn a_code_lasts_its_lifetime_and_a_new_one_replaces_it() {
    let h = by_code!();
    // Good to the last second of its ten minutes, and not a second after.
    let (in_time, late) = (h.user(json!({})).await, h.user(json!({})).await);
    h.ask_code(&in_time.email).await.ok();
    h.ask_code(&late.email).await.ok();
    h.advance(600);
    h.verify_code(&in_time.email, &h.code_to(&in_time.email)).await.ok();
    h.advance(1);
    let code = h.code_to(&late.email);
    assert_eq!(
        h.verify_code(&late.email, &code).await.refused(401, "code_invalid"),
        REFUSED
    );
    assert!(
        h.audited(&late.id)
            .await
            .contains(&"sign_in_refused:expired".to_owned())
    );

    // A new code makes the one before worthless, used or not.
    let user = h.user(json!({})).await;
    h.ask_code(&user.email).await.ok();
    let first = h.code_to(&user.email);
    h.advance(61);
    h.ask_code(&user.email).await.ok();
    let second = h.code_to(&user.email);
    assert_eq!(stored(&h, &user).await.len(), 1);
    if first != second {
        h.verify_code(&user.email, &first).await.refused(401, "code_invalid");
    }
    h.verify_code(&user.email, &second).await.ok();
}

#[tokio::test]
async fn codes_are_e_mailed_no_oftener_than_links() {
    let h = harness!(|config| config.emails_per_hour = 2, None);
    let user = h.user(json!({})).await;
    // One e-mail to an address a minute, a code or a link; the code already sent stays good.
    h.ask_code(&user.email).await.ok();
    h.advance(1);
    // Asked again too soon, nothing is sent and nothing said.
    assert_eq!(h.ask_code(&user.email).await.ok(), &code_terms());
    assert_eq!(h.ask_link(&user.email, &pkce().1).await.ok(), &link_terms());
    assert_eq!(h.emails_to(&user.email), 1);
    h.verify_code(&user.email, &h.code_to(&user.email)).await.ok();
    // Two an hour, all addresses together.
    h.ask_code(&h.user(json!({})).await.email).await.ok();
    let third = h.user(json!({})).await;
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
        h.audited(&user.id).await[..4],
        [
            "sign_in_request_refused:too_soon",
            "sign_in_request_refused:too_soon",
            "sign_in_requested",
            "signed_in"
        ]
    );
    assert_eq!(
        h.told(&third.id).await[..],
        [
            "sign_in_request_refused:hourly_limit",
            "sign_in_request_refused:send_failed"
        ]
    );
    assert_eq!(h.audited(&nobody).await, ["sign_in_request_refused:no_user"]);
}

/// A guess learns nothing from how it is refused: no user for the address, no code waiting, a wrong
/// code, an expired one, a dead one and a used one are answered alike, to the byte.
#[tokio::test]
async fn every_refusal_of_a_code_reads_the_same() {
    let h = by_code!();
    let mut refusals = Vec::new();
    let mut refused = async |email: &str, code: &str| {
        let answer = h.verify_code(email, code).await;
        answer.refused(401, "code_invalid");
        refusals.push((answer.status, answer.text.clone(), answer.headers.len()));
    };
    // No user has the address.
    refused(
        &format!("nobody-{}@example.test", uuid::Uuid::new_v4().simple()),
        "123456",
    )
    .await;
    // A user, and no code waiting; a user whose address was never confirmed.
    let idle = h.user(json!({})).await;
    refused(&idle.email, "123456").await;
    let unconfirmed = h.user(json!({"confirmed": false})).await;
    refused(&unconfirmed.email, "123456").await;
    // A wrong code; an expired one; a used one; a dead one.
    let user = h.user(json!({})).await;
    h.ask_code(&user.email).await.ok();
    let code = h.code_to(&user.email);
    refused(&user.email, &wrong(&code)).await;
    h.advance(601);
    refused(&user.email, &code).await;
    h.ask_code(&user.email).await.ok();
    let code = h.code_to(&user.email);
    h.verify_code(&user.email, &code).await.ok();
    refused(&user.email, &code).await;
    h.advance(61);
    h.ask_code(&user.email).await.ok();
    let code = h.code_to(&user.email);
    for _ in 0..5 {
        h.verify_code(&user.email, &wrong(&code))
            .await
            .refused(401, "code_invalid");
    }
    refused(&user.email, &code).await;

    assert_eq!(refusals.len(), 7);
    assert!(refusals.iter().all(|refusal| refusal == &refusals[0]), "{refusals:#?}");
    assert_eq!(
        refusals[0].1,
        json!({"type": "about:blank", "status": 401, "title": "Unauthorized", "code": "code_invalid", "detail": REFUSED})
            .to_string()
    );
    // The audit log is where the difference is kept.
    assert_eq!(h.audited(&idle.id).await, ["sign_in_refused:no_code", "user_created"]);
    assert!(
        h.audited(&unconfirmed.id)
            .await
            .contains(&"sign_in_refused:no_code".to_owned())
    );
    for reason in ["wrong_code", "expired", "no_code", "too_many_attempts"] {
        let said = format!("sign_in_refused:{reason}");
        assert!(h.audited(&user.id).await.contains(&said), "{said}");
    }
}

#[tokio::test]
async fn a_banned_user_gets_no_session_for_the_right_code() {
    let h = by_code!();
    let user = h.user(json!({})).await;
    h.ask_code(&user.email).await.ok();
    let code = h.code_to(&user.email);
    h.admin(
        "PATCH",
        &format!("/admin/users/{}", user.id),
        json!({"banned": true, "ban_duration": "1h"}),
    )
    .await
    .ok();
    // A wrong code is told nothing of the ban; the right one is told, and gets nothing.
    assert_eq!(
        h.verify_code(&user.email, &wrong(&code))
            .await
            .refused(401, "code_invalid"),
        REFUSED
    );
    assert_eq!(
        h.verify_code(&user.email, &code).await.refused(403, "user_banned"),
        "The user is banned"
    );
    assert_eq!(
        h.verify_code(&user.email, &code).await.refused(403, "user_banned"),
        "The user is banned"
    );
    let sessions = h.db.count("sessions", "user_id", &user.id).await;
    assert_eq!(sessions, 0);
    assert!(h.audited(&user.id).await.contains(&"sign_in_refused:banned".to_owned()));
    // The ban lifted, the code is as good as it was (it has tries left).
    h.admin("PATCH", &format!("/admin/users/{}", user.id), json!({"banned": false}))
        .await
        .ok();
    h.verify_code(&user.email, &code).await.ok();
}

/// A hook that refuses, or breaks, gives no session; the code is not used up by that, but the try is spent.
#[tokio::test]
async fn the_hook_has_its_say_over_a_code_s_session() {
    let h = harness!(|_| {}, Some("public.hook_takes_over"));
    let user = h.user(json!({})).await;
    h.ask_code(&user.email).await.ok();
    let code = h.code_to(&user.email);
    h.verify_code(&user.email, &code).await.refused(500, "server_error");
    assert_eq!(stored(&h, &user).await.len(), 1);
    assert_eq!(stored(&h, &user).await[0].1, 1);
}

/// The other doors stay shut, with both methods on: a code's hash is no link's token, posted or opened
/// (the links' store never looks among codes), and a link's token is no code. An admin's link verified
/// by its token works as ever.
#[tokio::test]
async fn a_code_s_hash_is_not_a_link_and_a_link_is_not_a_code() {
    let h = by_code!();
    let user = h.user(json!({})).await;
    h.ask_code(&user.email).await.ok();
    let code = h.code_to(&user.email);

    // Whoever could post the hash of a guess would have a million tries: the link routes take no code's.
    let hash = sha224(&format!("{}{code}", user.email));
    for token in [hash.clone(), format!("code_{hash}"), format!("pkce_{hash}")] {
        for confirmation in [false, true] {
            let posted = h
                .call(
                    "POST",
                    "/magic-link/verify",
                    json!({"token": token, "confirmation": confirmation}),
                )
                .await;
            assert_eq!(
                posted.refused(401, "link_invalid"),
                "The link is wrong, used or has run out"
            );
            let (_, query, fragment) = h
                .open(&format!("/magic-link/open?token={token}&confirmation={confirmation}"))
                .await
                .landing();
            assert_eq!(query["error_code"], "link_invalid");
            assert!(fragment.is_empty() && !query.contains_key("code"));
        }
    }
    // None of that was a try at the code, which is still good.
    assert_eq!(stored(&h, &user).await[0].1, 0);
    h.verify_code(&user.email, &code).await.ok();
    // The audit log says why each was refused (naming nobody: no user's token was found).
    let entries = h.db.audit_log().await;
    let refused = |entry: &&serde_json::Value| {
        entry["action"] == "sign_in_refused" && entry["method"] == "magic_link" && entry["user_id"].is_null()
    };
    let reasons: std::collections::BTreeSet<&str> = entries
        .iter()
        .filter(refused)
        .filter_map(|entry| entry["reason"].as_str())
        .collect();
    assert_eq!(Vec::from_iter(reasons), ["link_token_posted", "unknown_or_used"]);

    // An admin's link: its token is no code to type, and verified it is a session.
    let link = h.generate(&user).await;
    let token = link["token"].as_str().unwrap();
    assert_eq!(token.len(), 56);
    assert_eq!(
        h.verify_code(&user.email, token).await.refused(401, "code_invalid"),
        REFUSED
    );
    let verified = h.verify_link(&link["token"]).await;
    assert_eq!(verified.ok()["user"]["id"], user.id.as_str());
    // A link's token changed is no link's token.
    let link = h.generate(&user).await;
    h.verify_link(&json!(format!("code_{}", link["token"].as_str().unwrap())))
        .await
        .refused(401, "link_invalid");
}

#[tokio::test]
async fn an_address_is_confirmed_by_a_code_too() {
    let h = by_code!();
    let user = h.user(json!({"confirmed": false})).await;
    // Not confirmed: no code to sign in with, and nothing said of it.
    assert_eq!(h.ask_code(&user.email).await.ok(), &code_terms());
    assert_eq!(h.emails_to(&user.email), 0);
    let resent = h.call("POST", "/email-code/resend", json!({"email": user.email})).await;
    assert_eq!(resent.ok(), &code_terms());
    let code = h.code_to(&user.email);
    // The confirmation's code confirms; it is not a sign-in code.
    h.verify_code(&user.email, &code).await.refused(401, "code_invalid");
    let confirmed = h
        .call(
            "POST",
            "/email-code/verify",
            json!({"email": user.email, "code": code, "confirmation": true}),
        )
        .await
        .ok()
        .clone();
    assert!(confirmed["user"]["confirmed_at"].is_string());
    assert!(confirmed["user"]["user_metadata"].get("email_verified").is_none());
    // Confirmed, it signs in by code like any other.
    h.advance(61);
    h.ask_code(&user.email).await.ok();
    h.verify_code(&user.email, &h.code_to(&user.email)).await.ok();
    // A request that is not one.
    h.call(
        "POST",
        "/email-code/verify",
        json!({"email": user.email, "code": "123456", "confirmation": "yes"}),
    )
    .await
    .refused(400, "invalid_json");
    h.call(
        "POST",
        "/email-code/verify",
        json!({"email": "not-an-address", "code": "123456"}),
    )
    .await
    .refused(400, "invalid_request");
    h.call("POST", "/email-code/verify", json!({"code": "123456"}))
        .await
        .refused(400, "invalid_request");
    h.call("POST", "/email-code/resend", json!({}))
        .await
        .refused(400, "invalid_request");
}

// --- what a user is told of (OWASP ASVS 5.0, 6.3.5) ---------------------------------------------------------

#[tokio::test]
async fn a_sign_in_after_a_wrong_code_is_told_to_the_user_unless_the_host_turns_it_off() {
    for on in [true, false] {
        let h = harness!(|config| config.notify_after_failed_tries = on, None);
        let user = h.user(json!({})).await;
        h.ask_code(&user.email).await;
        let code = h.code_to(&user.email);
        h.verify_code(&user.email, &wrong(&code))
            .await
            .refused(401, "code_invalid");
        // A wrong code alone tells nothing: anyone who knows the address can type one.
        assert!(h.attempts_to(&user.email).is_empty());
        h.verify_code(&user.email, &code).await.ok();
        let told = if on {
            vec!["after_failed_tries email_code"]
        } else {
            Vec::new()
        };
        assert_eq!(h.attempts_to(&user.email), told);

        // A code right at the first try tells nothing more.
        h.advance(61);
        h.ask_code(&user.email).await;
        h.verify_code(&user.email, &h.code_to(&user.email)).await.ok();
        assert_eq!(h.attempts_to(&user.email), told);
    }
}

#[tokio::test]
async fn a_notice_of_an_attempt_counts_against_the_hours_allowance() {
    // One e-mail in the hour: the code's. The notice finds none left, and is dropped.
    let h = harness!(|config| config.emails_per_hour = 1, None);
    let user = h.user(json!({})).await;
    h.ask_code(&user.email).await;
    let code = h.code_to(&user.email);
    h.verify_code(&user.email, &wrong(&code)).await;
    h.verify_code(&user.email, &code).await.ok();
    assert!(h.attempts_to(&user.email).is_empty());
}
