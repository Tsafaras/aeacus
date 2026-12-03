//! The HTTP API end to end, against a real PostgreSQL: the `auth` schema made in a database of
//! the run's own, the Postgres store, a function as the claims hook, a trigger and a foreign key as a
//! host application has them. E-mail goes to an outbox and time is the tests' to move.
//!
//! Needs `AUTH_TEST_DATABASE_URL`, a superuser's URL (it makes a database): without it every test here
//! passes without running. Most of these try to break something: a link, a code or a refresh token
//! used twice, another browser's verifier, an expired link, a banned login, a password, a token
//! nobody signed, an account named by its client, more e-mail than allowed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use aeacus::core::ports::{Clock, Keys};
use aeacus::store::postgres::{self, PgFunctionHook};
use aeacus::{JwkKeys, Secret};
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use jsonwebtoken::Algorithm;
use serde_json::{Value, json};
use uuid::Uuid;

// --- the schema --------------------------------------------------------------------------------------

#[tokio::test]
async fn migrate_makes_the_schema_once() {
    let h = harness!();
    assert!(!postgres::migrate(&h.pool).await.unwrap());
    // Every table of the schema, those used and those kept for later sign-in methods.
    let all: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_tables WHERE schemaname = 'auth'")
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(all, 26);
}

// --- signing in --------------------------------------------------------------------------------------

#[tokio::test]
async fn a_link_is_e_mailed_opened_and_its_code_traded_once() {
    let h = harness!();
    let login = h.login(json!({"user_metadata": {"first_name": "Maria"}})).await;
    let (verifier, challenge) = pkce();

    assert_eq!(h.ask_link(&login.email, &challenge).await.ok(), &link_terms());
    let link = h.link_to(&login.email);
    assert!(link.starts_with("/verify?token=pkce_"), "{link}");
    assert!(link.ends_with(&format!("&type=magiclink&redirect_to={LANDING}")));
    let hash = link.split("token=pkce_").nth(1).unwrap().split('&').next().unwrap();
    assert!(hash.len() == 56 && hash.chars().all(|c| c.is_ascii_hexdigit()));

    // The link's token, posted instead of opened, is no way round the verifier.
    let posted = h
        .call(
            "POST",
            "/verify",
            json!({"type": "magiclink", "token_hash": format!("pkce_{hash}")}),
        )
        .await;
    posted.refused(403, "otp_expired");
    h.call("POST", "/verify", json!({"type": "magiclink", "token_hash": hash}))
        .await
        .refused(403, "otp_expired");

    // Opening it lands on the app's page with the code, and nothing else.
    let opened = h.open(&link).await;
    let (page, query, fragment) = opened.landing();
    assert_eq!((page.as_str(), query.len(), fragment.len()), (LANDING, 1, 0));
    assert_eq!(opened.headers["content-type"], "text/html; charset=utf-8");
    assert!(
        opened
            .text
            .starts_with("<a href=\"http://localhost:8080/auth/callback?code=")
    );
    let code = &query["code"];
    assert!(Uuid::parse_str(code).is_ok());

    // Another browser's verifier is refused, and the code is still good afterwards.
    let wrong = h.exchange(code, &pkce().0).await;
    assert_eq!(
        wrong.refused(400, "bad_code_verifier"),
        "code challenge does not match previously saved code verifier"
    );

    let session = h.exchange(code, &verifier).await.ok().clone();
    assert_eq!(session["token_type"], "bearer");
    assert_eq!(session["expires_in"], 3600);
    assert_eq!(session["user"]["email"], login.email.as_str());
    assert!(session["user"]["last_sign_in_at"].is_string());
    assert_eq!(session["refresh_token"].as_str().unwrap().len(), 12);
    let token = session["access_token"].as_str().unwrap();
    let claims = claims_of(token);
    assert_eq!(claims["exp"], session["expires_at"]);
    assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 3600);
    assert_eq!(
        (claims["iss"].as_str(), claims["aud"].as_str(), claims["sub"].as_str()),
        (Some(ISSUER), Some("authenticated"), Some(login.id.as_str()))
    );
    assert_eq!(
        (
            claims["role"].as_str(),
            claims["aal"].as_str(),
            claims["phone"].as_str()
        ),
        (Some("authenticated"), Some("aal1"), Some(""))
    );
    assert_eq!(claims["amr"][0]["method"], "magiclink");
    assert_eq!(claims["is_anonymous"], false);
    assert_eq!(
        claims["app_metadata"],
        json!({"provider": "email", "providers": ["email"]})
    );
    assert_eq!(claims["user_metadata"], json!({"email_verified": true})); // the name is the session's, not the token's
    assert_eq!(session["user"]["user_metadata"]["first_name"], "Maria");
    let header = jsonwebtoken::decode_header(token).unwrap();
    assert_eq!(
        (header.alg, header.kid.as_deref()),
        (Algorithm::ES256, Some("test-key"))
    );
    assert!(!h.keys.verify(&Secret::new(token.to_owned())).unwrap().symmetric);

    // The code is used up, and so is the link.
    assert_eq!(
        h.exchange(code, &verifier).await.refused(404, "flow_state_not_found"),
        "invalid flow state, no valid flow state found"
    );
    let (page, query, fragment) = h.open(&link).await.landing();
    let expired = HashMap::from([
        ("error".to_owned(), "access_denied".to_owned()),
        ("error_code".to_owned(), "otp_expired".to_owned()),
        (
            "error_description".to_owned(),
            "Email link is invalid or has expired".to_owned(),
        ),
    ]);
    assert_eq!((page.as_str(), &query), (LANDING, &expired));
    assert_eq!(fragment, expired);
}

#[tokio::test]
async fn a_code_is_good_only_once_its_link_was_opened_and_for_five_minutes() {
    let h = harness!();
    let login = h.login(json!({})).await;
    let (verifier, challenge) = pkce();
    h.ask_link(&login.email, &challenge).await.ok();

    // The code exists from when the link was asked for; before the link is opened it trades for nothing.
    let unopened: String = sqlx::query_scalar("SELECT auth_code FROM flow_state WHERE user_id = $1::uuid")
        .bind(&login.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    h.exchange(&unopened, &verifier)
        .await
        .refused(404, "flow_state_not_found");

    let (_, query, _) = h.open(&h.link_to(&login.email)).await.landing();
    assert_eq!(query["code"], unopened);
    h.advance(301);
    assert_eq!(
        h.exchange(&unopened, &verifier)
            .await
            .refused(422, "flow_state_expired"),
        "invalid flow state, flow state has expired"
    );

    let other = h.login(json!({})).await;
    let (code, verifier) = h.opened_link(&other).await;
    h.advance(290);
    h.exchange(&code, &verifier).await.ok();
}

#[tokio::test]
async fn a_link_lasts_fifteen_minutes_and_is_good_once() {
    let h = harness!();
    let login = h.login(json!({})).await;
    let generate = || {
        h.admin(
            "POST",
            "/admin/generate_link",
            json!({"type": "magiclink", "email": login.email, "redirect_to": LANDING}),
        )
    };

    let link = generate().await.ok().clone();
    assert_eq!(link["verification_type"], "magiclink");
    assert_eq!(link["redirect_to"], LANDING);
    assert_eq!(link["email_otp"].as_str().unwrap().len(), 6);
    let hash = link["hashed_token"].as_str().unwrap();
    assert_eq!(
        link["action_link"],
        format!("{ISSUER}/verify?token={hash}&type=magiclink&redirect_to={LANDING}")
    );
    assert_eq!(link["id"], login.id.as_str());
    h.advance(890);
    let verify = |hash: Value| h.call("POST", "/verify", json!({"type": "magiclink", "token_hash": hash}));
    verify(link["hashed_token"].clone()).await.ok();
    assert_eq!(
        verify(link["hashed_token"].clone()).await.refused(403, "otp_expired"),
        "Email link is invalid or has expired"
    );

    let late = generate().await.ok().clone();
    h.advance(901);
    verify(late["hashed_token"].clone()).await.refused(403, "otp_expired");

    // Opened in a browser, an admin's link (no PKCE) lands with the session in the fragment; once.
    let link = generate().await.ok().clone();
    let path = link["action_link"]
        .as_str()
        .unwrap()
        .strip_prefix(ISSUER)
        .unwrap()
        .to_owned();
    let (page, query, fragment) = h.open(&path).await.landing();
    let mut names: Vec<&str> = fragment.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "access_token",
            "expires_at",
            "expires_in",
            "refresh_token",
            "token_type",
            "type"
        ]
    );
    assert_eq!(
        (page.as_str(), query.len(), fragment["type"].as_str()),
        (LANDING, 0, "magiclink")
    );
    let (_, query, fragment) = h.open(&path).await.landing();
    assert_eq!((query.len(), fragment["error_code"].as_str()), (0, "otp_expired"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_or_a_code_used_twice_at_once_makes_one_session() {
    let h = harness!();
    let login = h.login(json!({})).await;
    let link = h
        .admin(
            "POST",
            "/admin/generate_link",
            json!({"type": "magiclink", "email": login.email}),
        )
        .await
        .ok()
        .clone();
    let verify = || {
        h.call(
            "POST",
            "/verify",
            json!({"type": "magiclink", "token_hash": link["hashed_token"]}),
        )
    };
    let (first, second, third) = tokio::join!(verify(), verify(), verify());
    let mut statuses = [first.status.as_u16(), second.status.as_u16(), third.status.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 403, 403]);

    h.advance(61);
    let (code, verifier) = h.opened_link(&login).await;
    let (first, second) = tokio::join!(h.exchange(&code, &verifier), h.exchange(&code, &verifier));
    let mut statuses = [first.status.as_u16(), second.status.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 404]);
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1::uuid")
        .bind(&login.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(sessions, 2);
}

#[tokio::test]
async fn a_link_is_e_mailed_to_a_confirmed_login_only() {
    let h = harness!();
    let (_, challenge) = pkce();

    // Sign-up is closed, whatever the client asks for: nothing is sent, and nothing said of it.
    let nobody = format!("nobody-{}@example.test", Uuid::new_v4().simple());
    assert_eq!(h.ask_link(&nobody, &challenge).await.ok(), &link_terms());
    let would_sign_up = h.call("POST", "/otp", json!({"email": nobody, "create_user": true}));
    assert_eq!(would_sign_up.await.ok(), &link_terms());
    let unconfirmed = h.login(json!({"email_confirm": false})).await;
    assert_eq!(h.ask_link(&unconfirmed.email, &challenge).await.ok(), &link_terms());
    assert_eq!(h.emails_to(&nobody) + h.emails_to(&unconfirmed.email), 0);
    assert_eq!(
        h.audited(&unconfirmed.id).await[1..],
        ["sign_in_request_refused:not_confirmed"]
    );
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE email = $1")
        .bind(&nobody)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(users, 0);

    // What isn't a request for a link.
    let bad_json = h.send("POST", "/otp", &[], Some("{not json")).await;
    assert!(
        bad_json
            .refused(400, "bad_json")
            .starts_with("Could not parse request body as JSON: ")
    );
    assert_eq!(
        h.call("POST", "/otp", json!({}))
            .await
            .refused(400, "validation_failed"),
        "One of email or phone must be set"
    );
    h.call("POST", "/otp", json!({"phone": "+306900000000"}))
        .await
        .refused(400, "phone_provider_disabled");
    h.call(
        "POST",
        "/otp",
        json!({"email": "a@example.test", "phone": "+306900000000"}),
    )
    .await
    .refused(400, "validation_failed");
    h.call("POST", "/otp", json!({"email": "not-an-address"}))
        .await
        .refused(400, "validation_failed");
    let half = h
        .call(
            "POST",
            "/otp",
            json!({"email": "a@example.test", "code_challenge": challenge}),
        )
        .await;
    assert_eq!(
        half.refused(400, "validation_failed"),
        "PKCE flow requires code_challenge_method and code_challenge"
    );
    let plain = json!({"email": "a@example.test", "code_challenge": challenge, "code_challenge_method": "plain"});
    h.call("POST", "/otp", plain).await.refused(400, "validation_failed");

    // The address is found whatever its case, and the link goes to the address on record.
    let login = h.login(json!({})).await;
    h.ask_link(&login.email.to_uppercase(), &challenge).await.ok();
    assert_eq!(h.emails_to(&login.email), 1);
}

#[tokio::test]
async fn e_mail_is_limited_by_address_and_by_the_hour() {
    let h = harness!(|config| config.emails_per_hour = 3, Some("public.token_hook"));
    let (_, challenge) = pkce();
    let login = h.login(json!({})).await;

    // One link to an address a minute: an e-mailed one, or an admin's.
    h.ask_link(&login.email, &challenge).await.ok();
    h.advance(1);
    h.ask_link(&login.email, &challenge).await.ok();
    // Half a second from the end of the minute is still too soon.
    *h.clock.0.lock().unwrap() += chrono::Duration::milliseconds(58_500);
    h.ask_link(&login.email, &challenge).await.ok();
    assert_eq!(h.emails_to(&login.email), 1);
    h.advance(1);
    h.ask_link(&login.email, &challenge).await.ok();
    assert_eq!(h.emails_to(&login.email), 2);
    assert_eq!(
        h.audited(&login.id).await[1..],
        [
            "sign_in_request_refused:too_soon",
            "sign_in_request_refused:too_soon",
            "sign_in_requested",
            "sign_in_requested"
        ]
    );
    let other = h.login(json!({})).await;
    h.admin(
        "POST",
        "/admin/generate_link",
        json!({"type": "magiclink", "email": other.email}),
    )
    .await
    .ok();
    h.ask_link(&other.email, &challenge).await.ok();
    assert_eq!(h.emails_to(&other.email), 0);

    // Three e-mails an hour, all addresses together; the allowance comes back one an hour.
    h.ask_link(&h.login(json!({})).await.email, &challenge).await.ok();
    let fourth = h.login(json!({})).await;
    assert_eq!(h.ask_link(&fourth.email, &challenge).await.ok(), &link_terms());
    assert_eq!(h.emails_to(&fourth.email), 0);
    h.advance(3601);
    h.ask_link(&fourth.email, &challenge).await.ok();
    assert_eq!(h.emails_to(&fourth.email), 1);
    let fifth = h.login(json!({})).await;
    h.ask_link(&fifth.email, &challenge).await.ok();
    assert_eq!(h.emails_to(&fifth.email), 0);
    assert_eq!(
        h.audited(&fifth.id).await[1..],
        ["sign_in_request_refused:hourly_limit"]
    );
}

#[tokio::test]
async fn a_mail_server_that_is_away_is_told_to_the_audit_log_alone() {
    let h = harness!();
    let login = h.login(json!({})).await;
    h.outbox.broken.store(true, Ordering::SeqCst);
    assert_eq!(h.ask_link(&login.email, &pkce().1).await.ok(), &link_terms());
    assert_eq!(h.emails_to(&login.email), 0);
    assert_eq!(h.audited(&login.id).await[1..], ["sign_in_request_refused:send_failed"]);
}

/// Whether an e-mail was sent is not for whoever asks to learn. Every way a well-formed request can
/// end is answered the same, to the byte, by link and by code, on `/otp` and on `/resend`; what truly
/// happened is in the audit log.
#[tokio::test]
async fn asking_for_an_e_mail_is_answered_the_same_whatever_becomes_of_it() {
    for mode in [aeacus::EmailSignIn::Link, aeacus::EmailSignIn::Code] {
        let h = harness!(
            |config| {
                config.email_sign_in = mode;
                config.emails_per_hour = 4;
            },
            None
        );
        let nobody = format!("nobody-{}@example.test", Uuid::new_v4().simple());
        let unconfirmed = h.login(json!({"email_confirm": false})).await;
        let banned = h.login(json!({"ban_duration": "1h"})).await;
        let (fine, hurried, unlucky, late) = (
            h.login(json!({})).await,
            h.login(json!({})).await,
            h.login(json!({})).await,
            h.login(json!({})).await,
        );
        let ask = async |path: &str, email: &str| {
            let body = json!({"type": "signup", "email": email, "create_user": false});
            let answer = h.call("POST", path, body).await;
            let mut headers: Vec<String> = answer.headers.iter().map(|header| format!("{header:?}")).collect();
            headers.sort();
            (answer.status.as_u16(), headers, answer.text)
        };
        let mut answers = Vec::new();
        answers.push(ask("/otp", &fine.email).await);
        answers.push(ask("/otp", &nobody).await);
        answers.push(ask("/otp", &unconfirmed.email).await);
        answers.push(ask("/otp", &banned.email).await);
        h.ask_code(&hurried.email).await.ok();
        answers.push(ask("/otp", &hurried.email).await);
        h.outbox.broken.store(true, Ordering::SeqCst);
        answers.push(ask("/otp", &unlucky.email).await);
        h.outbox.broken.store(false, Ordering::SeqCst);
        // The hour's four e-mails are spent (the one that failed too).
        answers.push(ask("/otp", &late.email).await);
        // A confirmation: sent, asked for too soon, and asked for by those with nothing to confirm.
        h.advance(3601);
        answers.push(ask("/resend", &unconfirmed.email).await);
        answers.push(ask("/resend", &unconfirmed.email).await);
        answers.push(ask("/resend", &fine.email).await);
        answers.push(ask("/resend", &nobody).await);

        let expected = match mode {
            aeacus::EmailSignIn::Link => link_terms(),
            aeacus::EmailSignIn::Code => code_terms(),
        };
        let headers = vec![
            format!("(\"content-length\", \"{}\")", expected.to_string().len()),
            "(\"content-type\", \"application/json\")".to_owned(),
        ];
        for answer in &answers {
            assert_eq!(answer, &(200, headers.clone(), expected.to_string()));
        }

        // What truly happened to each.
        let sent = |login: &Login| h.emails_to(&login.email);
        assert_eq!(
            [sent(&fine), sent(&banned), sent(&hurried), sent(&unconfirmed)],
            [1, 1, 1, 1]
        );
        assert_eq!(sent(&unlucky) + sent(&late) + h.emails_to(&nobody), 0);
        let refused = |reason: &str| format!("sign_in_request_refused:{reason}");
        let told = async |who: &str| h.audited(who).await.split_off(1);
        let asked = "sign_in_requested".to_owned();
        assert_eq!(told(&fine.id).await, [refused("nothing_to_confirm"), asked.clone()]);
        assert_eq!(
            h.audited(&nobody).await,
            [refused("no_login"), refused("nothing_to_confirm")]
        );
        assert_eq!(
            told(&unconfirmed.id).await,
            [refused("not_confirmed"), refused("too_soon"), asked.clone()]
        );
        assert_eq!(told(&banned.id).await, ["sign_in_requested"]);
        assert_eq!(told(&hurried.id).await, [refused("too_soon"), asked]);
        assert_eq!(told(&unlucky.id).await, [refused("send_failed")]);
        assert_eq!(told(&late.id).await, [refused("hourly_limit")]);
    }
}

/// The answer is made before the address is looked at, so no address answers slower than another: the
/// service's two calls are not `async` (they can wait for neither the store nor the mailer), and with
/// the work they leave behind not yet run, nothing has been read, written or sent.
#[tokio::test]
async fn asking_for_an_e_mail_is_answered_before_anything_is_done_about_it() {
    let h = harness!(|config| config.email_sign_in = aeacus::EmailSignIn::Code, None);
    let login = h.login(json!({})).await;
    h.later.held.store(true, Ordering::SeqCst);
    let origin = aeacus::core::audit::Origin::default();
    let request = |email: &str| serde_json::from_value(json!({"email": email})).unwrap();
    let known: Result<Value, _> = h.service.request_link(origin, request(&login.email), None, None);
    let unknown: Result<Value, _> = h
        .service
        .request_link(origin, request("nobody@example.test"), None, None);
    assert_eq!((known.unwrap(), unknown.unwrap()), (code_terms(), code_terms()));
    let resent: Result<Value, _> = h.service.resend(
        origin,
        serde_json::from_value(json!({"type": "signup", "email": login.email})).unwrap(),
        None,
        None,
    );
    assert_eq!(resent.unwrap(), code_terms());

    // Over HTTP too: answered, and nothing done yet.
    assert_eq!(h.ask_code(&login.email).await.ok(), &code_terms());
    assert_eq!(h.later.work.lock().unwrap().len(), 4);
    let stamped = || async {
        sqlx::query_scalar::<_, bool>("SELECT recovery_sent_at IS NOT NULL FROM users WHERE id = $1::uuid")
            .bind(&login.id)
            .fetch_one(&h.pool)
            .await
            .unwrap()
    };
    assert_eq!((h.emails_to(&login.email), stamped().await), (0, false));
    assert_eq!(h.audited(&login.id).await, ["login_created"]);

    // Then the work: one e-mail, the rest too soon after it.
    h.finish_work().await;
    assert_eq!((h.emails_to(&login.email), stamped().await), (1, true));
    assert_eq!(
        h.audited(&login.id).await[1..],
        [
            "sign_in_request_refused:nothing_to_confirm",
            "sign_in_request_refused:too_soon",
            "sign_in_requested"
        ]
    );
}

#[tokio::test]
async fn a_confirmation_is_resent_only_to_a_login_waiting_for_one() {
    let h = harness!();
    let login = h.login(json!({"email_confirm": false})).await;
    let (verifier, challenge) = pkce();
    let resend = |email: &str| {
        let body =
            json!({"type": "signup", "email": email, "code_challenge": challenge, "code_challenge_method": "s256"});
        h.call(
            "POST",
            "/resend?redirect_to=http%3A%2F%2Flocalhost%3A8080%2Fauth%2Fcallback",
            body,
        )
    };

    assert_eq!(resend(&login.email).await.ok(), &link_terms());
    let link = h.link_to(&login.email);
    assert!(link.contains(&format!("&type=signup&redirect_to={LANDING}")));
    assert_eq!(resend(&login.email).await.ok(), &link_terms());
    assert_eq!(h.emails_to(&login.email), 1);
    let (_, query, _) = h.open(&link).await.landing();

    // Opening it confirmed the address; its code is a session's.
    let confirmed = h
        .admin("GET", &format!("/admin/users/{}", login.id), Value::Null)
        .await
        .ok()
        .clone();
    assert!(confirmed["email_confirmed_at"].is_string());
    assert_eq!(confirmed["user_metadata"]["email_verified"], true);
    assert_eq!(confirmed["identities"][0]["identity_data"]["email_verified"], true);
    let session = h.exchange(&query["code"], &verifier).await.ok().clone();
    assert_eq!(
        claims_of(session["access_token"].as_str().unwrap())["amr"][0]["method"],
        "email/signup"
    );

    // Nothing is sent, and nothing said, to a confirmed login or to no login.
    h.advance(61);
    assert_eq!(resend(&login.email).await.ok(), &link_terms());
    assert_eq!(resend("nobody@example.test").await.ok(), &link_terms());
    assert_eq!(h.emails_to(&login.email) + h.emails_to("nobody@example.test"), 1);
    h.call("POST", "/resend", json!({"type": "sms", "phone": "+30690"}))
        .await
        .refused(400, "validation_failed");
    h.call("POST", "/resend", json!({"type": "signup"}))
        .await
        .refused(400, "validation_failed");
    h.call(
        "POST",
        "/resend",
        json!({"type": "signup", "email": "a@example.test", "phone": "+30690"}),
    )
    .await
    .refused(400, "validation_failed");
}

#[tokio::test]
async fn a_link_lands_on_an_allowed_page_or_on_the_site() {
    let h = harness!();
    let login = h.login(json!({})).await;
    let generate = |redirect: &str| {
        h.admin(
            "POST",
            "/admin/generate_link",
            json!({"type": "magiclink", "email": login.email, "redirect_to": redirect}),
        )
    };

    let allowed = generate("https://app.example.test/auth/callback").await.ok().clone();
    assert_eq!(allowed["redirect_to"], "https://app.example.test/auth/callback");
    let foreign = generate("https://elsewhere.example/auth/callback").await.ok().clone();
    assert_eq!(foreign["redirect_to"], SITE);
    assert!(!foreign["action_link"].as_str().unwrap().contains("elsewhere.example"));

    // A link tampered with to land elsewhere lands on the site; so does one asked for from elsewhere.
    let allowed = generate("https://app.example.test/auth/callback").await.ok().clone();
    let path = allowed["action_link"].as_str().unwrap().strip_prefix(ISSUER).unwrap();
    let tampered = path.replace(
        "https://app.example.test/auth/callback",
        "https://elsewhere.example/steal",
    );
    let (page, _, fragment) = h.open(&tampered).await.landing();
    assert_eq!(page, SITE);
    assert!(fragment.contains_key("access_token"));
    h.advance(61);
    let asked = json!({"email": login.email, "create_user": false});
    h.call(
        "POST",
        "/otp?redirect_to=https%3A%2F%2Felsewhere.example%2Fsteal",
        asked.clone(),
    )
    .await
    .ok();
    assert!(h.link_to(&login.email).ends_with(&format!("&redirect_to={SITE}")));
    // The page the request came from, when the request names none.
    h.advance(61);
    h.send("POST", "/otp", &[("referer", LANDING)], Some(&asked.to_string()))
        .await
        .ok();
    assert!(h.link_to(&login.email).ends_with(&format!("&redirect_to={LANDING}")));
}

#[tokio::test]
async fn a_link_that_can_t_be_verified_is_refused_in_words() {
    let h = harness!();
    let verify = |body: Value| h.call("POST", "/verify", body);
    assert_eq!(
        verify(json!({"token_hash": "x"}))
            .await
            .refused(400, "validation_failed"),
        "Verify requires a verification type"
    );
    verify(json!({"type": "magiclink"}))
        .await
        .refused(400, "validation_failed");
    // Where sign-in is by link, a code is not taken (tests/codes.rs is where it is).
    let by_code = verify(json!({"type": "email", "email": "a@example.test", "token": "123456"})).await;
    assert_eq!(
        by_code.refused(422, "otp_disabled"),
        "Sign-in by e-mailed code is not enabled"
    );
    let with_both = verify(json!({"type": "magiclink", "token_hash": "x", "email": "a@example.test"})).await;
    assert_eq!(
        with_both.refused(400, "validation_failed"),
        "Only the token_hash and type should be provided"
    );
    verify(json!({"type": "email", "token": "123456", "token_hash": "x"}))
        .await
        .refused(400, "validation_failed");
    verify(json!({"type": "sms", "token_hash": "x"}))
        .await
        .refused(400, "validation_failed");
    verify(json!({"type": "magiclink", "token_hash": "never-given"}))
        .await
        .refused(403, "otp_expired");
    h.send("POST", "/verify", &[], Some("{not json"))
        .await
        .refused(400, "bad_json");

    h.open("/verify?token=abc").await.refused(400, "validation_failed");
    h.open("/verify?type=magiclink").await.refused(400, "validation_failed");
    let (page, query, fragment) = h.open("/verify?token=abc&type=nope").await.landing();
    assert_eq!(
        (
            page.as_str(),
            query.len(),
            fragment["error"].as_str(),
            fragment["error_code"].as_str()
        ),
        (SITE, 0, "invalid_request", "validation_failed")
    );
    let (_, query, fragment) = h.open("/verify?token=pkce_abc&type=magiclink").await.landing();
    assert_eq!(
        (query["error_code"].as_str(), fragment["error"].as_str()),
        ("otp_expired", "access_denied")
    );

    // A link whose flow is gone lands refused, and is not used up by that.
    let login = h.login(json!({})).await;
    h.ask_link(&login.email, &pkce().1).await.ok();
    sqlx::query("DELETE FROM flow_state WHERE user_id = $1::uuid")
        .bind(&login.id)
        .execute(&h.pool)
        .await
        .unwrap();
    let (_, query, _) = h.open(&h.link_to(&login.email)).await.landing();
    assert_eq!(
        (query["error"].as_str(), query["error_code"].as_str()),
        ("invalid_request", "flow_state_not_found")
    );
    let tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM one_time_tokens WHERE user_id = $1::uuid")
        .bind(&login.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(tokens, 1);
}

// --- renewing a session ------------------------------------------------------------------------------

#[tokio::test]
async fn a_session_is_renewed_and_its_refresh_token_replaced() {
    let h = harness!();
    let login = h.login(json!({})).await;
    let session = h.sign_in(&login).await;
    let before = claims_of(session["access_token"].as_str().unwrap());
    assert_eq!(before["amr"][0]["method"], "otp");

    h.advance(5);
    let renewed = h.refresh(&session["refresh_token"]).await.ok().clone();
    assert_ne!(renewed["refresh_token"], session["refresh_token"]);
    let after = claims_of(renewed["access_token"].as_str().unwrap());
    assert_eq!(after["session_id"], before["session_id"]);
    assert_eq!(after["amr"], before["amr"]);
    assert_eq!(after["iat"].as_i64().unwrap(), before["iat"].as_i64().unwrap() + 5);
    assert_eq!(renewed["user"]["id"], login.id.as_str());
    h.refresh(&renewed["refresh_token"]).await.ok();

    // What was never a refresh token.
    let unknown = h.refresh(&json!("abcdefghijkl")).await;
    assert_eq!(
        unknown.refused(400, "refresh_token_not_found"),
        "Invalid Refresh Token: Refresh Token Not Found"
    );
    for malformed in [
        json!("never-given"),
        json!(""),
        json!("ABCDEFGHIJKL"),
        json!("abcdefghijklm"),
        Value::Null,
    ] {
        assert_eq!(
            h.refresh(&malformed).await.refused(400, "validation_failed"),
            "Refresh token is not valid"
        );
    }
    h.send("POST", "/token?grant_type=refresh_token", &[], Some("{not json"))
        .await
        .refused(400, "bad_json");
}

#[tokio::test]
async fn a_refresh_token_sent_again_renews_only_as_an_answer_lost() {
    let h = harness!();
    let login = h.login(json!({})).await;
    let session = h.sign_in(&login).await;

    // Twice within the interval: the same new refresh token, and a token each.
    let first = h.refresh(&session["refresh_token"]).await.ok().clone();
    let second = h.refresh(&session["refresh_token"]).await.ok().clone();
    assert_eq!(second["refresh_token"], first["refresh_token"]);
    // The parent of the current token still renews after the interval: its answer may have been lost.
    h.advance(11);
    let again = h.refresh(&session["refresh_token"]).await.ok().clone();
    assert_eq!(again["refresh_token"], first["refresh_token"]);

    // A token two renewals old, after the interval: refused, and the session's renewals end.
    let third = h.refresh(&first["refresh_token"]).await.ok().clone();
    h.advance(11);
    let reused = h.refresh(&session["refresh_token"]).await;
    assert_eq!(
        reused.refused(400, "refresh_token_already_used"),
        "Invalid Refresh Token: Already Used"
    );
    let live: i64 = sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE user_id = $1 AND NOT revoked")
        .bind(&login.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(live, 0);
    h.advance(11);
    h.refresh(&third["refresh_token"])
        .await
        .refused(400, "refresh_token_already_used");
    h.refresh(&first["refresh_token"])
        .await
        .refused(400, "refresh_token_already_used");
    // The access token already issued lasts its hour.
    h.as_user(
        third["access_token"].as_str().unwrap(),
        "PUT",
        "/user",
        json!({"data": {}}),
    )
    .await
    .ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn renewals_racing_get_the_same_refresh_token() {
    let h = harness!();
    let login = h.login(json!({})).await;
    let session = h.sign_in(&login).await;
    let token = &session["refresh_token"];
    let (a, b, c, d) = tokio::join!(h.refresh(token), h.refresh(token), h.refresh(token), h.refresh(token));
    let issued: Vec<Value> = [a, b, c, d]
        .iter()
        .map(|answer| answer.ok()["refresh_token"].clone())
        .collect();
    assert!(issued.iter().all(|token| token == &issued[0]), "{issued:?}");
    let live: i64 = sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE user_id = $1 AND NOT revoked")
        .bind(&login.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(live, 1);
}

// --- who may not sign in -----------------------------------------------------------------------------

#[tokio::test]
async fn a_banned_login_keeps_no_session_and_gets_no_new_one() {
    let h = harness!();
    let login = h.login(json!({})).await;
    let session = h.sign_in(&login).await;
    let token = session["access_token"].as_str().unwrap();
    h.advance(61);
    let (code, verifier) = h.opened_link(&login).await;

    let banned = h
        .admin(
            "PUT",
            &format!("/admin/users/{}", login.id),
            json!({"ban_duration": "1h"}),
        )
        .await
        .ok()
        .clone();
    assert!(banned["banned_until"].is_string());

    assert_eq!(
        h.refresh(&session["refresh_token"]).await.refused(400, "user_banned"),
        "Invalid Refresh Token: User Banned"
    );
    assert_eq!(
        h.as_user(token, "PUT", "/user", json!({"data": {}}))
            .await
            .refused(403, "user_banned"),
        "User is banned"
    );
    h.as_user(token, "POST", "/logout?scope=local", Value::Null)
        .await
        .refused(403, "user_banned");
    // The code of a link opened before the ban.
    h.exchange(&code, &verifier).await.refused(403, "user_banned");
    // A link, even an admin's: refused when verified, and when opened.
    let link = h
        .admin(
            "POST",
            "/admin/generate_link",
            json!({"type": "magiclink", "email": login.email}),
        )
        .await
        .ok()
        .clone();
    h.call(
        "POST",
        "/verify",
        json!({"type": "magiclink", "token_hash": link["hashed_token"]}),
    )
    .await
    .refused(403, "user_banned");
    let (page, query, fragment) = h
        .open(link["action_link"].as_str().unwrap().strip_prefix(ISSUER).unwrap())
        .await
        .landing();
    assert_eq!(
        (
            page.as_str(),
            query.len(),
            fragment["error_code"].as_str(),
            fragment["error_description"].as_str()
        ),
        (SITE, 0, "user_banned", "User is banned")
    );
    // It is still e-mailed a link, which lands refused: asking tells nobody of the ban.
    h.advance(61);
    h.ask_link(&login.email, &pkce().1).await.ok();
    let (_, query, _) = h.open(&h.link_to(&login.email)).await.landing();
    assert_eq!(query["error_code"], "user_banned");
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1::uuid")
        .bind(&login.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(sessions, 1);

    // The ban over, or lifted, it signs in again.
    h.admin(
        "PUT",
        &format!("/admin/users/{}", login.id),
        json!({"ban_duration": "none"}),
    )
    .await
    .ok();
    h.refresh(&session["refresh_token"]).await.ok();
    h.admin(
        "PUT",
        &format!("/admin/users/{}", login.id),
        json!({"ban_duration": "1h"}),
    )
    .await
    .ok();
    h.advance(3601);
    h.sign_in(&login).await;
}

#[tokio::test]
async fn a_password_gets_no_token() {
    let h = harness!();
    // A password given when the login is made is thrown away.
    let login = h.login(json!({"password": "a-password-nobody-keeps"})).await;
    let stored: Option<String> = sqlx::query_scalar("SELECT encrypted_password FROM users WHERE id = $1::uuid")
        .bind(&login.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(stored.as_deref(), Some(""));

    // One refusal, to the byte, for a login and for an address nobody has: the hook, which would
    // refuse a login's password in words of its own, is not asked.
    let answered = h
        .call(
            "POST",
            "/token?grant_type=password",
            json!({"email": login.email, "password": "a-password-nobody-keeps"}),
        )
        .await;
    assert_eq!(
        answered.refused(400, "invalid_credentials"),
        "Invalid login credentials"
    );
    let nobody = h
        .call(
            "POST",
            "/token?grant_type=password",
            json!({"email": "nobody@example.test", "password": "x"}),
        )
        .await;
    assert_eq!(
        (nobody.status, &nobody.headers, &nobody.text),
        (answered.status, &answered.headers, &answered.text)
    );
    h.call("POST", "/token?grant_type=password", json!({"password": "x"}))
        .await
        .refused(400, "validation_failed");
    h.call(
        "POST",
        "/token?grant_type=password",
        json!({"email": "a@b.c", "phone": "+30", "password": "x"}),
    )
    .await
    .refused(400, "validation_failed");
    assert_eq!(
        h.call("POST", "/token?grant_type=id_token", json!({}))
            .await
            .refused(400, "invalid_credentials"),
        "unsupported_grant_type"
    );
    h.call("POST", "/token", json!({}))
        .await
        .refused(400, "invalid_credentials");
    let sessions: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions WHERE user_id = $1::uuid")
        .bind(&login.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
}

// --- a login's own calls -----------------------------------------------------------------------------

#[tokio::test]
async fn a_token_nobody_signed_is_nobody_s() {
    let h = harness!();
    let login = h.login(json!({})).await;
    let session = h.sign_in(&login).await;
    let token = session["access_token"].as_str().unwrap();
    let claims = claims_of(token);
    let parts: Vec<&str> = token.split('.').collect();
    let h = &h;
    let put = |bearer: String| async move {
        h.as_user(&bearer, "PUT", "/user", json!({"data": {"hacked": true}}))
            .await
    };
    let encoded = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());

    let none = h.send("PUT", "/user", &[], Some("{}")).await;
    assert_eq!(
        none.refused(401, "no_authorization"),
        "This endpoint requires a valid Bearer token"
    );
    h.send("PUT", "/user", &[("authorization", token)], Some("{}"))
        .await
        .refused(401, "no_authorization");
    h.send("POST", "/logout", &[("authorization", "Basic abc")], None)
        .await
        .refused(401, "no_authorization");

    let garbage = put("no-token".to_owned()).await;
    assert_eq!(
        garbage.refused(403, "bad_jwt"),
        "invalid JWT: unable to parse or verify signature, token is malformed: token contains an invalid number of segments"
    );
    // The login's own claims: signed with the shared secret, with the published key as a secret, unsigned,
    // signed by another key under ours' name, or changed after signing.
    let published = h.keys.jwks()["keys"][0].to_string();
    let stranger = JwkKeys::from_json(&Secret::new(STRANGER_JWKS.to_owned()), None).unwrap();
    let mut longer = claims.clone();
    longer["exp"] = json!(claims["exp"].as_i64().unwrap() + 86_400);
    let forgeries = [
        hs256(ADMIN_SECRET, &claims),
        hs256(&published, &claims),
        format!(
            "{}.{}.",
            encoded(json!({"alg": "none", "kid": "test-key", "typ": "JWT"})),
            parts[1]
        ),
        format!("{}.{}.", parts[0], parts[1]),
        stranger.sign(claims.as_object().unwrap()).unwrap().into_inner(),
        format!("{}.{}.{}", parts[0], encoded(longer), parts[2]),
        format!(
            "{}.{}.{}",
            encoded(json!({"alg": "HS256", "kid": "test-key", "typ": "JWT"})),
            parts[1],
            parts[2]
        ),
    ];
    for forged in forgeries {
        let refused = put(forged.clone()).await;
        assert!(
            refused
                .refused(403, "bad_jwt")
                .starts_with("invalid JWT: unable to parse or verify signature"),
            "{forged}"
        );
    }
    // The admin key is no login's token either.
    put(h.admin_key()).await.refused(403, "bad_jwt");
    let unhacked = h
        .admin("GET", &format!("/admin/users/{}", login.id), Value::Null)
        .await
        .ok()
        .clone();
    assert!(unhacked["user_metadata"].get("hacked").is_none());

    // Its hour over, the token is refused; the refresh token outlives it.
    h.advance(3599);
    put(token.to_owned()).await.ok();
    h.advance(2);
    let expired = put(token.to_owned()).await;
    assert_eq!(
        expired.refused(403, "bad_jwt"),
        "invalid JWT: unable to parse or verify signature, token has invalid claims: token is expired"
    );
    let renewed = h.refresh(&session["refresh_token"]).await.ok().clone();

    // A token of ours for a login that is gone.
    h.admin("DELETE", &format!("/admin/users/{}", login.id), Value::Null)
        .await
        .ok();
    let gone = put(renewed["access_token"].as_str().unwrap().to_owned()).await;
    assert_eq!(
        gone.refused(403, "user_not_found"),
        "User from sub claim in JWT does not exist"
    );
}

#[tokio::test]
async fn metadata_is_saved_over_the_keys_held_and_nothing_else_is_the_client_s() {
    let h = harness!();
    let login = h
        .login(json!({"user_metadata": {"first_name": "Maria", "last_name": "Pappa"}}))
        .await;
    let session = h.sign_in(&login).await;
    let token = session["access_token"].as_str().unwrap();
    let put = |body: Value| h.as_user(token, "PUT", "/user", body);

    let chosen = put(json!({"data": {"account_role": "student"}})).await.ok().clone();
    assert_eq!(
        chosen["user_metadata"],
        json!({"account_role": "student", "email_verified": true, "first_name": "Maria", "last_name": "Pappa"})
    );
    let renamed = put(json!({"data": {"first_name": "Eleni", "last_name": null}}))
        .await
        .ok()
        .clone();
    assert_eq!(
        renamed["user_metadata"],
        json!({"account_role": "student", "email_verified": true, "first_name": "Eleni"})
    );
    assert_eq!(put(json!({})).await.ok()["user_metadata"], renamed["user_metadata"]);
    assert_eq!(put(json!({"data": {}})).await.ok()["id"], login.id.as_str());

    // The host application's trigger refuses: PostgreSQL's error, in a shape of its own.
    let long = put(json!({"data": {"first_name": "x".repeat(201)}})).await;
    assert_eq!(long.status.as_u16(), 500);
    assert_eq!(
        long.body,
        json!({"code": "23514", "message": "a name is 200 characters at most"})
    );
    assert_eq!(long.headers["x-auth-error-code"], "unexpected_failure");
    assert_eq!(put(json!({})).await.ok()["user_metadata"]["first_name"], "Eleni");

    // Its address, a password, another login's rows: not the client's to write.
    for body in [
        json!({"email": "other@example.test"}),
        json!({"password": "a-new-password"}),
        json!({"phone": "+30690"}),
    ] {
        put(body).await.refused(400, "validation_failed");
    }
    h.send(
        "PUT",
        "/user",
        &[("authorization", &format!("Bearer {token}"))],
        Some("{not json"),
    )
    .await
    .refused(400, "bad_json");
    let row: (String, Option<String>) =
        sqlx::query_as("SELECT email, encrypted_password FROM users WHERE id = $1::uuid")
            .bind(&login.id)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(row, (login.email.clone(), Some(String::new())));
}

#[tokio::test]
async fn a_session_is_for_the_role_its_client_named_and_the_hook_accepted() {
    let h = harness!();
    let login = h.login(json!({"user_metadata": {"first_name": "Maria"}})).await;
    let student = h.add_account(&login, "student").await;
    let claims = |session: &Value| claims_of(session["access_token"].as_str().unwrap());
    let account = |claims: &Value| {
        let named = |name: &str| claims[name].as_str().map(str::to_owned);
        (named("account_id"), named("account_role"))
    };

    // No role named: a session for no account, whatever the client wrote into its metadata.
    let unnamed = h.sign_in(&login).await;
    let forged = "00000000-0000-4000-8000-000000000001";
    let data = json!({"data": {"account_id": forged, "account_role": "student"}});
    h.as_user(unnamed["access_token"].as_str().unwrap(), "PUT", "/user", data)
        .await
        .ok();
    let unnamed = h.refresh(&unnamed["refresh_token"]).await.ok().clone();
    assert_eq!(account(&claims(&unnamed)), (None, None));
    assert_eq!(claims(&unnamed)["user_metadata"]["account_id"], forged);

    // Named as the session is made: the hook's account of it, at every renewal too.
    let as_student = h.sign_in_as(&login, "student").await.ok().clone();
    let held = (Some(student.clone()), Some("student".to_owned()));
    assert_eq!(account(&claims(&as_student)), held);
    let as_student = h.refresh(&as_student["refresh_token"]).await.ok().clone();
    assert_eq!(account(&claims(&as_student)), held);

    // A role the login has no account of: the hook's refusal, and no session. Not a role's name: ours.
    let refused = h.sign_in_as(&login, "teacher").await;
    assert_eq!(refused.refused(403, "hook_refused"), "No account of this role");
    h.sign_in_as(&login, "Teacher!").await.refused(400, "validation_failed");

    // Refused at a renewal, the session keeps its refresh token and its role.
    h.refresh_as(&as_student["refresh_token"], "teacher")
        .await
        .refused(403, "hook_refused");
    let as_student = h.refresh(&as_student["refresh_token"]).await.ok().clone();
    assert_eq!(account(&claims(&as_student)), held);

    // Named at a renewal, once the login has the account: this session's from then on, and no other's.
    let teacher = h.add_account(&login, "teacher").await;
    let other = h.sign_in_as(&login, "student").await.ok().clone();
    let as_teacher = h.refresh_as(&as_student["refresh_token"], "teacher").await.ok().clone();
    let taught = (Some(teacher), Some("teacher".to_owned()));
    assert_eq!(account(&claims(&as_teacher)), taught);
    let as_teacher = h.refresh(&as_teacher["refresh_token"]).await.ok().clone();
    assert_eq!(account(&claims(&as_teacher)), taught);
    let other = h.refresh(&other["refresh_token"]).await.ok().clone();
    assert_eq!(account(&claims(&other)), held);
    let unnamed = h.refresh(&unnamed["refresh_token"]).await.ok().clone();
    assert_eq!(account(&claims(&unnamed)), (None, None));

    // Names stay out of every token.
    for session in [&unnamed, &as_student, &as_teacher, &other] {
        let claims = claims(session).to_string();
        assert!(!claims.contains("Maria") && !claims.contains("first_name"));
    }
    // What was named is in the audit log.
    let audit = h.audit(&login.id).await;
    let named = |action: &str| {
        let roles = audit.iter().filter(|entry| entry["action"] == action);
        roles
            .filter_map(|entry| entry["account_role"].as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(named("signed_in"), ["student", "student"]);
    assert_eq!(named("token_refreshed"), ["teacher"]);
}

#[tokio::test]
async fn a_link_s_code_is_traded_for_a_session_of_the_role_named() {
    let h = harness!();
    let login = h.login(json!({})).await;
    let account = h.add_account(&login, "student").await;
    let (code, verifier) = h.opened_link(&login).await;
    let body = json!({"auth_code": code, "code_verifier": verifier, "account_role": "student"});
    let session = h.call("POST", "/token?grant_type=pkce", body).await.ok().clone();
    let claims = claims_of(session["access_token"].as_str().unwrap());
    assert_eq!(
        (&claims["account_id"], &claims["account_role"]),
        (&json!(account), &json!("student"))
    );
}

#[tokio::test]
async fn a_hook_cannot_take_a_token_over_or_leave_it_empty() {
    for function in [
        "public.hook_takes_over",
        "public.hook_says_nothing",
        "public.hook_breaks",
    ] {
        let h = harness!(|_| {}, Some(function));
        let login = h.login(json!({})).await;
        let link = h
            .admin(
                "POST",
                "/admin/generate_link",
                json!({"type": "magiclink", "email": login.email}),
            )
            .await
            .ok()
            .clone();
        let verify = h
            .call(
                "POST",
                "/verify",
                json!({"type": "magiclink", "token_hash": link["hashed_token"]}),
            )
            .await;
        assert_eq!(verify.status.as_u16(), 500, "{function}: {}", verify.text);
        assert!(!verify.text.contains("access_token"));
        // Nothing was used up or made by the attempt.
        let left: (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM sessions WHERE user_id = $1::uuid), (SELECT count(*) FROM one_time_tokens WHERE user_id = $1::uuid)",
        )
        .bind(&login.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
        assert_eq!(left, (0, 1), "{function}");
    }
    let pool = postgres::connect(database_url().unwrap(), 1).await.unwrap();
    for name in ["hook", "public.hook; DROP TABLE users", "public.\"hook\"", "a.b.c"] {
        assert!(PgFunctionHook::new(pool.clone(), name).is_err(), "{name}");
    }
}

#[tokio::test]
async fn signing_out_ends_this_session_the_others_or_all() {
    let h = harness!();
    let login = h.login(json!({})).await;
    let (here, elsewhere, third) = (
        h.sign_in(&login).await,
        h.sign_in(&login).await,
        h.sign_in(&login).await,
    );
    let token = |session: &Value| session["access_token"].as_str().unwrap().to_owned();
    let gone = "Session from session_id claim in JWT does not exist";

    let signed_out = h
        .as_user(&token(&here), "POST", "/logout?scope=local", Value::Null)
        .await;
    assert_eq!(
        (signed_out.status, signed_out.text.as_str()),
        (StatusCode::NO_CONTENT, "")
    );
    assert_eq!(
        h.refresh(&here["refresh_token"])
            .await
            .refused(400, "refresh_token_not_found"),
        "Invalid Refresh Token: Refresh Token Not Found"
    );
    assert_eq!(
        h.as_user(&token(&here), "PUT", "/user", json!({}))
            .await
            .refused(403, "session_not_found"),
        gone
    );
    h.as_user(&token(&here), "POST", "/logout?scope=local", Value::Null)
        .await
        .refused(403, "session_not_found");
    h.refresh(&elsewhere["refresh_token"]).await.ok();

    h.as_user(&token(&elsewhere), "POST", "/logout?scope=nowhere", Value::Null)
        .await
        .refused(400, "validation_failed");
    assert_eq!(
        h.as_user(&token(&elsewhere), "POST", "/logout?scope=others", Value::Null)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    h.as_user(&token(&third), "PUT", "/user", json!({}))
        .await
        .refused(403, "session_not_found");
    h.as_user(&token(&elsewhere), "PUT", "/user", json!({})).await.ok();
    let fourth = h.sign_in(&login).await;
    assert_eq!(
        h.as_user(&token(&fourth), "POST", "/logout", Value::Null).await.status,
        StatusCode::NO_CONTENT
    );
    h.as_user(&token(&elsewhere), "PUT", "/user", json!({}))
        .await
        .refused(403, "session_not_found");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM refresh_tokens WHERE user_id = $1")
        .bind(&login.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

// --- the admin's calls -------------------------------------------------------------------------------

#[tokio::test]
async fn only_an_admin_key_is_an_admin() {
    let h = harness!();
    let login = h.login(json!({})).await;
    let session = h.sign_in(&login).await;
    let h = &h;
    let list = |bearer: String| async move { h.as_user(&bearer, "GET", "/admin/users?per_page=1", Value::Null).await };
    let far = h.clock.now().timestamp() + 3600;

    let none = h
        .send("GET", "/admin/users?per_page=1", &[("apikey", &h.admin_key())], None)
        .await;
    assert_eq!(
        none.refused(401, "no_authorization"),
        "This endpoint requires a valid Bearer token"
    );
    // A login's token, whatever its metadata says.
    let token = session["access_token"].as_str().unwrap();
    h.as_user(token, "PUT", "/user", json!({"data": {"role": "service_role"}}))
        .await
        .ok();
    let renewed = h.refresh(&session["refresh_token"]).await.ok().clone();
    assert_eq!(
        list(renewed["access_token"].as_str().unwrap().to_owned())
            .await
            .refused(403, "not_admin"),
        "User not allowed"
    );
    // The role without the secret, the secret without the role, a key past its time.
    list(hs256(
        "another-secret-of-thirty-two-bytes-or-more",
        &json!({"role": "service_role", "exp": far}),
    ))
    .await
    .refused(403, "bad_jwt");
    list(hs256(ADMIN_SECRET, &json!({"role": "authenticated", "exp": far})))
        .await
        .refused(403, "not_admin");
    list(hs256(ADMIN_SECRET, &json!({"exp": far})))
        .await
        .refused(403, "not_admin");
    list(hs256(ADMIN_SECRET, &json!({"role": "service_role", "exp": far - 7200})))
        .await
        .refused(403, "bad_jwt");
    for (method, path) in [
        ("POST", "/admin/users"),
        ("POST", "/admin/generate_link"),
        ("GET", "/admin/users/x"),
        ("PUT", "/admin/users/x"),
        ("DELETE", "/admin/users/x"),
    ] {
        h.as_user(token, method, path, json!({}))
            .await
            .refused(403, "not_admin");
    }

    let listed = list(h.admin_key()).await.ok().clone();
    assert_eq!(
        (listed["aud"].as_str(), listed["users"].as_array().unwrap().len()),
        (Some("authenticated"), 1)
    );
    assert!(listed["users"][0]["identities"].is_null());
    // A key with no `exp` at all, as some are made.
    list(hs256(ADMIN_SECRET, &json!({"role": "service_role"}))).await.ok();
    h.admin("GET", "/admin/users?per_page=many", Value::Null)
        .await
        .refused(400, "validation_failed");
    h.admin("GET", "/admin/users?page=2&per_page=100000", Value::Null)
        .await
        .ok();
}

#[tokio::test]
async fn an_admin_makes_changes_and_deletes_logins() {
    let h = harness!();
    let email = format!("Admin-Made-{}@Example.Test", Uuid::new_v4().simple());
    let body = json!({"email": email, "email_confirm": true, "user_metadata": {"first_name": "Maria"}});

    let created = h.admin("POST", "/admin/users", body.clone()).await.ok().clone();
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["email"], email.to_lowercase());
    assert_eq!(
        (
            created["aud"].as_str(),
            created["role"].as_str(),
            created["phone"].as_str()
        ),
        (Some("authenticated"), Some("authenticated"), Some(""))
    );
    assert!(created["email_confirmed_at"].is_string() && created.get("confirmed_at").is_none());
    assert_eq!(
        created["user_metadata"],
        json!({"email_verified": true, "first_name": "Maria"})
    );
    assert_eq!(
        created["app_metadata"],
        json!({"provider": "email", "providers": ["email"]})
    );
    let identity = &created["identities"][0];
    assert_eq!(
        (
            identity["id"].as_str(),
            identity["provider"].as_str(),
            identity["email"].as_str()
        ),
        (Some(id.as_str()), Some("email"), Some(email.to_lowercase().as_str()))
    );
    assert_eq!(
        identity["identity_data"],
        json!({"email": email.to_lowercase(), "email_verified": false, "phone_verified": false, "sub": id})
    );
    // The row's token columns are empty, not NULL.
    let row: (String, String, String, String, Uuid) = sqlx::query_as(
        "SELECT confirmation_token, recovery_token, email_change_token_new, email_change, instance_id FROM users WHERE id = $1::uuid",
    )
    .bind(&id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(
        row,
        (String::new(), String::new(), String::new(), String::new(), Uuid::nil())
    );

    // The address is taken, in any case.
    let taken = h.admin("POST", "/admin/users", body.clone()).await;
    assert_eq!(
        taken.refused(422, "email_exists"),
        "A user with this email address has already been registered"
    );
    let shouted = json!({"email": email.to_uppercase()});
    h.admin("POST", "/admin/users", shouted)
        .await
        .refused(422, "email_exists");
    h.admin("POST", "/admin/users", json!({}))
        .await
        .refused(400, "validation_failed");
    h.admin("POST", "/admin/users", json!({"phone": "+30690"}))
        .await
        .refused(400, "phone_provider_disabled");
    h.admin(
        "POST",
        "/admin/users",
        json!({"email": "x@example.test", "ban_duration": "a while"}),
    )
    .await
    .refused(400, "validation_failed");
    let key = format!("Bearer {}", h.admin_key());
    let as_admin = [("authorization", key.as_str())];
    h.send("POST", "/admin/users", &as_admin, Some("{not json"))
        .await
        .refused(400, "bad_json");

    // Found, changed.
    let path = format!("/admin/users/{id}");
    assert_eq!(
        h.admin("GET", &path, Value::Null).await.ok()["confirmed_at"],
        created["email_confirmed_at"]
    );
    let changed = h.admin("PUT", &path, json!({"user_metadata": {"first_name": "Eleni", "last_name": "Pappa"}, "app_metadata": {"plan": "free"}, "role": "authenticated"})).await.ok().clone();
    assert_eq!(
        changed["user_metadata"],
        json!({"email_verified": true, "first_name": "Eleni", "last_name": "Pappa"})
    );
    assert_eq!(changed["app_metadata"]["plan"], "free");
    h.admin("PUT", &path, json!({"email": "other@example.test"}))
        .await
        .refused(400, "validation_failed");
    h.admin("PUT", &path, json!({"ban_duration": "soon"}))
        .await
        .refused(400, "validation_failed");
    let long = h
        .admin("PUT", &path, json!({"user_metadata": {"first_name": "x".repeat(201)}}))
        .await;
    assert_eq!((long.status.as_u16(), long.body["code"].as_str()), (500, Some("23514")));
    let unconfirmed = h.login(json!({"email_confirm": false})).await;
    let confirmed = h
        .admin(
            "PUT",
            &format!("/admin/users/{}", unconfirmed.id),
            json!({"email_confirm": true}),
        )
        .await
        .ok()
        .clone();
    assert!(confirmed["email_confirmed_at"].is_string());
    for missing in [
        "/admin/users/not-a-uuid",
        "/admin/users/00000000-0000-4000-8000-00000000dead",
    ] {
        for method in ["GET", "PUT", "DELETE"] {
            assert_eq!(
                h.admin(method, missing, json!({})).await.status.as_u16(),
                404,
                "{method} {missing}"
            );
        }
    }

    // A link for a login only, of the one kind.
    h.admin(
        "POST",
        "/admin/generate_link",
        json!({"type": "magiclink", "email": "nobody@example.test"}),
    )
    .await
    .refused(404, "user_not_found");
    h.admin(
        "POST",
        "/admin/generate_link",
        json!({"type": "signup", "email": email}),
    )
    .await
    .refused(400, "validation_failed");
    h.admin("POST", "/admin/generate_link", json!({"type": "magiclink"}))
        .await
        .refused(400, "validation_failed");

    // Deleted with everything of it, unless the host application holds on to it.
    let login = Login {
        id: id.clone(),
        email: email.to_lowercase(),
    };
    h.sign_in(&login).await;
    h.add_account(&login, "student").await;
    sqlx::query("INSERT INTO public.keepers (auth_user_id) VALUES ($1::uuid)")
        .bind(&id)
        .execute(&h.pool)
        .await
        .unwrap();
    let held = h.admin("DELETE", &path, Value::Null).await;
    assert_eq!(held.status.as_u16(), 500);
    // foreign_key_violation, or since PostgreSQL 18 restrict_violation.
    assert!(["23503", "23001"].contains(&held.body["code"].as_str().unwrap()));
    assert!(
        held.body["message"]
            .as_str()
            .unwrap()
            .contains("keepers_auth_user_id_fkey")
    );
    assert!(held.body["detail"].as_str().unwrap().contains(&id));
    h.send("DELETE", &path, &as_admin, None).await;
    sqlx::query("DELETE FROM public.keepers")
        .execute(&h.pool)
        .await
        .unwrap();
    h.admin("DELETE", &path, json!({"should_soft_delete": true}))
        .await
        .refused(400, "validation_failed");
    assert_eq!(
        h.admin("DELETE", &path, json!({"should_soft_delete": false}))
            .await
            .ok(),
        &json!({})
    );
    let left: (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM users WHERE id = $1::uuid), (SELECT count(*) FROM identities WHERE user_id = $1::uuid), \
         (SELECT count(*) FROM sessions WHERE user_id = $1::uuid), (SELECT count(*) FROM public.accounts WHERE auth_user_id = $1::uuid)",
    )
    .bind(&id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(left, (0, 0, 0, 0));
    assert_eq!(
        h.admin("DELETE", &path, Value::Null)
            .await
            .refused(404, "user_not_found"),
        "User not found"
    );
}

// --- what anyone may read ----------------------------------------------------------------------------

// --- the audit log -----------------------------------------------------------------------------------

#[tokio::test]
async fn what_matters_to_security_leaves_an_audit_entry() {
    let h = harness!();
    let login = h.login(json!({})).await;
    let (verifier, challenge) = pkce();

    // Asked for a link, too soon for another, and for an address nobody has.
    h.ask_link(&login.email, &challenge).await.ok();
    h.ask_link(&login.email, &challenge).await.ok();
    let stranger = format!("nobody-{}@example.test", Uuid::new_v4().simple());
    h.ask_link(&stranger, &challenge).await.ok();
    // Opened, traded with another browser's verifier, then with its own.
    let (_, query, _) = h.open(&h.link_to(&login.email)).await.landing();
    h.exchange(&query["code"], &pkce().0)
        .await
        .refused(400, "bad_code_verifier");
    let session = h.exchange(&query["code"], &verifier).await.ok().clone();
    let token = session["access_token"].as_str().unwrap();
    // Renewed, a used token sent again, metadata changed, a password tried, the admin's door tried.
    let renewed = h.refresh(&session["refresh_token"]).await.ok().clone();
    h.refresh(&renewed["refresh_token"]).await.ok();
    h.advance(11);
    h.refresh(&session["refresh_token"])
        .await
        .refused(400, "refresh_token_already_used");
    let named = json!({"data": {"account_role": "student", "first_name": "Maria"}});
    h.as_user(token, "PUT", "/user", named).await.ok();
    h.call(
        "POST",
        "/token?grant_type=password",
        json!({"email": login.email, "password": "guess"}),
    )
    .await;
    h.call(
        "POST",
        "/token?grant_type=password",
        json!({"email": stranger, "password": "guess"}),
    )
    .await
    .refused(400, "invalid_credentials");
    h.as_user(token, "GET", "/admin/users", Value::Null)
        .await
        .refused(403, "not_admin");
    h.as_user(token, "POST", "/logout?scope=local", Value::Null).await;
    // An admin's link: good once, then expired, then for a banned login.
    let kept = h.sign_in(&login).await;
    let generate = || {
        h.admin(
            "POST",
            "/admin/generate_link",
            json!({"type": "magiclink", "email": login.email}),
        )
    };
    let late = generate().await.ok()["hashed_token"].clone();
    h.advance(901);
    h.call("POST", "/verify", json!({"type": "magiclink", "token_hash": late}))
        .await
        .refused(403, "otp_expired");
    let path = format!("/admin/users/{}", login.id);
    h.admin(
        "PUT",
        &path,
        json!({"ban_duration": "1h", "app_metadata": {"plan": "x"}}),
    )
    .await
    .ok();
    let banned = generate().await.ok()["hashed_token"].clone();
    h.call("POST", "/verify", json!({"type": "magiclink", "token_hash": banned}))
        .await
        .refused(403, "user_banned");
    h.refresh(&kept["refresh_token"]).await.refused(400, "user_banned");
    h.admin("DELETE", &path, Value::Null).await.ok();

    assert_eq!(
        h.audited(&login.id).await,
        [
            "admin_refused:not_admin",
            "link_generated",
            "link_generated",
            "link_generated",
            "link_opened",
            "login_changed",
            "login_created",
            "login_deleted",
            "refresh_token_reuse_detected:refresh_token_already_used",
            "sign_in_refused:banned",
            "sign_in_refused:expired",
            "sign_in_refused:password",
            "sign_in_refused:wrong_verifier",
            "sign_in_request_refused:too_soon",
            "sign_in_requested",
            "signed_in",
            "signed_in",
            "signed_out",
            "token_refresh_refused:banned",
            "token_refreshed",
            "token_refreshed",
            "user_metadata_changed",
        ]
    );
    // An address is written only where there is no login to name: the stranger's, never the login's.
    assert_eq!(
        h.audited(&stranger).await,
        ["sign_in_refused:password", "sign_in_request_refused:no_login"]
    );
    assert!(h.audit(&login.email).await.is_empty());
    let entries = h.audit(&login.id).await;
    let of = |action: &str| {
        entries
            .iter()
            .find(|entry| entry["action"] == action)
            .unwrap_or_else(|| panic!("{action}"))
    };
    for entry in &entries {
        // No client address unless the settings name a header for it; and never the login's address.
        assert_eq!(entry["ip"], "", "{entry}");
        assert!(entry.get("email").is_none(), "{entry}");
    }
    // The details are plain: a session's id, the names of what changed (never a name itself).
    let session_id = &claims_of(token)["session_id"];
    assert_eq!(&of("signed_in")["session_id"], session_id);
    assert_eq!(of("signed_in")["method"], "magiclink");
    assert_eq!(of("signed_out")["scope"], "local");
    assert_eq!(
        of("user_metadata_changed")["keys"],
        json!(["account_role", "first_name"])
    );
    assert!(!entries.iter().any(|entry| entry.to_string().contains("Maria")));
    assert_eq!(of("login_changed")["changed"], json!(["app_metadata", "banned"]));
    assert_eq!(of("login_created")["by"], "admin");
    assert_eq!(of("sign_in_requested")["method"], "email_link");
}

#[tokio::test]
async fn a_client_s_address_is_recorded_only_from_the_header_the_settings_trust() {
    let h = harness!(
        |config| config.client_address_header = Some("X-Client-Address".to_owned()),
        None
    );
    let ask = |email: String, headers: Vec<(&'static str, &'static str)>| {
        let h = &h;
        async move {
            let body = json!({"email": email, "create_user": false}).to_string();
            h.send("POST", "/otp", &headers, Some(&body)).await.ok();
            h.audit(&email).await[0]["ip"].clone()
        }
    };
    let stranger = || format!("nobody-{}@example.test", Uuid::new_v4().simple());
    assert_eq!(
        ask(stranger(), vec![("x-client-address", "203.0.113.7")]).await,
        "203.0.113.7"
    );
    assert_eq!(
        ask(stranger(), vec![("x-client-address", "2001:db8::7")]).await,
        "2001:db8::7"
    );
    // Of a list, the address the nearest proxy wrote: the last.
    let list = vec![("x-client-address", "198.51.100.1, 203.0.113.9")];
    assert_eq!(ask(stranger(), list).await, "203.0.113.9");
    // What is not an address is none; nor is any other header's, which a client can write itself.
    assert_eq!(ask(stranger(), vec![("x-client-address", "<script>")]).await, "");
    assert_eq!(ask(stranger(), vec![("x-forwarded-for", "203.0.113.7")]).await, "");
    assert_eq!(ask(stranger(), vec![]).await, "");
}

#[tokio::test]
async fn the_keys_the_settings_and_the_health_are_public() {
    let h = harness!();
    let jwks = h.send("GET", "/.well-known/jwks.json", &[], None).await;
    assert_eq!(jwks.headers["cache-control"], "public, max-age=600");
    let key = &jwks.ok()["keys"][0];
    assert_eq!(
        (key["kid"].as_str(), key["alg"].as_str(), key["kty"].as_str()),
        (Some("test-key"), Some("ES256"), Some("EC"))
    );
    assert!(key.get("d").is_none() && !jwks.text.contains(PRIVATE_PART));

    let settings = h.send("GET", "/settings", &[], None).await.ok().clone();
    assert_eq!(
        (
            settings["disable_signup"].as_bool(),
            settings["mailer_autoconfirm"].as_bool()
        ),
        (Some(true), Some(false))
    );
    assert_eq!(
        (
            settings["external"]["email"].as_bool(),
            settings["external"]["anonymous_users"].as_bool()
        ),
        (Some(true), Some(false))
    );
    assert!(h.send("GET", "/health", &[], None).await.ok()["version"].is_string());

    // No other route: no sign-up, OAuth, MFA or SSO.
    for path in [
        "/signup",
        "/authorize",
        "/factors",
        "/sso",
        "/recover",
        "/magiclink",
        "/invite",
        "/",
    ] {
        assert_eq!(
            h.send("POST", path, &[], Some("{}")).await.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    assert_eq!(
        h.send("GET", "/user", &[], None).await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
}
