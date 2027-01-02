//! The HTTP API end to end, against a real database of each backend: the crate's tables made in a
//! database of the run's own, the backend's store, the host application's claims hook, a trigger and a
//! foreign key as a host application has them. E-mail goes to an outbox and time is the tests' to move.
//!
//! On PostgreSQL it needs `AUTH_TEST_DATABASE_URL`, a superuser's URL (it makes a database): with no
//! server there, every test's PostgreSQL copy passes without running. Most of these try to break something: a link, a
//! code or a refresh token used twice, another browser's verifier, an expired link, a banned user, a
//! token nobody signed, an account named by its client, more e-mail than allowed. `codes.rs` has codes,
//! `methods.rs` the methods together and apart, `openapi.rs` the description of the routes.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::harness;

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use crate::common::tokens::tokens;
use crate::common::*;
use aeacus::core::ports::{Clock, Keys};
use aeacus::{JwkKeys, Secret};
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p256::pkcs8::EncodePrivateKey;
use serde_json::{Value, json};
use uuid::Uuid;

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

const LINK_REFUSED: &str = "The link is wrong, used or has run out";
const CODE_REFUSED: &str = "The code is wrong, used or has run out";
/// What a user is shown by, in order.
const USER_FIELDS: [&str; 11] = [
    "app_metadata",
    "ban_seconds_left",
    "banned",
    "confirmed_at",
    "created_at",
    "email",
    "id",
    "language",
    "last_sign_in_at",
    "updated_at",
    "user_metadata",
];

// --- the schema --------------------------------------------------------------------------------------

#[tokio::test]
async fn migrate_makes_the_schema_once() {
    let h = harness!();
    assert_eq!(h.db.migrate_again().await, 0);
    // The core's tables and the two methods', and the second step's two, passkeys' two, clients' two and
    // a provider's one when the run has them.
    let all = h.db.tables().await.len() as i64;
    let optional = [
        cfg!(feature = "totp"),
        cfg!(feature = "passkeys"),
        cfg!(feature = "clients"),
    ];
    let oidc = i64::from(cfg!(feature = "oidc"));
    assert_eq!(
        all,
        12 + 2 * optional.into_iter().filter(|on| *on).count() as i64 + oidc
    );
}

// --- signing in --------------------------------------------------------------------------------------

#[tokio::test]
async fn a_link_is_e_mailed_opened_and_its_code_traded_once() {
    let h = harness!();
    let user = h.user(json!({"user_metadata": {"first_name": "Maria"}})).await;
    let (verifier, challenge) = pkce();

    assert_eq!(h.ask_link(&user.email, &challenge).await.ok(), &link_terms());
    let link = h.link_to(&user.email);
    assert!(link.starts_with("/magic-link/open?token=pkce_"), "{link}");
    assert!(link.ends_with(&format!("&redirect_to={LANDING}")));
    let hash = link.split("token=pkce_").nth(1).unwrap().split('&').next().unwrap();
    assert!(hash.len() == 56 && hash.chars().all(|c| c.is_ascii_hexdigit()));

    // The link's token, posted instead of opened, is no way round the verifier.
    let posted = h.verify_link(&json!(format!("pkce_{hash}"))).await;
    assert_eq!(posted.refused(401, "link_invalid"), LINK_REFUSED);
    h.verify_link(&json!(hash)).await.refused(401, "link_invalid");

    // Opening it lands on the app's page with the code, and nothing else; the answer is not cached.
    let opened = h.open(&link).await;
    let (page, query, fragment) = opened.landing();
    assert_eq!((page.as_str(), query.len(), fragment.len()), (LANDING, 1, 0));
    assert_eq!(opened.headers["content-type"], "text/html; charset=utf-8");
    assert!(opened.not_stored());
    assert!(
        opened
            .text
            .starts_with("<a href=\"http://localhost:8080/auth/callback?code=")
    );
    let code = &query["code"];
    assert!(code.len() == 64 && code.chars().all(|c| c.is_ascii_hexdigit()));

    let traded = h.exchange(code, &verifier).await;
    assert!(traded.not_stored());
    let session = traded.ok().clone();
    assert_eq!(session["token_type"], "bearer");
    assert_eq!(session["expires_in"], 3600);
    assert_eq!(session["user"]["email"], user.email.as_str());
    assert!(session["user"]["last_sign_in_at"].is_string());
    assert_eq!(session["refresh_token"].as_str().unwrap().len(), 64);
    let token = session["access_token"].as_str().unwrap();
    let claims = claims_of(token);
    assert_eq!(claims["exp"], session["expires_at"]);
    assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 3600);
    // RFC 9068 section 2.2: the claims every access token carries.
    assert_eq!(
        (claims["iss"].as_str(), claims["aud"].as_str(), claims["sub"].as_str()),
        (Some(ISSUER), Some(AUDIENCE), Some(user.id.as_str()))
    );
    assert_eq!(claims["client_id"], SITE);
    assert!(claims["jti"].as_str().unwrap().parse::<Uuid>().is_ok());
    // Section 2.2.1: when and how the user proved itself; RFC 8176's value for a link's secret.
    assert_eq!(claims["auth_time"], claims["iat"]);
    assert_eq!(claims["amr"], json!(["otp"]));
    // The session's id as `sid`, its own row's.
    let sid: Uuid = claims["sid"].as_str().unwrap().parse().unwrap();
    let owner = h.db.the_cell("sessions", "user_id", "id", &sid.to_string()).await;
    assert_eq!(owner, user.id.as_str());
    assert_eq!(claims["email"], user.email.as_str());
    assert_eq!(claims["email_verified"], true);
    // No assurance level the methods don't reach, and the type in the header alone.
    for gone in ["acr", "typ"] {
        assert!(claims.get(gone).is_none(), "{gone}");
    }
    // Nothing the crate writes itself: a user's ways in are its identities.
    assert_eq!(claims["app_metadata"], json!({}));
    assert_eq!(claims["user_metadata"], json!({})); // the name is the session's, not the token's
    assert_eq!(session["user"]["user_metadata"]["first_name"], "Maria");
    // The header: ES256 under the published key's name, typed as an access token (RFC 9068 section 2.1).
    let header = jsonwebtoken::decode_header(token).unwrap();
    assert_eq!(
        (header.alg, header.kid.as_deref(), header.typ.as_deref()),
        (Algorithm::ES256, Some("test-key"), Some("at+jwt"))
    );
    let verified = h.keys.verify(&Secret::new(token.to_owned()), ISSUER, AUDIENCE);
    assert!(!verified.unwrap().admin);

    // The code is used up. Used again, it is refused and the session it made is ended (RFC 6749
    // section 4.1.2): its refresh token and its access token with it.
    let again = h.exchange(code, &verifier).await;
    assert!(again.not_stored());
    assert_eq!(again.refused(400, "invalid_grant"), CODE_REFUSED);
    h.refresh(&session["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
    h.as_user(token, "PATCH", "/me", json!({}))
        .await
        .refused(401, "session_ended");
    let told = h.told(&user.id).await;
    for said in ["sign_in_refused:code_reused", "session_ended:code_reused"] {
        assert!(told.contains(&said.to_owned()), "{told:?}");
    }
    // And the link: refused in the query, with RFC 6749 section 4.1.2.1's `error`, and the crate's code.
    let (page, query, fragment) = h.open(&link).await.landing();
    let expired = HashMap::from([
        ("error".to_owned(), "access_denied".to_owned()),
        ("error_description".to_owned(), LINK_REFUSED.to_owned()),
        ("error_code".to_owned(), "link_invalid".to_owned()),
    ]);
    assert_eq!((page.as_str(), &query, fragment.len()), (LANDING, &expired, 0));
}

/// RFC 7636 section 4.6 and RFC 6749 section 5.2: a wrong verifier is `invalid_grant`, the same as any
/// other refusal of the code, and it uses the code up: whoever intercepted a code gets one guess.
#[tokio::test]
async fn a_wrong_verifier_uses_the_code_up_and_every_refusal_is_one() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let (code, verifier) = h.opened_link(&user).await;
    let mut refusals = Vec::new();
    for (code, verifier) in [
        (code.clone(), pkce().0),
        (code.clone(), verifier.clone()),
        ("0".repeat(64), verifier.clone()),
    ] {
        let refused = h.exchange(&code, &verifier).await;
        assert_eq!(refused.refused(400, "invalid_grant"), CODE_REFUSED);
        refusals.push((refused.status, refused.text.clone()));
    }
    // Expired, too: the same.
    h.advance(61);
    let other = h.user(json!({})).await;
    let (late, late_verifier) = h.opened_link(&other).await;
    h.advance(301);
    let refused = h.exchange(&late, &late_verifier).await;
    refusals.push((refused.status, refused.text.clone()));
    assert!(refusals.iter().all(|refusal| refusal == &refusals[0]), "{refusals:#?}");
    // The audit log keeps each cause.
    let told = h.told(&user.id).await;
    for reason in ["wrong_verifier", "code_reused"] {
        assert!(told.contains(&format!("sign_in_refused:{reason}")), "{told:?}");
    }
    assert!(
        h.told(&other.id)
            .await
            .contains(&"sign_in_refused:flow_expired".to_owned())
    );
    let sessions = h.db.count("sessions", "user_id", &user.id).await;
    assert_eq!(sessions, 0);
}

#[tokio::test]
async fn a_code_is_good_only_once_its_link_was_opened_and_for_five_minutes() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let (verifier, challenge) = pkce();
    h.ask_link(&user.email, &challenge).await.ok();

    // Before the link is opened there is no code: a guess trades for nothing, and the table holds none.
    h.exchange(&"0".repeat(64), &verifier)
        .await
        .refused(400, "invalid_grant");
    let before =
        h.db.the_cell("magic_link_flows", "auth_code_hash", "user_id", &user.id)
            .await;
    assert_eq!(before, Value::Null);

    let (_, query, _) = h.open(&h.link_to(&user.email)).await.landing();
    let code = query["code"].clone();
    // 256 random bits in hex; the table holds only its SHA-256.
    assert_eq!(code.len(), 64);
    assert!(code.chars().all(|c| c.is_ascii_hexdigit()));
    let stored =
        h.db.the_cell("magic_link_flows", "auth_code_hash", "user_id", &user.id)
            .await;
    assert_eq!(stored, sha256_hex(&code).as_str());
    assert_ne!(stored, code.as_str());
    h.advance(301);
    assert_eq!(
        h.exchange(&code, &verifier).await.refused(400, "invalid_grant"),
        CODE_REFUSED
    );

    let other = h.user(json!({})).await;
    let (code, verifier) = h.opened_link(&other).await;
    h.advance(290);
    h.exchange(&code, &verifier).await.ok();
}

#[tokio::test]
async fn a_link_lasts_ten_minutes_and_is_good_once() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let generate = || {
        h.admin(
            "POST",
            "/admin/magic-links",
            json!({"email": user.email, "redirect_to": LANDING}),
        )
    };

    let link = generate().await.ok().clone();
    let mut fields: Vec<&str> = link.as_object().unwrap().keys().map(String::as_str).collect();
    fields.sort_unstable();
    assert_eq!(fields, ["redirect_to", "token", "user"]);
    assert_eq!(link["redirect_to"], LANDING);
    assert_eq!(link["user"]["id"], user.id.as_str());
    h.advance(590);
    h.verify_link(&link["token"]).await.ok();
    assert_eq!(
        h.verify_link(&link["token"]).await.refused(401, "link_invalid"),
        LINK_REFUSED
    );

    let late = generate().await.ok().clone();
    h.advance(601);
    h.verify_link(&late["token"]).await.refused(401, "link_invalid");

    // An admin's link has no PKCE flow: opened in a browser, it lands refused, with no token in the
    // URL (RFC 9700 section 2.1.2), and is not used up by that; its token posted gives the session.
    let link = generate().await.ok().clone();
    let token = link["token"].as_str().unwrap();
    let (page, query, fragment) = h
        .open(&format!("/magic-link/open?token={token}&redirect_to={LANDING}"))
        .await
        .landing();
    assert_eq!(
        (page.as_str(), query["error"].as_str(), query["error_code"].as_str()),
        (LANDING, "access_denied", "link_without_flow")
    );
    assert!(fragment.is_empty() && !query.contains_key("code"));
    let session = h.verify_link(&link["token"]).await;
    assert!(session.not_stored());
    session.ok();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_or_a_code_used_twice_at_once_makes_one_session() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let link = h.generate(&user).await;
    let verify = || h.verify_link(&link["token"]);
    let (first, second, third) = tokio::join!(verify(), verify(), verify());
    let mut statuses = [first.status.as_u16(), second.status.as_u16(), third.status.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 401, 401]);

    h.advance(61);
    let (code, verifier) = h.opened_link(&user).await;
    let (first, second) = tokio::join!(h.exchange(&code, &verifier), h.exchange(&code, &verifier));
    let mut statuses = [first.status.as_u16(), second.status.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 400]);
    // The code was used twice: the session it made is ended too (RFC 6749 section 4.1.2), leaving the
    // link's.
    let sessions = h.db.count("sessions", "user_id", &user.id).await;
    assert_eq!(sessions, 1);
}

#[tokio::test]
async fn a_link_is_e_mailed_to_a_confirmed_user_only() {
    let h = harness!();
    let (_, challenge) = pkce();

    // Sign-up is closed, whatever the client asks for: nothing is sent, and nothing said of it.
    let nobody = format!("nobody-{}@example.test", Uuid::new_v4().simple());
    assert_eq!(h.ask_link(&nobody, &challenge).await.ok(), &link_terms());
    let would_sign_up = h.call(
        "POST",
        "/magic-link",
        json!({"email": nobody, "create_user": true, "code_challenge": challenge, "code_challenge_method": "S256"}),
    );
    assert_eq!(would_sign_up.await.ok(), &link_terms());
    let unconfirmed = h.user(json!({"confirmed": false})).await;
    assert_eq!(h.ask_link(&unconfirmed.email, &challenge).await.ok(), &link_terms());
    assert_eq!(h.emails_to(&nobody) + h.emails_to(&unconfirmed.email), 0);
    assert_eq!(
        h.told(&unconfirmed.id).await[..],
        ["sign_in_request_refused:not_confirmed"]
    );
    let users = h.db.count("users", "email", &nobody).await;
    assert_eq!(users, 0);

    // What isn't a request for a link.
    let bad_json = h.send("POST", "/magic-link", &[], Some("{not json")).await;
    assert!(
        bad_json
            .refused(400, "invalid_json")
            .starts_with("The body is not the JSON asked for: ")
    );
    assert_eq!(
        h.call("POST", "/magic-link", json!({}))
            .await
            .refused(400, "invalid_request"),
        "An email address is required"
    );
    h.call("POST", "/magic-link", json!({"email": "not-an-address"}))
        .await
        .refused(400, "invalid_request");
    let half = h
        .call(
            "POST",
            "/magic-link",
            json!({"email": "a@example.test", "code_challenge": challenge}),
        )
        .await;
    assert_eq!(
        half.refused(400, "invalid_request"),
        "code_challenge and code_challenge_method go together"
    );
    let plain = json!({"email": "a@example.test", "code_challenge": challenge, "code_challenge_method": "plain"});
    h.call("POST", "/magic-link", plain)
        .await
        .refused(400, "invalid_request");
    // A link is always for PKCE: none asked for without a challenge (RFC 9700 section 2.1.2).
    assert_eq!(
        h.call("POST", "/magic-link", json!({"email": "a@example.test"}))
            .await
            .refused(400, "invalid_request"),
        "code_challenge and code_challenge_method (S256) are required"
    );
    let lower = json!({"email": "a@example.test", "code_challenge": challenge, "code_challenge_method": "s256"});
    h.call("POST", "/magic-link/resend", lower)
        .await
        .refused(400, "invalid_request");

    // The address is found whatever its case, and the link goes to the address on record.
    let user = h.user(json!({})).await;
    h.ask_link(&user.email.to_uppercase(), &challenge).await.ok();
    assert_eq!(h.emails_to(&user.email), 1);
}

/// An address is normalised in one place, the crate, stored so and looked up by equality, and the
/// unique index is on it as stored: PostgreSQL's lower() follows the collation, and for some letters (a
/// final sigma, a dotted capital I) need not agree with the crate's.
#[tokio::test]
async fn an_address_is_found_as_the_crate_normalised_it() {
    let h = harness!();
    let email = format!("ΟΔΥΣΣΕΑΣ-İ-{}@Example.Test", Uuid::new_v4().simple());
    let created = h
        .admin("POST", "/admin/users", json!({"email": email, "confirmed": true}))
        .await
        .ok()
        .clone();
    assert_eq!(created["email"], email.to_lowercase());
    for asked in [email.clone(), email.to_lowercase(), email.to_uppercase()] {
        let found = h.admin("POST", "/admin/magic-links", json!({"email": asked})).await;
        assert_eq!(found.ok()["user"]["id"], created["id"]);
    }
    h.admin("POST", "/admin/users", json!({"email": email.to_uppercase()}))
        .await
        .refused(409, "email_taken");
    let index = h.db.index("users_email_key").await;
    assert!(index.ends_with("(email)"), "{index}");
}

/// A host that adds people itself asks for the user of an address, made if there is none: one who was there is
/// left as it is, in the audit log too.
#[tokio::test]
async fn a_host_has_the_user_of_an_address_made_only_if_there_is_none() {
    let h = harness!();
    let email = format!("Added-{}@Example.Test", Uuid::new_v4().simple());
    let ask = async |request: Value| {
        let request = serde_json::from_value(request).unwrap();
        let origin = aeacus::core::audit::Origin::default();
        h.service.admin_find_or_create_user(origin, request).await
    };
    let first = json!({"email": email, "confirmed": true, "app_metadata": {"plan": "one"}});
    let (made, new) = ask(first).await.unwrap();
    assert_eq!((made.email.as_str(), new), (email.to_lowercase().as_str(), true));
    assert!(made.confirmed_at.is_some());
    assert_eq!(made.app_metadata["plan"], "one");

    h.advance(1);
    let other = json!({"email": email.to_uppercase(), "app_metadata": {"plan": "two"}, "banned": true});
    let (found, new) = ask(other).await.unwrap();
    assert!(!new);
    assert_eq!(format!("{found:?}"), format!("{made:?}"));
    assert_eq!(h.audited(&made.id.to_string()).await, ["user_created"]);

    // Refused as an admin's request for a user is, whether or not the address has one.
    for bad in [
        json!({}),
        json!({"email": "no address"}),
        json!({"email": email, "ban_duration": "1h"}),
    ] {
        assert_eq!(ask(bad).await.unwrap_err().code, Some("invalid_request"));
    }
}

/// Many calls at once for one address: one makes the user, and every one answers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn calls_at_once_for_one_address_make_one_user_and_all_have_it() {
    let h = harness!();
    let email = format!("added-{}@example.test", Uuid::new_v4().simple());
    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let (service, request) = (h.service.clone(), json!({"email": email}));
        calls.spawn(async move {
            let request = serde_json::from_value(request).unwrap();
            let origin = aeacus::core::audit::Origin::default();
            service.admin_find_or_create_user(origin, request).await.unwrap()
        });
    }
    let answers = calls.join_all().await;
    assert_eq!(answers.iter().filter(|(_, made)| *made).count(), 1);
    let id = answers[0].0.id;
    assert!(answers.iter().all(|(user, _)| user.id == id));
    assert_eq!(h.audited(&id.to_string()).await, ["user_created"]);
}

#[tokio::test]
async fn e_mail_is_limited_by_address_and_by_the_hour() {
    let h = harness!(|config| config.emails_per_hour = 3, Some("public.token_hook"));
    let (_, challenge) = pkce();
    let user = h.user(json!({})).await;

    // One link to an address a minute: an e-mailed one, or an admin's.
    h.ask_link(&user.email, &challenge).await.ok();
    h.advance(1);
    h.ask_link(&user.email, &challenge).await.ok();
    // Half a second from the end of the minute is still too soon.
    *h.clock.0.lock().unwrap() += std::time::Duration::from_millis(58_500);
    h.ask_link(&user.email, &challenge).await.ok();
    assert_eq!(h.emails_to(&user.email), 1);
    h.advance(1);
    h.ask_link(&user.email, &challenge).await.ok();
    assert_eq!(h.emails_to(&user.email), 2);
    assert_eq!(
        h.told(&user.id).await[..],
        [
            "sign_in_request_refused:too_soon",
            "sign_in_request_refused:too_soon",
            "sign_in_requested",
            "sign_in_requested"
        ]
    );
    let other = h.user(json!({})).await;
    h.generate(&other).await;
    h.ask_link(&other.email, &challenge).await.ok();
    assert_eq!(h.emails_to(&other.email), 0);

    // Three e-mails in any hour, all addresses together; an hour on, three again and no more.
    h.ask_link(&h.user(json!({})).await.email, &challenge).await.ok();
    let fourth = h.user(json!({})).await;
    assert_eq!(h.ask_link(&fourth.email, &challenge).await.ok(), &link_terms());
    assert_eq!(h.emails_to(&fourth.email), 0);
    h.advance(3601);
    let mut later = vec![fourth];
    for _ in 0..3 {
        later.push(h.user(json!({})).await);
    }
    for user in &later {
        h.ask_link(&user.email, &challenge).await.ok();
    }
    let sent: Vec<_> = later.iter().map(|user| h.emails_to(&user.email)).collect();
    assert_eq!(sent, [1, 1, 1, 0]);
    assert_eq!(h.told(&later[3].id).await[..], ["sign_in_request_refused:hourly_limit"]);
}

#[tokio::test]
async fn a_mail_server_that_is_away_is_told_to_the_audit_log_alone() {
    let h = harness!();
    let user = h.user(json!({})).await;
    h.outbox.broken.store(true, Ordering::SeqCst);
    assert_eq!(h.ask_link(&user.email, &pkce().1).await.ok(), &link_terms());
    assert_eq!(h.emails_to(&user.email), 0);
    assert_eq!(h.told(&user.id).await[..], ["sign_in_request_refused:send_failed"]);
}

/// Whether an e-mail was sent is not for whoever asks to learn. Every way a well-formed request can
/// end is answered the same, to the byte, by link and by code, asking and asking again; what truly
/// happened is in the audit log.
#[tokio::test]
async fn asking_for_an_e_mail_is_answered_the_same_whatever_becomes_of_it() {
    let request = "0123456789abcdef".repeat(4);
    for (route, expected) in [("/magic-link", link_terms()), ("/email-code", code_answer(&request))] {
        let h = harness!(|config| config.emails_per_hour = 4, None);
        let nobody = format!("nobody-{}@example.test", Uuid::new_v4().simple());
        let unconfirmed = h.user(json!({"confirmed": false})).await;
        let banned = h.user(json!({"banned": true, "ban_duration": "1h"})).await;
        let (fine, hurried, unlucky, late) = (
            h.user(json!({})).await,
            h.user(json!({})).await,
            h.user(json!({})).await,
            h.user(json!({})).await,
        );
        let challenge = pkce().1;
        let ask = async |path: &str, email: &str| {
            let body = json!({"email": email, "request": request, "create_user": false,
                "code_challenge": challenge, "code_challenge_method": "S256"});
            let answer = h.call("POST", path, body).await;
            let mut headers: Vec<String> = answer.headers.iter().map(|header| format!("{header:?}")).collect();
            headers.sort();
            (answer.status.as_u16(), headers, answer.text)
        };
        let resend = format!("{route}/resend");
        let mut answers = Vec::new();
        answers.push(ask(route, &fine.email).await);
        answers.push(ask(route, &nobody).await);
        answers.push(ask(route, &unconfirmed.email).await);
        answers.push(ask(route, &banned.email).await);
        // One e-mail to an address in the interval, by either method.
        h.ask_code(&hurried.email).await.ok();
        answers.push(ask(route, &hurried.email).await);
        h.outbox.broken.store(true, Ordering::SeqCst);
        answers.push(ask(route, &unlucky.email).await);
        h.outbox.broken.store(false, Ordering::SeqCst);
        // The hour's four e-mails are spent (the one that failed too).
        answers.push(ask(route, &late.email).await);
        // A confirmation: sent, asked for too soon, and asked for by those with nothing to confirm.
        h.advance(3601);
        answers.push(ask(&resend, &unconfirmed.email).await);
        answers.push(ask(&resend, &unconfirmed.email).await);
        answers.push(ask(&resend, &fine.email).await);
        answers.push(ask(&resend, &nobody).await);

        let mut headers = vec![
            format!("(\"content-length\", \"{}\")", expected.to_string().len()),
            "(\"content-type\", \"application/json\")".to_owned(),
        ];
        // A code's answer names its request, so no cache keeps it.
        if route == "/email-code" {
            headers.insert(0, "(\"cache-control\", \"no-store\")".to_owned());
            headers.push("(\"pragma\", \"no-cache\")".to_owned());
        }
        for answer in &answers {
            assert_eq!(answer, &(200, headers.clone(), expected.to_string()), "{route}");
        }

        // What truly happened to each.
        let sent = |user: &User| h.emails_to(&user.email);
        assert_eq!(
            [sent(&fine), sent(&banned), sent(&hurried), sent(&unconfirmed)],
            [1, 1, 1, 1]
        );
        assert_eq!(sent(&unlucky) + sent(&late) + h.emails_to(&nobody), 0);
        let refused = |reason: &str| format!("sign_in_request_refused:{reason}");
        let told = async |who: &str| h.told(who).await;
        let asked = "sign_in_requested".to_owned();
        assert_eq!(told(&fine.id).await, [refused("nothing_to_confirm"), asked.clone()]);
        assert_eq!(
            h.audited(&nobody).await,
            [refused("no_user"), refused("nothing_to_confirm")]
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
/// methods' calls are not `async` (they can wait for neither the store nor the mailer), and with the
/// work they leave behind not yet run, nothing has been read, written or sent.
#[tokio::test]
async fn asking_for_an_e_mail_is_answered_before_anything_is_done_about_it() {
    let h = harness!(|_| {}, None);
    let user = h.user(json!({})).await;
    h.later.held.store(true, Ordering::SeqCst);
    let origin = aeacus::core::audit::Origin::default();
    let (code, link, core) = (h.code.clone().unwrap(), h.link.clone().unwrap(), h.service.core());
    let sent = "0123456789abcdef".repeat(4);
    let request = |email: &str| serde_json::from_value(json!({"email": email, "request": sent})).unwrap();
    let known: Result<Value, _> = code.request(core, origin, request(&user.email));
    let unknown: Result<Value, _> = code.request(core, origin, request("nobody@example.test"));
    assert_eq!(
        (known.unwrap(), unknown.unwrap()),
        (code_answer(&sent), code_answer(&sent))
    );
    let resent: Result<Value, _> = code.resend(core, origin, request(&user.email));
    assert_eq!(resent.unwrap(), code_answer(&sent));
    let asked = || {
        serde_json::from_value(
            json!({"email": user.email, "code_challenge": pkce().1, "code_challenge_method": "S256"}),
        )
        .unwrap()
    };
    let linked: Result<Value, _> = link.request(core, origin, asked(), None);
    assert_eq!(linked.unwrap(), link_terms());
    let relinked: Result<Value, _> = link.resend(core, origin, asked(), None);
    assert_eq!(relinked.unwrap(), link_terms());

    // Over HTTP too: answered, and nothing done yet.
    assert_eq!(h.ask_code(&user.email).await.ok(), &code_terms());
    assert_eq!(h.later.work.lock().unwrap().len(), 6);
    let stamped = || async { !h.db.the_cell("users", "email_sent_at", "id", &user.id).await.is_null() };
    assert_eq!((h.emails_to(&user.email), stamped().await), (0, false));
    assert_eq!(h.audited(&user.id).await, ["user_created"]);

    // Then the work: one e-mail, the rest too soon after it.
    h.finish_work().await;
    assert_eq!((h.emails_to(&user.email), stamped().await), (1, true));
    assert_eq!(
        h.told(&user.id).await[..],
        [
            "sign_in_request_refused:nothing_to_confirm",
            "sign_in_request_refused:nothing_to_confirm",
            "sign_in_request_refused:too_soon",
            "sign_in_request_refused:too_soon",
            "sign_in_requested"
        ]
    );
}

/// Many requests for one address at the same instant, by both methods: the interval is claimed by one
/// statement, so exactly one e-mail goes, and the rest are told apart only in the audit log.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn requests_at_once_for_one_address_send_one_e_mail() {
    let h = harness!();
    let user = h.user(json!({})).await;
    h.later.held.store(true, Ordering::SeqCst);
    let origin = aeacus::core::audit::Origin::default();
    let (code, link, core) = (h.code.clone().unwrap(), h.link.clone().unwrap(), h.service.core());
    for _ in 0..8 {
        let by_code = serde_json::from_value(json!({"email": user.email})).unwrap();
        code.request(core, origin, by_code).unwrap();
        let by_link = json!({"email": user.email, "code_challenge": pkce().1, "code_challenge_method": "S256"});
        let by_link = serde_json::from_value(by_link).unwrap();
        assert_eq!(link.request(core, origin, by_link, None).unwrap(), link_terms());
    }
    let work = std::mem::take(&mut *h.later.work.lock().unwrap());
    let running: Vec<_> = work.into_iter().map(tokio::spawn).collect();
    for task in running {
        task.await.unwrap();
    }
    assert_eq!(h.emails_to(&user.email), 1);
    let mut told = h.told(&user.id).await;
    told.sort();
    let mut expected = vec!["sign_in_request_refused:too_soon".to_owned(); 15];
    expected.push("sign_in_requested".to_owned());
    assert_eq!(told, expected);
}

/// The `tokio` feature's `Spawn`: a host that stops waits, for as long as it says, until the e-mail it answered
/// for is sent; with no work, or with work that panicked, there is nothing to wait for.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_host_that_stops_waits_for_the_work_its_answers_left() {
    use std::time::Duration;

    use aeacus::core::ports::Background;

    let h = harness!();
    let user = h.user(json!({})).await;
    h.later.held.store(true, Ordering::SeqCst);
    h.ask_code(&user.email).await.ok();
    let left = std::mem::take(&mut *h.later.work.lock().unwrap());

    let spawn = aeacus::runtime::Spawn::default();
    spawn.finish().await;
    // The service's own.
    let service_s = spawn.clone();
    let (open, gate) = tokio::sync::oneshot::channel::<()>();
    service_s.run(Box::pin(async move {
        gate.await.unwrap();
        for work in left {
            work.await;
        }
    }));
    service_s.run(Box::pin(async { panic!("the test's own: work that fails") }));
    let waited = tokio::time::timeout(Duration::from_millis(50), spawn.finish()).await;
    assert!(waited.is_err());
    assert_eq!(h.emails_to(&user.email), 0);
    open.send(()).unwrap();
    let waited = tokio::time::timeout(Duration::from_secs(20), spawn.finish()).await;
    assert!(waited.is_ok());
    assert_eq!(h.emails_to(&user.email), 1);
}

#[tokio::test]
async fn a_confirmation_is_resent_only_to_a_user_waiting_for_one() {
    let h = harness!();
    let user = h.user(json!({"confirmed": false})).await;
    let (verifier, challenge) = pkce();
    let resend = |email: &str| {
        let body = json!({"email": email, "code_challenge": challenge, "code_challenge_method": "S256",
            "redirect_to": LANDING});
        h.call("POST", "/magic-link/resend", body)
    };

    assert_eq!(resend(&user.email).await.ok(), &link_terms());
    assert_eq!(h.last_to(&user.email).subject, CONFIRMATION_SUBJECT);
    let link = h.link_to(&user.email);
    assert!(
        link.contains(&format!("&confirmation=true&redirect_to={LANDING}")),
        "{link}"
    );
    assert_eq!(resend(&user.email).await.ok(), &link_terms());
    assert_eq!(h.emails_to(&user.email), 1);
    let (_, query, _) = h.open(&link).await.landing();

    // Opening it confirmed the address; its code is a session's.
    let confirmed = h
        .admin("GET", &format!("/admin/users/{}", user.id), Value::Null)
        .await
        .ok()
        .clone();
    assert!(confirmed["confirmed_at"].is_string());
    assert!(confirmed["user_metadata"].get("email_verified").is_none());
    let session = h.exchange(&query["code"], &verifier).await.ok().clone();
    assert_eq!(
        claims_of(session["access_token"].as_str().unwrap())["amr"],
        json!(["otp"])
    );

    // Nothing is sent, and nothing said, to a confirmed user or to no user.
    h.advance(61);
    assert_eq!(resend(&user.email).await.ok(), &link_terms());
    assert_eq!(resend("nobody@example.test").await.ok(), &link_terms());
    assert_eq!(h.emails_to(&user.email) + h.emails_to("nobody@example.test"), 1);
    h.call("POST", "/magic-link/resend", json!({}))
        .await
        .refused(400, "invalid_request");
    h.call("POST", "/magic-link/resend", json!({"email": "not-an-address"}))
        .await
        .refused(400, "invalid_request");
}

#[tokio::test]
async fn a_link_lands_on_an_allowed_page_or_on_the_site() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let generate = |redirect: &str| {
        h.admin(
            "POST",
            "/admin/magic-links",
            json!({"email": user.email, "redirect_to": redirect}),
        )
    };
    let allowed = generate("https://app.example.test/auth/callback").await.ok().clone();
    assert_eq!(allowed["redirect_to"], "https://app.example.test/auth/callback");
    let foreign = generate("https://elsewhere.example/auth/callback").await.ok().clone();
    assert_eq!(foreign["redirect_to"], SITE);

    // A link tampered with to land elsewhere lands on the site; so does one asked for from elsewhere.
    let challenge = pkce().1;
    let ask = |redirect: Option<&str>| {
        json!({"email": user.email, "code_challenge": challenge, "code_challenge_method": "S256",
            "redirect_to": redirect})
    };
    h.advance(61);
    h.call(
        "POST",
        "/magic-link",
        ask(Some("https://app.example.test/auth/callback")),
    )
    .await
    .ok();
    let link = h.link_to(&user.email);
    assert!(
        link.ends_with("&redirect_to=https://app.example.test/auth/callback"),
        "{link}"
    );
    let tampered = link.replace(
        "https://app.example.test/auth/callback",
        "https://elsewhere.example/steal",
    );
    let (page, query, _) = h.open(&tampered).await.landing();
    assert_eq!(page, SITE);
    assert!(query.contains_key("code"));
    h.advance(61);
    h.call("POST", "/magic-link", ask(Some("https://elsewhere.example/steal")))
        .await
        .ok();
    assert!(h.link_to(&user.email).ends_with(&format!("&redirect_to={SITE}")));
    // The page the request came from, when the request names none.
    h.advance(61);
    h.send(
        "POST",
        "/magic-link",
        &[("referer", LANDING)],
        Some(&ask(None).to_string()),
    )
    .await
    .ok();
    assert!(h.link_to(&user.email).ends_with(&format!("&redirect_to={LANDING}")));
}

#[tokio::test]
async fn a_link_that_can_t_be_verified_is_refused_in_words() {
    let h = harness!();
    let verify = |body: Value| h.call("POST", "/magic-link/verify", body);
    assert_eq!(
        verify(json!({})).await.refused(400, "invalid_request"),
        "A token is required"
    );
    verify(json!({"token": "x", "account_role": "Teacher!"}))
        .await
        .refused(400, "invalid_request");
    verify(json!({"token": "x", "confirmation": "yes"}))
        .await
        .refused(400, "invalid_json");
    assert_eq!(
        verify(json!({"token": "never-given"}))
            .await
            .refused(401, "link_invalid"),
        LINK_REFUSED
    );
    verify(json!({"token": "never-given", "confirmation": true}))
        .await
        .refused(401, "link_invalid");
    h.send("POST", "/magic-link/verify", &[], Some("{not json"))
        .await
        .refused(400, "invalid_json");

    h.open("/magic-link/open").await.refused(400, "invalid_request");
    h.open("/magic-link/open?confirmation=true")
        .await
        .refused(400, "invalid_request");
    h.open("/magic-link/open?token=abc&confirmation=maybe")
        .await
        .refused(400, "invalid_request");
    // Refused in the query, with RFC 6749 section 4.1.2.1's `error`, never in a fragment.
    for token in ["abc", "pkce_abc"] {
        let opened = h.open(&format!("/magic-link/open?token={token}")).await;
        assert!(opened.not_stored());
        let (page, query, fragment) = opened.landing();
        let said = HashMap::from([
            ("error".to_owned(), "access_denied".to_owned()),
            ("error_description".to_owned(), LINK_REFUSED.to_owned()),
            ("error_code".to_owned(), "link_invalid".to_owned()),
        ]);
        assert_eq!((page.as_str(), &query, fragment.len()), (SITE, &said, 0));
    }
    let malformed = h.open("/magic-link/open").await;
    assert!(malformed.not_stored());

    // A link whose flow is gone lands refused, and is not used up by that.
    let user = h.user(json!({})).await;
    h.ask_link(&user.email, &pkce().1).await.ok();
    h.db.delete("magic_link_flows", "user_id", &user.id).await;
    let (_, query, _) = h.open(&h.link_to(&user.email)).await.landing();
    assert_eq!(
        (
            query["error"].as_str(),
            query["error_description"].as_str(),
            query["error_code"].as_str()
        ),
        (
            "access_denied",
            "No sign-in is waiting for this link",
            "link_without_flow"
        )
    );
    let tokens = h.db.count("magic_link_tokens", "user_id", &user.id).await;
    assert_eq!(tokens, 1);
}

// --- renewing a session ------------------------------------------------------------------------------

#[tokio::test]
async fn a_session_is_renewed_and_its_refresh_token_replaced() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let before = claims_of(session["access_token"].as_str().unwrap());
    assert_eq!(before["amr"], json!(["otp"]));
    // The session keeps its steps: the method's name, its RFC 8176 value, its time.
    let steps =
        h.db.the_cell("sessions", "amr", "id", before["sid"].as_str().unwrap())
            .await;
    assert_eq!(
        steps,
        json!([{"method": "magic_link", "amr": "otp", "at": before["auth_time"]}])
    );

    h.advance(5);
    let renewed = h.refresh(&session["refresh_token"]).await.ok().clone();
    assert_ne!(renewed["refresh_token"], session["refresh_token"]);
    let after = claims_of(renewed["access_token"].as_str().unwrap());
    // A renewal is the same authentication (RFC 9068 section 2.2.1), in a token of its own.
    for kept in ["sid", "amr", "auth_time", "sub", "client_id"] {
        assert_eq!(after[kept], before[kept], "{kept}");
    }
    assert_ne!(after["jti"], before["jti"]);
    assert_eq!(after["iat"].as_i64().unwrap(), before["iat"].as_i64().unwrap() + 5);
    assert_eq!(renewed["user"]["id"], user.id.as_str());
    h.refresh(&renewed["refresh_token"]).await.ok();

    // What was never a refresh token, of any shape: a token nobody has.
    for unknown in [
        json!("abcdefghijkl"),
        json!("never-given"),
        json!("ABCDEFGHIJKL"),
        json!("0".repeat(64)),
    ] {
        assert_eq!(
            h.refresh(&unknown).await.refused(401, "refresh_token_invalid"),
            "The refresh token is unknown"
        );
    }
    for missing in [json!(""), Value::Null] {
        assert_eq!(
            h.refresh(&missing).await.refused(400, "invalid_request"),
            "A refresh token is required"
        );
    }
    h.send("POST", "/session/refresh", &[], Some("{not json"))
        .await
        .refused(400, "invalid_json");
}

/// A host that lets a used refresh token renew for ten seconds, for clients that send one twice at once.
fn with_reuse_interval(config: &mut aeacus::AuthConfig) {
    config.refresh_reuse_interval = std::time::Duration::from_secs(10);
}

/// The default is RFC 9700 section 4.14.2's: a used token is good for no interval. Two requests at
/// once with one token leave one live token, the second's, as for an answer lost, and the first's,
/// which gave way unused, ends the session when it is sent.
#[tokio::test]
async fn by_default_a_refresh_token_sent_twice_at_once_leaves_one_live_token() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let first = h.refresh(&session["refresh_token"]).await.ok().clone();
    let second = h.refresh(&session["refresh_token"]).await.ok().clone();
    let tokens = h.db.refresh_tokens(&user.id).await;
    assert_eq!(tokens.iter().filter(|(.., revoked)| !revoked).count(), 1);
    h.refresh(&first["refresh_token"])
        .await
        .refused(401, "refresh_token_reused");
    h.refresh(&second["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
}

#[tokio::test]
async fn a_refresh_token_sent_again_renews_only_as_an_answer_lost() {
    let h = harness!(with_reuse_interval, Some("public.token_hook"));
    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let live = || async {
        let tokens = h.db.refresh_tokens(&user.id).await;
        tokens.iter().filter(|(.., revoked)| !revoked).count() as i64
    };

    // Twice within the interval of its first use: renewed both times. Only hashes are kept, so the
    // token issued first can't be given again: the second gets a sibling, and both are live.
    let first = h.refresh(&session["refresh_token"]).await.ok().clone();
    let second = h.refresh(&session["refresh_token"]).await.ok().clone();
    assert_ne!(second["refresh_token"], first["refresh_token"]);
    assert_eq!(live().await, 2);
    // After the interval, while nothing issued from it was used, it still renews (its answer may have
    // been lost), and the unused tokens issued from it before give way: however often it is sent, the
    // session has one live token.
    h.advance(11);
    let mut again = Value::Null;
    for _ in 0..5 {
        again = h.refresh(&session["refresh_token"]).await.ok().clone();
        assert_eq!(live().await, 1);
    }

    // Once a token issued from it is used, it is reuse after the interval: the session is ended, its
    // tokens with it, and its access tokens are refused (RFC 9700 section 4.14.2).
    let third = h.refresh(&again["refresh_token"]).await.ok().clone();
    h.advance(11);
    let reused = h.refresh(&session["refresh_token"]).await;
    assert_eq!(
        reused.refused(401, "refresh_token_reused"),
        "The refresh token was used already: the session has ended"
    );
    assert_eq!(live().await, 0);
    for token in [&third, &again, &first, &second] {
        h.refresh(&token["refresh_token"])
            .await
            .refused(401, "refresh_token_invalid");
    }
    h.as_user(
        third["access_token"].as_str().unwrap(),
        "PATCH",
        "/me",
        json!({"user_metadata": {}}),
    )
    .await
    .refused(401, "session_ended");
}

/// The review's case: a thief renews a stolen token twice, the client sends it again and reuse is
/// detected, and the thief sends its newest token at once. The session is ended for good, so nothing
/// of it renews, within the interval or not. And a token that gave way unused is no answer lost.
#[tokio::test]
async fn reuse_ends_the_session_for_good() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let stolen = h.sign_in(&user).await["refresh_token"].clone();
    let c = h.refresh(&stolen).await.ok()["refresh_token"].clone();
    let d = h.refresh(&c).await.ok()["refresh_token"].clone();
    h.advance(11);
    h.refresh(&stolen).await.refused(401, "refresh_token_reused");
    h.refresh(&d).await.refused(401, "refresh_token_invalid");
    let sessions = h.db.count("sessions", "user_id", &user.id).await;
    assert_eq!(sessions, 0);

    // A token replaced unused (its parent sent again after the interval) is not to be sent: reuse.
    let parent = h.sign_in(&user).await["refresh_token"].clone();
    let lost = h.refresh(&parent).await.ok()["refresh_token"].clone();
    h.advance(11);
    let kept = h.refresh(&parent).await.ok()["refresh_token"].clone();
    h.refresh(&lost).await.refused(401, "refresh_token_reused");
    h.refresh(&kept).await.refused(401, "refresh_token_invalid");
}

/// One lock order everywhere (the user, a session, its refresh tokens): renewals of one session racing
/// its sign-out, a reuse detected, or the user's deletion, and sign-ins racing the deletion, wait for
/// each other; none is a deadlock's 500. Each renewal holds a token of its own, a sibling, so the old
/// order (a token's row, then its session's) would have each wait for the session holding its token.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn renewals_and_sign_ins_racing_sign_outs_and_deletions_never_fail() {
    let h = harness!(
        |config| {
            config.emails_per_hour = 100_000;
            with_reuse_interval(config);
        },
        Some("public.token_hook")
    );
    let either = |answer: &Answer, allowed: &[u16]| {
        assert!(allowed.contains(&answer.status.as_u16()), "{}", answer.text);
    };
    // Five live tokens of one session, siblings: renewals racing within the reuse interval.
    let siblings = async |user: &User| {
        let first = h.sign_in(user).await["refresh_token"].clone();
        let mut live = Vec::new();
        for _ in 0..5 {
            live.push(h.refresh(&first).await.ok().clone());
        }
        (first, live)
    };
    for _ in 0..10 {
        let user = h.user(json!({})).await;
        let (_, live) = siblings(&user).await;
        let token = live[0]["access_token"].as_str().unwrap().to_owned();
        h.prove_again(&token, &user).await;
        let renew = |n: usize| h.refresh(&live[n]["refresh_token"]);
        let (a, b, c, d, e, signed_out) = tokio::join!(
            renew(0),
            renew(1),
            renew(2),
            renew(3),
            renew(4),
            h.as_user(&token, "DELETE", "/session", Value::Null)
        );
        for answer in [&a, &b, &c, &d, &e] {
            either(answer, &[200, 401]);
        }
        either(&signed_out, &[204]);

        // A reuse detected as the others renew.
        let (first, live) = siblings(&user).await;
        h.advance(11);
        let renew = |n: usize| h.refresh(&live[n]["refresh_token"]);
        let (reused, a, b, c, d) = tokio::join!(h.refresh(&first), renew(0), renew(1), renew(2), renew(3));
        either(&reused, &[200, 401]);
        for answer in [&a, &b, &c, &d] {
            either(answer, &[200, 401]);
        }

        // Renewals, a link's token and a code used, as the user is deleted.
        let (_, live) = siblings(&user).await;
        let link = h.generate(&user).await;
        h.advance(61);
        h.ask_code(&user.email).await.ok();
        let code = h.code_to(&user.email);
        let path = format!("/admin/users/{}", user.id);
        let renew = |n: usize| h.refresh(&live[n]["refresh_token"]);
        let (a, b, c, verified, typed, deleted) = tokio::join!(
            renew(0),
            renew(1),
            renew(2),
            h.verify_link(&link["token"]),
            h.verify_code(&user.email, &code),
            h.admin("DELETE", &path, Value::Null)
        );
        for answer in [&a, &b, &c, &verified, &typed] {
            either(answer, &[200, 401]);
        }
        either(&deleted, &[204]);
    }
}

/// Renewals racing each renew, one at a time under the session's lock, and every token they were given
/// is live: whichever answer a client keeps renews later, long after the reuse interval.
#[tokio::test(flavor = "multi_thread")]
async fn renewals_racing_each_get_a_live_refresh_token() {
    let h = harness!(with_reuse_interval, Some("public.token_hook"));
    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let token = &session["refresh_token"];
    let (a, b, c, d) = tokio::join!(h.refresh(token), h.refresh(token), h.refresh(token), h.refresh(token));
    let issued: Vec<String> = [a, b, c, d]
        .iter()
        .map(|answer| answer.ok()["refresh_token"].as_str().unwrap().to_owned())
        .collect();
    let hashes: Vec<String> = issued.iter().map(|token| sha256_hex(token)).collect();
    let tokens = h.db.refresh_tokens(&user.id).await;
    let live = tokens
        .iter()
        .filter(|(hash, _, revoked)| !revoked && hashes.contains(hash))
        .count();
    assert_eq!(live, 4, "{issued:?}");
    h.advance(3600);
    for token in &issued {
        h.refresh(&json!(token)).await.ok();
    }
}

/// The table holds no refresh token as it was sent: only hashes, of the token and of its parent.
#[tokio::test]
async fn refresh_tokens_are_kept_only_as_hashes() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let first = h.sign_in(&user).await["refresh_token"].as_str().unwrap().to_owned();
    let second = h.refresh(&json!(first)).await.ok()["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let tokens = h.db.refresh_tokens(&user.id).await;
    let rows: Vec<(String, Option<String>)> = tokens.into_iter().map(|(hash, parent, _)| (hash, parent)).collect();
    assert_eq!(rows.len(), 2);
    let everything = format!("{rows:?}");
    assert!(
        !everything.contains(&first) && !everything.contains(&second),
        "{everything}"
    );
    let hashed = [sha256_hex(&first), sha256_hex(&second)];
    assert_eq!(rows[0], (hashed[0].clone(), None));
    assert_eq!(rows[1], (hashed[1].clone(), Some(hashed[0].clone())));
}

// --- who may not sign in -----------------------------------------------------------------------------

#[tokio::test]
async fn a_banned_user_keeps_no_session_and_gets_no_new_one() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let access = session["access_token"].as_str().unwrap();
    h.advance(61);
    let (code, verifier) = h.opened_link(&user).await;

    let banned = h
        .admin(
            "PATCH",
            &format!("/admin/users/{}", user.id),
            json!({"banned": true, "ban_duration": "1h"}),
        )
        .await
        .ok()
        .clone();
    assert_eq!(
        (&banned["banned"], &banned["ban_seconds_left"]),
        (&json!(true), &json!(3600))
    );

    // The ban ended its sessions in the same step (OWASP ASVS 5.0, 7.4.2): their tokens are those
    // of a session that has ended, and stay so when the ban is over.
    assert_eq!(h.db.count("sessions", "user_id", &user.id).await, 0);
    assert!(h.db.refresh_tokens(&user.id).await.is_empty());
    h.refresh(&session["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
    h.as_user(access, "PATCH", "/me", json!({"user_metadata": {}}))
        .await
        .refused(401, "session_ended");
    h.as_user(access, "DELETE", "/session?scope=others", Value::Null)
        .await
        .refused(401, "session_ended");
    // The code of a link opened before the ban.
    h.exchange(&code, &verifier).await.refused(403, "user_banned");
    // A link, even an admin's: refused when verified, and when opened.
    let link = h.generate(&user).await;
    h.verify_link(&link["token"]).await.refused(403, "user_banned");
    let token = link["token"].as_str().unwrap();
    let (page, query, fragment) = h.open(&format!("/magic-link/open?token={token}")).await.landing();
    assert_eq!(
        (
            page.as_str(),
            query["error"].as_str(),
            query["error_description"].as_str(),
            query["error_code"].as_str(),
            fragment.len()
        ),
        (SITE, "access_denied", "The user is banned", "user_banned", 0)
    );
    // It is still e-mailed a link, which lands refused: asking tells nobody of the ban.
    h.advance(61);
    h.ask_link(&user.email, &pkce().1).await.ok();
    let (_, query, _) = h.open(&h.link_to(&user.email)).await.landing();
    assert_eq!(
        (query["error"].as_str(), query["error_code"].as_str()),
        ("access_denied", "user_banned")
    );
    let sessions = h.db.count("sessions", "user_id", &user.id).await;
    assert_eq!(sessions, 0);

    // The ban over, or lifted, it signs in again: the sessions it had are gone for good.
    h.admin("PATCH", &format!("/admin/users/{}", user.id), json!({"banned": false}))
        .await
        .ok();
    h.refresh(&session["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
    h.sign_in(&user).await;
    h.admin(
        "PATCH",
        &format!("/admin/users/{}", user.id),
        json!({"banned": true, "ban_duration": "1h"}),
    )
    .await
    .ok();
    h.advance(3601);
    let over = h.admin("GET", &format!("/admin/users/{}", user.id), Value::Null).await;
    assert_eq!(
        (&over.ok()["banned"], &over.ok()["ban_seconds_left"]),
        (&json!(false), &json!(0))
    );
    h.sign_in(&user).await;
}

/// What the versions on `chrono` wrote: PostgreSQL's own time, and SQLite's microseconds since the epoch.
#[tokio::test]
async fn a_time_kept_by_a_version_before_is_read_the_same() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let changed =
        h.db.execute(
            "UPDATE users SET confirmed_at = '2026-12-25 10:11:12.123456+00' WHERE id = $1::uuid",
            "UPDATE auth_users SET confirmed_at = 1798193472123456 WHERE id = unhex(replace($1, '-', ''))",
            &[&user.id],
        )
        .await;
    assert_eq!(changed, 1);
    let shown = h.admin("GET", &format!("/admin/users/{}", user.id), Value::Null).await;
    assert_eq!(shown.ok()["confirmed_at"], "2026-12-25T10:11:12.123456Z");
}

#[tokio::test]
async fn a_ban_with_no_end_lasts_until_an_admin_lifts_it() {
    let h = harness!();
    let (user, timed) = (h.user(json!({})).await, h.user(json!({})).await);
    let session = h.sign_in(&user).await;
    let path = format!("/admin/users/{}", user.id);
    let shown = |user: &Value| (user["banned"].clone(), user["ban_seconds_left"].clone());

    // No length, or a length of nothing: no end. It ends the user's sessions at once.
    for ban in [json!({"banned": true}), json!({"banned": true, "ban_duration": "0s"})] {
        let banned = h.admin("PATCH", &path, ban).await.ok().clone();
        assert_eq!(shown(&banned), (json!(true), json!(0)));
    }
    assert_eq!(h.db.count("sessions", "user_id", &user.id).await, 0);
    h.as_user(
        session["access_token"].as_str().unwrap(),
        "PATCH",
        "/me",
        json!({"user_metadata": {}}),
    )
    .await
    .refused(401, "session_ended");
    // A timed ban's seconds are rounded up: one still on never reads 0.
    let timed_path = format!("/admin/users/{}", timed.id);
    let banned = h
        .admin("PATCH", &timed_path, json!({"banned": true, "ban_duration": "1h0.5s"}))
        .await
        .ok()
        .clone();
    assert_eq!(shown(&banned), (json!(true), json!(3601)));

    // A sign-in is refused as for a timed ban, to the byte.
    let mut refusals = Vec::new();
    for banned in [&user, &timed] {
        let link = h.generate(banned).await;
        let refused = h.verify_link(&link["token"]).await;
        refused.refused(403, "user_banned");
        refusals.push(refused.text.clone());
    }
    assert_eq!(refusals[0], refusals[1]);

    // The timed ban runs out; the other holds, years later.
    h.advance(3601);
    assert_eq!(
        shown(h.admin("GET", &timed_path, Value::Null).await.ok()),
        (json!(false), json!(0))
    );
    h.sign_in(&timed).await;
    h.advance(10 * 365 * 24 * 3600);
    assert_eq!(
        shown(h.admin("GET", &path, Value::Null).await.ok()),
        (json!(true), json!(0))
    );
    let link = h.generate(&user).await;
    h.verify_link(&link["token"]).await.refused(403, "user_banned");

    // A length alone is no ban, nor is one with a lift: refused, not guessed at.
    for unclear in [
        json!({"ban_duration": "1h"}),
        json!({"banned": false, "ban_duration": "1h"}),
    ] {
        h.admin("PATCH", &path, unclear).await.refused(400, "invalid_request");
    }
    // Lifted, it signs in again.
    let lifted = h.admin("PATCH", &path, json!({"banned": false})).await.ok().clone();
    assert_eq!(shown(&lifted), (json!(false), json!(0)));
    h.sign_in(&user).await;

    // The audit log says which kind of ban, and its lifting.
    let changes: Vec<(Value, Value)> = h
        .audit(&user.id)
        .await
        .iter()
        .filter(|entry| entry["action"] == "user_changed")
        .map(|entry| (entry["changed"].clone(), entry["ban"].clone()))
        .collect();
    let no_end = (json!(["banned"]), json!("no_end"));
    assert_eq!(changes, [no_end.clone(), no_end, (json!(["ban_lifted"]), Value::Null)]);
}

/// No user has a password: one given to the admin API is not kept, and there is no route to try one.
#[tokio::test]
async fn a_password_is_never_kept_nor_tried() {
    let h = harness!();
    let user = h.user(json!({"password": "a-password-nobody-keeps"})).await;
    // There is nowhere to keep one.
    let columns = h.db.columns().await;
    let named: Vec<&String> = columns.iter().filter(|column| column.contains("password")).collect();
    assert!(named.is_empty(), "{named:?}");
    for column in columns.iter().filter_map(|column| column.strip_prefix("users.")) {
        let kept = h.db.the_cell("users", column, "id", &user.id).await;
        assert!(!kept.to_string().contains("a-password-nobody-keeps"), "{column}");
    }
    for path in ["/token", "/session"] {
        let tried = h
            .call(
                "POST",
                path,
                json!({"email": user.email, "password": "a-password-nobody-keeps"}),
            )
            .await;
        assert!(matches!(tried.status.as_u16(), 404 | 405), "{path}");
        assert_eq!(tried.text, "", "{path}");
    }
}

// --- a user's own calls -----------------------------------------------------------------------------

#[tokio::test]
async fn a_token_nobody_signed_is_nobody_s() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let token = session["access_token"].as_str().unwrap();
    let claims = claims_of(token);
    let parts: Vec<&str> = token.split('.').collect();
    let h = &h;
    let put = |bearer: String| async move {
        h.as_user(&bearer, "PATCH", "/me", json!({"user_metadata": {"hacked": true}}))
            .await
    };
    let encoded = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());

    let none = h.send("PATCH", "/me", &[], Some("{}")).await;
    assert_eq!(none.refused(401, "token_missing"), "A bearer token is required");
    h.send("PATCH", "/me", &[("authorization", token)], Some("{}"))
        .await
        .refused(401, "token_missing");
    h.send("DELETE", "/session", &[("authorization", "Basic abc")], None)
        .await
        .refused(401, "token_missing");

    let garbage = put("no-token".to_owned()).await;
    assert_eq!(
        garbage.refused(401, "token_invalid"),
        "The bearer token is invalid: token is malformed: token contains an invalid number of segments"
    );
    // The user's own claims: signed by the host's admin key, with the published key as a secret, unsigned,
    // signed by another key under ours' name, or changed after signing.
    let published = h.keys.jwks()["keys"][0].to_string();
    let stranger = JwkKeys::from_json(&Secret::new(STRANGER_JWKS.to_owned()), None).unwrap();
    let mut longer = claims.clone();
    longer["exp"] = json!(claims["exp"].as_i64().unwrap() + 86_400);
    let forgeries = [
        admin_signed(&claims),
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
        // An algorithm other than the key's, its signature kept.
        format!(
            "{}.{}.{}",
            encoded(json!({"alg": "ES384", "kid": "test-key", "typ": "at+jwt"})),
            parts[1],
            parts[2]
        ),
    ];
    for forged in forgeries {
        let refused = put(forged.clone()).await;
        assert!(
            refused
                .refused(401, "token_invalid")
                .starts_with("The bearer token is invalid: "),
            "{forged}"
        );
    }
    // Signed with our key, and still no access token of ours (RFC 9068 section 4): another type, an
    // issuer or an audience not ours. The same, typed and ours, is taken.
    let with = |name: &str, value: Value| {
        let mut changed = claims.clone();
        changed[name] = value;
        changed
    };
    let ours = es256(Some("at+jwt"), &claims);
    h.as_user(&ours, "PATCH", "/me", json!({})).await.ok();
    for (typ, changed, why) in [
        (None, claims.clone(), "typ"),
        (Some("JWT"), claims.clone(), "typ"),
        (Some("secevent+jwt"), claims.clone(), "typ"),
        (Some("at+jwt"), with("iss", json!("https://other.example.test")), "iss"),
        (Some("at+jwt"), with("iss", json!(format!("{ISSUER}/"))), "iss"),
        (Some("at+jwt"), with("aud", json!("someone-else")), "aud"),
        (Some("at+jwt"), with("aud", json!(["someone-else"])), "aud"),
    ] {
        let refused = put(es256(typ, &changed)).await;
        let said = refused.refused(401, "token_invalid");
        assert!(said.contains(why), "{typ:?} {why}: {said}");
    }
    // The admin key is no user's token either.
    put(h.admin_key()).await.refused(401, "token_invalid");
    let unhacked = h
        .admin("GET", &format!("/admin/users/{}", user.id), Value::Null)
        .await
        .ok()
        .clone();
    assert!(unhacked["user_metadata"].get("hacked").is_none());

    // Its hour over, the token is refused; the refresh token outlives it.
    h.advance(3599);
    put(token.to_owned()).await.ok();
    h.advance(1);
    let expired = put(token.to_owned()).await;
    assert_eq!(
        expired.refused(401, "token_invalid"),
        "The bearer token is invalid: token has invalid claims: token is expired"
    );
    let renewed = h.refresh(&session["refresh_token"]).await.ok().clone();

    // A token of ours for a user that is gone.
    let deleted = h
        .admin("DELETE", &format!("/admin/users/{}", user.id), Value::Null)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = put(renewed["access_token"].as_str().unwrap().to_owned()).await;
    assert_eq!(gone.refused(401, "user_not_found"), "The token's user no longer exists");
}

/// An access token and an admin key are held to the form of a token too, each signed by its own key.
#[tokio::test]
async fn a_token_good_but_for_its_form_is_no_bearer() {
    let h = harness!();
    let session = h.sign_in(&h.user(json!({})).await).await;
    let mut access = claims_of(session["access_token"].as_str().unwrap());
    access["nbf"] = json!(0);
    let header = json!({"alg": "ES256", "kid": "test-key", "typ": "at+jwt"});
    let access = tokens(&header, &access, &signing(PRIVATE_PART));
    let far = h.clock.now().as_second() + 3600;
    let admin = json!({"iss": ISSUER, "sub": "the-host", "aud": ISSUER, "exp": far, "nbf": 0});
    let header = json!({"alg": "ES256", "kid": "admin-key", "typ": "admin+jwt"});
    let admin = tokens(&header, &admin, &signing(ADMIN_PRIVATE_PART));
    for ((good, refused), verb, path) in [(access, "PATCH", "/me"), (admin, "GET", "/admin/users?per_page=1")] {
        h.as_user(&good, verb, path, json!({})).await.ok();
        for (case, why, token) in refused {
            let answer = h.as_user(&token, verb, path, json!({})).await;
            let said = match why {
                // RFC 6750 section 2.1: a bearer token has no space in it.
                _ if token.contains(' ') => "A bearer token is required",
                "malformed" => "The bearer token is invalid: token is malformed",
                "wrong_algorithm" => "The bearer token is invalid: token is unverifiable",
                _ => "The bearer token is invalid: token signature is invalid",
            };
            let refused = answer.status == 401 && answer.body["detail"].as_str().unwrap().starts_with(said);
            assert!(refused, "{path}, {case}: {}", answer.text);
        }
    }
}

#[tokio::test]
async fn metadata_is_saved_over_the_keys_held_and_nothing_else_is_the_client_s() {
    let h = harness!();
    let user = h
        .user(json!({"user_metadata": {"first_name": "Maria", "last_name": "Pappa"}}))
        .await;
    let session = h.sign_in(&user).await;
    let token = session["access_token"].as_str().unwrap();
    let put = |body: Value| h.as_user(token, "PATCH", "/me", body);

    let chosen = put(json!({"user_metadata": {"account_role": "student"}}))
        .await
        .ok()
        .clone();
    assert_eq!(
        chosen["user_metadata"],
        json!({"account_role": "student", "first_name": "Maria", "last_name": "Pappa"})
    );
    let renamed = put(json!({"user_metadata": {"first_name": "Eleni", "last_name": null}}))
        .await
        .ok()
        .clone();
    assert_eq!(
        renamed["user_metadata"],
        json!({"account_role": "student", "first_name": "Eleni"})
    );
    assert_eq!(put(json!({})).await.ok()["user_metadata"], renamed["user_metadata"]);
    assert_eq!(put(json!({"user_metadata": {}})).await.ok()["id"], user.id.as_str());

    // The host application's trigger raises on purpose: PostgreSQL's error, told as the problem's
    // `database`.
    let long = put(json!({"user_metadata": {"first_name": "x".repeat(201)}})).await;
    assert_eq!(long.refused(500, "server_error"), "Error updating user");
    assert_eq!(
        long.body["database"],
        json!({"code": "P0001", "message": "a name is 200 characters at most"})
    );
    assert_eq!(put(json!({})).await.ok()["user_metadata"]["first_name"], "Eleni");

    // Its address, or any field but its metadata: not the client's to write, and refused, not left unused.
    for body in [
        json!({"email": "other@example.test"}),
        json!({"app_metadata": {"plan": "paid"}}),
    ] {
        put(body).await.refused(400, "invalid_json");
    }
    h.send(
        "PATCH",
        "/me",
        &[("authorization", &format!("Bearer {token}"))],
        Some("{not json"),
    )
    .await
    .refused(400, "invalid_json");
    let email = h.db.the_cell("users", "email", "id", &user.id).await;
    assert_eq!(email, user.email.as_str());
}

/// A user's metadata that is this many bytes as JSON, its letters of two bytes each but for the last.
fn metadata_of(bytes: usize) -> Value {
    let left = bytes - r#"{"note":""}"#.len();
    let metadata = json!({"note": "ω".repeat(left / 2) + &"x".repeat(left % 2)});
    assert_eq!(metadata.to_string().len(), bytes);
    metadata
}

#[tokio::test]
async fn a_user_s_metadata_is_held_to_its_size_whoever_writes_it() {
    const CODE: &str = "user_metadata_too_large";
    let h = harness!();

    // Made by an admin: two kilobytes, and not a byte more.
    let email = format!("large-{}@example.test", Uuid::new_v4().simple());
    let new = |bytes| json!({"email": email, "confirmed": true, "user_metadata": metadata_of(bytes)});
    let past = h.admin("POST", "/admin/users", new(2049)).await;
    assert_eq!(past.refused(400, CODE), "A user's metadata is 2048 bytes at most");
    assert_eq!(h.db.count("users", "email", &email).await, 0);
    let made = h.admin("POST", "/admin/users", new(2048)).await.ok().clone();
    let user = User {
        id: made["id"].as_str().unwrap().to_owned(),
        email,
    };

    // As large as it may be, it leaves the access token small enough for the session's cookie.
    let session = h.sign_in(&user).await;
    let token = session["access_token"].as_str().unwrap();
    assert_eq!(claims_of(token)["user_metadata"], metadata_of(2048));
    assert!("__Host-aeacus_access".len() + token.len() <= 4096, "{}", token.len());

    // Changed by the user: what is measured is the whole, not what is sent, and nothing is saved past it.
    let me = |metadata: Value| h.as_user(token, "PATCH", "/me", json!({"user_metadata": metadata}));
    me(json!({"k": 1})).await.refused(400, CODE);
    me(metadata_of(2049)).await.refused(400, CODE);
    assert_eq!(me(json!({"gone": null})).await.ok()["user_metadata"], metadata_of(2048));
    let fits = me(json!({"k": 1, "note": null})).await.ok().clone();
    assert_eq!(fits["user_metadata"], json!({"k": 1}));

    // Changed by an admin: no part of a change past it is saved. What the host keeps has no such limit.
    let path = format!("/admin/users/{}", user.id);
    let change = json!({"user_metadata": metadata_of(2048), "app_metadata": {"plan": "paid"}, "banned": true});
    h.admin("PATCH", &path, change).await.refused(400, CODE);
    let kept = h.admin("GET", &path, Value::Null).await.ok().clone();
    assert_eq!(
        (&kept["user_metadata"], &kept["app_metadata"]),
        (&json!({"k": 1}), &json!({}))
    );
    assert_eq!(kept["banned"], false);
    let change = json!({"user_metadata": {"k": null, "note": "ω"}, "app_metadata": metadata_of(4096)});
    h.admin("PATCH", &path, change).await.ok();

    // What was refused has no entry.
    let audited = h.audited(&user.id).await;
    let times = |action: &str| audited.iter().filter(|entry| *entry == action).count();
    assert_eq!(times("user_changed"), 3);

    // The limit is the host's to set: `{"k":1}` is seven bytes.
    let h = harness!(|config| config.max_user_metadata = 7, None);
    let session = h.sign_in(&h.user(json!({})).await).await;
    let token = session["access_token"].as_str().unwrap();
    let me = |metadata: Value| h.as_user(token, "PATCH", "/me", json!({"user_metadata": metadata}));
    me(json!({"k": 1})).await.ok();
    let past = me(json!({"k": 10})).await;
    assert_eq!(past.refused(400, CODE), "A user's metadata is 7 bytes at most");
}

#[tokio::test]
async fn a_session_is_for_the_role_its_client_named_and_the_hook_accepted() {
    let h = harness!();
    let user = h.user(json!({"user_metadata": {"first_name": "Maria"}})).await;
    let student = h.add_account(&user, "student").await;
    let claims = |session: &Value| claims_of(session["access_token"].as_str().unwrap());
    let account = |claims: &Value| {
        let named = |name: &str| claims[name].as_str().map(str::to_owned);
        (named("account_id"), named("account_role"))
    };

    // No role named: a session for no account, whatever the client wrote into its metadata.
    let unnamed = h.sign_in(&user).await;
    let forged = "00000000-0000-4000-8000-000000000001";
    let data = json!({"user_metadata": {"account_id": forged, "account_role": "student"}});
    h.as_user(unnamed["access_token"].as_str().unwrap(), "PATCH", "/me", data)
        .await
        .ok();
    let unnamed = h.refresh(&unnamed["refresh_token"]).await.ok().clone();
    assert_eq!(account(&claims(&unnamed)), (None, None));
    assert_eq!(claims(&unnamed)["user_metadata"]["account_id"], forged);

    // Named as the session is made: the hook's account of it, at every renewal too.
    let as_student = h.sign_in_as(&user, "student").await.ok().clone();
    let held = (Some(student.clone()), Some("student".to_owned()));
    assert_eq!(account(&claims(&as_student)), held);
    let as_student = h.refresh(&as_student["refresh_token"]).await.ok().clone();
    assert_eq!(account(&claims(&as_student)), held);

    // A role the user has no account of: the hook's refusal, and no session. Not a role's name: ours.
    let refused = h.sign_in_as(&user, "teacher").await;
    assert_eq!(refused.refused(403, "hook_refused"), "No account of this role");
    h.sign_in_as(&user, "Teacher!").await.refused(400, "invalid_request");
    // A refusal the hook gave a code of its own has it, in the audit log too.
    let closed = h.sign_in_as(&user, "closed").await;
    assert_eq!(closed.refused(403, "account_closed"), "This account is closed");
    assert!(
        h.told(&user.id)
            .await
            .contains(&"sign_in_refused:account_closed".to_owned())
    );
    // One of the crate's own it can't have: this one would be left out of the audit log as malformed.
    let borrowed = h.sign_in_as(&user, "borrowed").await;
    assert_eq!(borrowed.refused(403, "hook_refused"), "Not by this role");
    let told = h.told(&user.id).await;
    let refused = told.iter().filter(|said| *said == "sign_in_refused:hook_refused");
    assert_eq!(refused.count(), 2, "{told:?}");

    // Refused at a renewal, the session keeps its refresh token and its role.
    h.refresh_as(&as_student["refresh_token"], "teacher")
        .await
        .refused(403, "hook_refused");
    let as_student = h.refresh(&as_student["refresh_token"]).await.ok().clone();
    assert_eq!(account(&claims(&as_student)), held);

    // Named at a renewal, once the user has the account: this session's from then on, and no other's.
    let teacher = h.add_account(&user, "teacher").await;
    let other = h.sign_in_as(&user, "student").await.ok().clone();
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
    let audit = h.audit(&user.id).await;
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
    let user = h.user(json!({})).await;
    let account = h.add_account(&user, "student").await;
    let (code, verifier) = h.opened_link(&user).await;
    let body = json!({"code": code, "code_verifier": verifier, "account_role": "student"});
    let session = h.call("POST", "/magic-link/session", body).await.ok().clone();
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
        let user = h.user(json!({})).await;
        let link = h.generate(&user).await;
        let verify = h.verify_link(&link["token"]).await;
        assert_eq!(verify.status.as_u16(), 500, "{function}: {}", verify.text);
        assert!(!verify.text.contains("access_token"));
        // Nothing was used up or made by the attempt.
        let left = (
            h.db.count("sessions", "user_id", &user.id).await,
            h.db.count("magic_link_tokens", "user_id", &user.id).await,
        );
        assert_eq!(left, (0, 1), "{function}");
    }
    // Each claim the hook must keep, written over: `typ` is the header's, and the hook names no
    // audience without ours.
    let h = harness!(|_| {}, Some("public.hook_takes_over"));
    for claim in [
        "sub",
        "iss",
        "exp",
        "iat",
        "jti",
        "sid",
        "amr",
        "auth_time",
        "typ",
        "aud",
    ] {
        let user = h.user(json!({"app_metadata": {"take": claim}})).await;
        let link = h.generate(&user).await;
        let verify = h.verify_link(&link["token"]).await;
        assert_eq!(verify.status.as_u16(), 500, "{claim}: {}", verify.text);
    }
    // The user's own it may change.
    let user = h.user(json!({"app_metadata": {"take": "email"}})).await;
    let link = h.generate(&user).await;
    let session = h.verify_link(&link["token"]).await.ok().clone();
    let claims = claims_of(session["access_token"].as_str().unwrap());
    assert_eq!(claims["email"], "00000000-0000-4000-8000-000000000001");
    // PostgreSQL's hook is a function's name, written into its statement: nothing else is taken for one.
    #[cfg(feature = "postgres")]
    if let Db::Postgres(pool) = &h.db {
        for name in ["hook", "public.hook; DROP TABLE users", "public.\"hook\"", "a.b.c"] {
            let hook = aeacus::store::postgres::PgFunctionHook::new(pool.clone(), name);
            assert!(hook.is_err(), "{name}");
        }
    }
}

#[tokio::test]
async fn signing_out_ends_this_session_the_others_or_all() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let (here, elsewhere, third) = (h.sign_in(&user).await, h.sign_in(&user).await, h.sign_in(&user).await);
    let token = |session: &Value| session["access_token"].as_str().unwrap().to_owned();
    let gone = "The token's session has ended";

    // This session ends by revoking its refresh token (RFC 7009).
    let refresh = here["refresh_token"].as_str().unwrap();
    let signed_out = h.revoke(&format!("token={refresh}")).await;
    assert_eq!((signed_out.status, signed_out.text.as_str()), (StatusCode::OK, ""));
    assert_eq!(
        h.refresh(&here["refresh_token"])
            .await
            .refused(401, "refresh_token_invalid"),
        "The refresh token is unknown"
    );
    assert_eq!(
        h.as_user(&token(&here), "PATCH", "/me", json!({}))
            .await
            .refused(401, "session_ended"),
        gone
    );
    h.as_user(&token(&here), "DELETE", "/session", Value::Null)
        .await
        .refused(401, "session_ended");
    h.refresh(&elsewhere["refresh_token"]).await.ok();

    // `this` is no scope: revoking is the one way to end the caller's own session.
    for scope in ["nowhere", "this"] {
        let path = format!("/session?scope={scope}");
        h.as_user(&token(&elsewhere), "DELETE", &path, Value::Null)
            .await
            .refused(400, "invalid_request");
    }
    // The others, or all, only after a fresh proof (OWASP ASVS 5.0, 7.5.2): the sign-in that opened
    // the session is not one. Refused as RFC 9470 section 3 says, and nothing ends.
    for path in ["/session?scope=others", "/session"] {
        let stale = h.as_user(&token(&elsewhere), "DELETE", path, Value::Null).await;
        stale.refused(401, "insufficient_user_authentication");
        let challenge = stale.headers["www-authenticate"].to_str().unwrap();
        assert!(challenge.contains(r#"max_age="300""#), "{challenge}");
    }
    h.as_user(&token(&third), "PATCH", "/me", json!({})).await.ok();
    assert!(
        h.audited(&user.id)
            .await
            .contains(&"sign_out_refused:insufficient_user_authentication".to_owned())
    );
    // One proof is good for as long as a proof is fresh, five minutes, for any number of sign-outs
    // from the session it was made in; then another is asked.
    h.prove_again(&token(&elsewhere), &user).await;
    h.advance(300);
    assert_eq!(
        h.as_user(&token(&elsewhere), "DELETE", "/session?scope=others", Value::Null)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    h.as_user(&token(&third), "PATCH", "/me", json!({}))
        .await
        .refused(401, "session_ended");
    h.as_user(&token(&elsewhere), "PATCH", "/me", json!({})).await.ok();
    let fourth = h.sign_in(&user).await;
    // A proof made in one session is not another's.
    h.as_user(&token(&fourth), "DELETE", "/session", Value::Null)
        .await
        .refused(401, "insufficient_user_authentication");
    assert_eq!(
        h.as_user(&token(&elsewhere), "DELETE", "/session?scope=others", Value::Null)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    h.as_user(&token(&fourth), "PATCH", "/me", json!({}))
        .await
        .refused(401, "session_ended");
    h.advance(1);
    h.as_user(&token(&elsewhere), "DELETE", "/session", Value::Null)
        .await
        .refused(401, "insufficient_user_authentication");
    h.prove_again(&token(&elsewhere), &user).await;
    assert_eq!(
        h.as_user(&token(&elsewhere), "DELETE", "/session", Value::Null)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    h.as_user(&token(&elsewhere), "PATCH", "/me", json!({}))
        .await
        .refused(401, "session_ended");
    assert!(h.db.refresh_tokens(&user.id).await.is_empty());
    // Each of the three is an entry that says how many ended with it.
    let entries = h.audit(&user.id).await;
    let ended = entries
        .iter()
        .filter(|entry| entry["action"] == "signed_out" && !entry["scope"].is_null())
        .map(|entry| (entry["scope"].clone(), entry["sessions_ended"].clone()));
    let one = |scope: &str| (json!(scope), json!(1));
    assert_eq!(ended.collect::<Vec<_>>(), [one("others"), one("others"), one("all")]);
}

/// OWASP ASVS 5.0, 7.1.2: how many sessions a user may have at once is the host's to say. Past the
/// limit a sign-in is never refused: the session last used longest ago gives way, in the step that
/// makes the new one, and the audit log says which.
#[tokio::test]
async fn a_sign_in_past_the_limit_a_host_set_ends_the_session_used_longest_ago() {
    let h = harness!(|config| config.max_sessions = Some(2), None);
    let user = h.user(json!({})).await;
    let token = |session: &Value| session["access_token"].as_str().unwrap().to_owned();
    let (first, second) = (h.sign_in(&user).await, h.sign_in(&user).await);
    // The older of the two is renewed, and so used last.
    h.advance(60);
    let first = h.refresh(&first["refresh_token"]).await.ok().clone();
    h.advance(60);
    let third = h.sign_in(&user).await;

    h.as_user(&token(&second), "PATCH", "/me", json!({}))
        .await
        .refused(401, "session_ended");
    h.refresh(&second["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
    for kept in [&first, &third] {
        h.as_user(&token(kept), "PATCH", "/me", json!({})).await.ok();
    }
    assert_eq!(h.db.count("sessions", "user_id", &user.id).await, 2);
    // The entry names the session ended and the one it gave way to, and no token.
    let ended: Vec<Value> = h.audit(&user.id).await;
    let ended: Vec<&Value> = ended
        .iter()
        .filter(|entry| entry["action"] == "session_ended")
        .collect();
    let sid = |session: &Value| claims_of(&token(session))["sid"].clone();
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert_eq!(ended[0]["reason"], "too_many_sessions");
    assert_eq!(
        (&ended[0]["session_id"], &ended[0]["for_session"]),
        (&sid(&second), &sid(&third))
    );

    // With no limit, the default, any number.
    let h = harness!();
    let user = h.user(json!({})).await;
    for _ in 0..5 {
        h.sign_in(&user).await;
    }
    assert_eq!(h.db.count("sessions", "user_id", &user.id).await, 5);
}

/// OWASP ASVS 5.0, 7.4.5: an admin ends the sessions of one user.
#[tokio::test]
async fn an_admin_ends_a_user_s_sessions() {
    let h = harness!();
    let (user, other) = (h.user(json!({})).await, h.user(json!({})).await);
    let token = |session: &Value| session["access_token"].as_str().unwrap().to_owned();
    let (one, two, theirs) = (h.sign_in(&user).await, h.sign_in(&user).await, h.sign_in(&other).await);
    let path = format!("/admin/users/{}/sessions", user.id);

    // Only an admin: a user's own token is not one, and nothing ends.
    h.as_user(&token(&one), "DELETE", &path, Value::Null)
        .await
        .refused(403, "not_admin");
    h.as_user(&token(&one), "DELETE", "/admin/sessions", Value::Null)
        .await
        .refused(403, "not_admin");
    h.as_user(&token(&one), "PATCH", "/me", json!({})).await.ok();

    // One user's: all of them, with their refresh tokens, and nobody else's. The user stays.
    assert_eq!(h.admin("DELETE", &path, Value::Null).await.ok()["sessions_ended"], 2);
    for ended in [&one, &two] {
        h.as_user(&token(ended), "PATCH", "/me", json!({}))
            .await
            .refused(401, "session_ended");
        h.refresh(&ended["refresh_token"])
            .await
            .refused(401, "refresh_token_invalid");
    }
    assert!(h.db.refresh_tokens(&user.id).await.is_empty());
    h.as_user(&token(&theirs), "PATCH", "/me", json!({})).await.ok();
    assert_eq!(h.admin("DELETE", &path, Value::Null).await.ok()["sessions_ended"], 0);
    let nobody = format!("/admin/users/{}/sessions", uuid::Uuid::new_v4());
    h.admin("DELETE", &nobody, Value::Null)
        .await
        .refused(404, "user_not_found");
    let entries = h.audit(&user.id).await;
    let entry = entries.iter().rfind(|entry| entry["sessions_ended"] == 2).unwrap();
    assert_eq!(
        (&entry["action"], &entry["by"], &entry["scope"]),
        (&json!("signed_out"), &json!("admin"), &json!("all"))
    );

    // Everyone's is tested where a test has a database of its own (`each/expiry.rs`).
}

/// The answer to a revocation, as a client sees it: status, headers, body.
fn seen(answer: &Answer) -> (StatusCode, Vec<(String, String)>, String) {
    let mut headers: Vec<(String, String)> = answer
        .headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_str().unwrap().to_owned()))
        .collect();
    headers.sort();
    (answer.status, headers, answer.text.clone())
}

/// RFC 7009 section 2.1: revoking a refresh token ends its session, with its refresh tokens and its
/// access tokens; the user's other sessions go on. The audit entry keeps the session, not the token.
#[tokio::test]
async fn a_refresh_token_revoked_ends_its_session() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let (session, other) = (h.sign_in(&user).await, h.sign_in(&user).await);
    let (access, refresh) = (
        session["access_token"].as_str().unwrap(),
        session["refresh_token"].as_str().unwrap(),
    );

    // Hinted as the other type: the hint is not needed (section 2.1).
    let revoked = h.revoke(&format!("token={refresh}&token_type_hint=access_token")).await;
    assert_eq!((revoked.status, revoked.text.as_str()), (StatusCode::OK, ""));
    assert!(revoked.not_stored() && revoked.headers.get("content-type").is_none());
    h.as_user(access, "PATCH", "/me", json!({}))
        .await
        .refused(401, "session_ended");
    h.refresh(&session["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
    h.refresh(&other["refresh_token"]).await.ok();

    let sid = claims_of(access)["sid"].clone();
    let audit = h.audit(&user.id).await;
    let entry = audit.iter().find(|entry| entry["action"] == "signed_out").unwrap();
    assert_eq!(
        (&entry["session_id"], &entry["revoked"]),
        (&sid, &json!("refresh_token"))
    );
    assert!(!entry.to_string().contains(refresh), "{entry}");
}

/// RFC 7009 section 2.1 lets an access token's revocation revoke more: it ends its session too, once
/// verified as the bearer check verifies it.
#[tokio::test]
async fn an_access_token_revoked_ends_its_session() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let (session, other) = (h.sign_in(&user).await, h.sign_in(&user).await);
    let access = session["access_token"].as_str().unwrap();

    assert_eq!(h.revoke(&format!("token={access}")).await.status, StatusCode::OK);
    h.as_user(access, "PATCH", "/me", json!({}))
        .await
        .refused(401, "session_ended");
    h.refresh(&session["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
    let still = other["access_token"].as_str().unwrap();
    h.as_user(still, "PATCH", "/me", json!({})).await.ok();
    let audit = h.audit(&user.id).await;
    let entry = audit.iter().find(|entry| entry["action"] == "signed_out").unwrap();
    assert_eq!(entry["revoked"], "access_token");
}

/// RFC 7009 section 2.2: a 200 for a token that was live, already revoked, malformed or unknown, the
/// same to the byte. What does not verify as an access token of ours, an expired one included, ends
/// nothing. A request without one token is malformed (RFC 6749 section 5.2).
#[tokio::test]
async fn every_token_revoked_is_answered_the_same() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let refresh = session["refresh_token"].as_str().unwrap().to_owned();
    let live = h.revoke(&format!("token={refresh}")).await;

    let expiring = h.sign_in(&user).await;
    let expired = expiring["access_token"].as_str().unwrap();
    h.advance(3601);
    let forged = admin_signed(&claims_of(expired));
    let admin_key = h.admin_key();
    for form in [
        format!("token={refresh}"),
        format!("token={}", session["access_token"].as_str().unwrap()),
        format!("token={}", "ab".repeat(32)),
        "token=not%20a%20token&token_type_hint=refresh_token".to_owned(),
        "token=a.b.c&token_type_hint=something_else".to_owned(),
        format!("token={expired}"),
        format!("token={forged}"),
        format!("token={admin_key}"),
    ] {
        assert_eq!(seen(&h.revoke(&form).await), seen(&live), "{form}");
    }
    // The expired access token ended nothing.
    h.refresh(&expiring["refresh_token"]).await.ok();
    let ended = h.audit(&user.id).await;
    assert_eq!(ended.iter().filter(|entry| entry["action"] == "signed_out").count(), 1);

    // The form is decoded: a token sent percent-encoded is the token.
    let fresh = h.sign_in(&user).await;
    let encoded: String = fresh["refresh_token"]
        .as_str()
        .unwrap()
        .bytes()
        .map(|byte| format!("%{byte:02X}"))
        .collect();
    assert_eq!(seen(&h.revoke(&format!("token={encoded}")).await), seen(&live));
    h.refresh(&fresh["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");

    for form in ["", "token=", "token_type_hint=refresh_token", "token=a&token=b"] {
        let refused = h.revoke(form).await;
        refused.refused(400, "invalid_request");
        assert!(refused.not_stored(), "{form}");
    }
}

// --- the admin's calls -------------------------------------------------------------------------------

#[tokio::test]
async fn only_an_admin_key_is_an_admin() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let h = &h;
    let list = |bearer: String| async move { h.as_user(&bearer, "GET", "/admin/users?per_page=1", Value::Null).await };
    let far = h.clock.now().as_second() + 3600;

    let none = h
        .send("GET", "/admin/users?per_page=1", &[("x-api-key", &h.admin_key())], None)
        .await;
    assert_eq!(none.refused(401, "token_missing"), "A bearer token is required");
    // A user's token, whatever its metadata says.
    let token = session["access_token"].as_str().unwrap();
    h.as_user(token, "PATCH", "/me", json!({"user_metadata": {"role": "admin"}}))
        .await
        .ok();
    let renewed = h.refresh(&session["refresh_token"]).await.ok().clone();
    assert_eq!(
        list(renewed["access_token"].as_str().unwrap().to_owned())
            .await
            .refused(403, "not_admin"),
        "Only an admin may do this"
    );
    // Nor whatever its claims say: only the host's own key makes an admin key.
    let mut claims = claims_of(renewed["access_token"].as_str().unwrap());
    claims["role"] = json!("admin");
    let token_with_role = h.keys.sign(claims.as_object().unwrap()).unwrap().into_inner();
    list(token_with_role).await.refused(403, "not_admin");
    // An admin key is typed as one, signed by the host's key, made for this server alone, and neither
    // past its time nor before it: each without the others is no key.
    let good = json!({"aud": ISSUER, "exp": far});
    list(admin_signed(&good)).await.ok();
    let now = h.clock.now().as_second();
    list(admin_signed(&json!({"aud": ISSUER, "exp": now + 1, "nbf": now})))
        .await
        .ok();
    for forged in [
        // The server's own key signs no admin key, and a stranger's none under the host's name.
        es256(Some("admin+jwt"), &good),
        signed_by(STRANGER_PART, "admin-key", Some("admin+jwt"), &good),
        // The host's key under another type, or none.
        signed_by(ADMIN_PRIVATE_PART, "admin-key", Some("at+jwt"), &good),
        signed_by(ADMIN_PRIVATE_PART, "admin-key", None, &good),
        // Another server's, two servers', nobody's.
        admin_signed(&json!({"aud": "https://other.example.test", "exp": far})),
        admin_signed(&json!({"aud": [ISSUER, "https://other.example.test"], "exp": far})),
        admin_signed(&json!({"exp": far})),
        // Past its time.
        admin_signed(&json!({"aud": ISSUER, "exp": far - 7200})),
        admin_signed(&json!({"aud": ISSUER, "exp": now})),
        // Before it.
        admin_signed(&json!({"aud": ISSUER, "exp": far, "nbf": now + 1})),
        // A shared secret makes nothing: no HS256 token is taken.
        hs256(
            "a-secret-of-thirty-two-bytes-or-more-",
            &json!({"role": "admin", "exp": far}),
        ),
    ] {
        list(forged).await.refused(401, "token_invalid");
    }
    for (method, path) in [
        ("POST", "/admin/users"),
        ("POST", "/admin/magic-links"),
        ("GET", "/admin/users/x"),
        ("PATCH", "/admin/users/x"),
        ("DELETE", "/admin/users/x"),
    ] {
        h.as_user(token, method, path, json!({}))
            .await
            .refused(403, "not_admin");
    }

    let listed = list(h.admin_key()).await.ok().clone();
    assert_eq!(listed["users"].as_array().unwrap().len(), 1);
    assert!(listed["total"].as_u64().unwrap() >= 1, "{listed}");
    assert_eq!(listed["users"][0].as_object().unwrap().len(), USER_FIELDS.len());
    // A key with no `exp`, or one that is no NumericDate (RFC 7519 section 4.1.4), would never expire.
    assert_eq!(
        list(admin_signed(&json!({"aud": ISSUER})))
            .await
            .refused(401, "token_invalid"),
        "The bearer token is invalid: missing exp claim"
    );
    for exp in [json!("never"), json!(null), json!({"at": far})] {
        list(admin_signed(&json!({"aud": ISSUER, "exp": exp})))
            .await
            .refused(401, "token_invalid");
    }
    h.admin("GET", "/admin/users?per_page=many", Value::Null)
        .await
        .refused(400, "invalid_request");
    h.admin("GET", "/admin/users?per_page=100000", Value::Null).await.ok();
    // A page number is refused, whatever it says: ignored, every one would answer the first page.
    for query in ["page=2", "page=", "per_page=1&page=1"] {
        h.admin("GET", &format!("/admin/users?{query}"), Value::Null)
            .await
            .refused(400, "invalid_request");
    }
}

#[tokio::test]
async fn an_admin_counts_users_and_pages_through_them() {
    let h = harness!();
    let h = &h;
    let mark = Uuid::new_v4().simple().to_string();
    // Made at once: only the order's second key, the id, tells them apart.
    for name in ["a", "b", "c", "d"] {
        let email = format!("List-{mark}-{name}@Example.Test");
        h.admin("POST", "/admin/users", json!({ "email": email })).await.ok();
    }
    let list = |query: String| async move { h.admin("GET", &format!("/admin/users?{query}"), Value::Null).await };
    let ids = |page: &Value| -> Vec<Value> {
        page["users"]
            .as_array()
            .unwrap()
            .iter()
            .map(|user| user["id"].clone())
            .collect()
    };

    // The filter is a part of the address, in any case, and the total counts what it holds.
    let all = list(format!("email={}&per_page=10", mark.to_uppercase()))
        .await
        .ok()
        .clone();
    assert_eq!((all["total"].clone(), ids(&all).len()), (json!(4), 4));
    assert!(all.get("next").is_none(), "{all}");
    assert_eq!(
        list(format!("email={mark}")).await.ok()["users"],
        all["users"],
        "the order changed"
    );
    // Four users, two to a page: the second page is the last, and says so.
    let first = list(format!("email={mark}&per_page=2")).await.ok().clone();
    assert_eq!(first["total"], 4);
    let next = first["next"].as_str().unwrap().to_owned();
    let second = list(format!("email={mark}&per_page=2&after={next}")).await.ok().clone();
    assert!(second.get("next").is_none(), "{second}");
    assert_eq!([ids(&first), ids(&second)].concat(), ids(&all));
    // A user made while an admin reads moves no one onto the next page twice.
    h.advance(1);
    h.admin(
        "POST",
        "/admin/users",
        json!({ "email": format!("list-{mark}-e@example.test") }),
    )
    .await
    .ok();
    let again = list(format!("email={mark}&per_page=2&after={next}")).await.ok().clone();
    assert_eq!((ids(&again), again["total"].clone()), (ids(&second), json!(5)));
    // `%` and `_` are no wildcards.
    for wild in ["%25", "_"] {
        assert_eq!(list(format!("email={mark}{wild}")).await.ok()["total"], 0, "{wild}");
    }
    for bad in ["x", "1.x", "x.0000", "99999999999999999999.0"] {
        list(format!("after={bad}")).await.refused(400, "invalid_request");
    }
}

#[tokio::test]
async fn an_admin_makes_changes_and_deletes_users() {
    let h = harness!();
    let email = format!("Admin-Made-{}@Example.Test", Uuid::new_v4().simple());
    let body = json!({"email": email, "confirmed": true, "user_metadata": {"first_name": "Maria"}});

    let created = h.admin("POST", "/admin/users", body.clone()).await.ok().clone();
    let id = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["email"], email.to_lowercase());
    // A user is shown by these alone.
    let mut fields: Vec<&str> = created.as_object().unwrap().keys().map(String::as_str).collect();
    fields.sort_unstable();
    assert_eq!(fields, USER_FIELDS);
    assert!(created["confirmed_at"].is_string());
    assert!(created["last_sign_in_at"].is_null());
    assert_eq!(
        (&created["banned"], &created["ban_seconds_left"]),
        (&json!(false), &json!(0))
    );
    assert_eq!(created["user_metadata"], json!({"first_name": "Maria"}));
    assert_eq!(created["app_metadata"], json!({}));

    // The address is taken, in any case.
    let taken = h.admin("POST", "/admin/users", body.clone()).await;
    assert_eq!(taken.refused(409, "email_taken"), "A user has this address already");
    let shouted = json!({"email": email.to_uppercase()});
    h.admin("POST", "/admin/users", shouted)
        .await
        .refused(409, "email_taken");
    h.admin("POST", "/admin/users", json!({}))
        .await
        .refused(400, "invalid_request");
    h.admin(
        "POST",
        "/admin/users",
        json!({"email": "x@example.test", "banned": true, "ban_duration": "a while"}),
    )
    .await
    .refused(400, "invalid_request");
    let key = format!("Bearer {}", h.admin_key());
    let as_admin = [("authorization", key.as_str())];
    h.send("POST", "/admin/users", &as_admin, Some("{not json"))
        .await
        .refused(400, "invalid_json");

    // Found, changed.
    let path = format!("/admin/users/{id}");
    assert_eq!(
        h.admin("GET", &path, Value::Null).await.ok()["confirmed_at"],
        created["confirmed_at"]
    );
    let changed = h
        .admin(
            "PATCH",
            &path,
            json!({"user_metadata": {"first_name": "Eleni", "last_name": "Pappa"}, "app_metadata": {"plan": "free"}}),
        )
        .await
        .ok()
        .clone();
    assert_eq!(
        changed["user_metadata"],
        json!({"first_name": "Eleni", "last_name": "Pappa"})
    );
    assert_eq!(changed["app_metadata"]["plan"], "free");
    h.admin("PATCH", &path, json!({"email": "other@example.test"}))
        .await
        .refused(400, "invalid_request");
    h.admin("PATCH", &path, json!({"banned": true, "ban_duration": "soon"}))
        .await
        .refused(400, "invalid_request");
    let long = h
        .admin(
            "PATCH",
            &path,
            json!({"user_metadata": {"first_name": "x".repeat(201)}}),
        )
        .await;
    long.refused(500, "server_error");
    assert_eq!(long.body["database"]["code"], "P0001");
    // A ban past the last time there is is refused, not a panic; one an hour shorter is not.
    let hours = (jiff::Timestamp::MAX - h.clock.now()).as_hours();
    let past = format!("{}h", hours + 1);
    for huge in [past.as_str(), "100000000000h", "9999999999999999999999h"] {
        h.admin("PATCH", &path, json!({"banned": true, "ban_duration": huge}))
            .await
            .refused(400, "invalid_request");
    }
    let long = h
        .user(json!({"banned": true, "ban_duration": format!("{hours}h")}))
        .await;
    let long = h.admin("GET", &format!("/admin/users/{}", long.id), Value::Null).await;
    assert_eq!(long.ok()["ban_seconds_left"], hours * 3600);
    let unconfirmed = h.user(json!({"confirmed": false})).await;
    let confirmed = h
        .admin(
            "PATCH",
            &format!("/admin/users/{}", unconfirmed.id),
            json!({"confirmed": true}),
        )
        .await
        .ok()
        .clone();
    assert!(confirmed["confirmed_at"].is_string());
    for missing in [
        "/admin/users/not-a-uuid",
        "/admin/users/00000000-0000-4000-8000-00000000dead",
    ] {
        for method in ["GET", "PATCH", "DELETE"] {
            assert_eq!(
                h.admin(method, missing, json!({})).await.status.as_u16(),
                404,
                "{method} {missing}"
            );
        }
    }

    // A link for a user only.
    let nobody = h
        .admin("POST", "/admin/magic-links", json!({"email": "nobody@example.test"}))
        .await;
    assert_eq!(nobody.refused(404, "user_not_found"), "No user has this address");
    h.admin("POST", "/admin/magic-links", json!({}))
        .await
        .refused(400, "invalid_request");

    // Deleted with everything of it, unless the host application holds on to it.
    let user = User {
        id: id.clone(),
        email: email.to_lowercase(),
    };
    h.sign_in(&user).await;
    h.add_account(&user, "student").await;
    h.db.keep(Some(&id)).await;
    let held = h.admin("DELETE", &path, Value::Null).await;
    assert_eq!(held.refused(500, "server_error"), "Database error deleting user");
    // A constraint's own error is not told: its detail names the row it met, the user's id.
    assert!(held.body.get("database").is_none(), "{}", held.text);
    assert!(!held.text.contains(&id));
    h.db.keep(None).await;
    let deleted = h.send("DELETE", &path, &as_admin, None).await;
    assert_eq!((deleted.status, deleted.text.as_str()), (StatusCode::NO_CONTENT, ""));
    let left = (
        h.db.count("users", "id", &id).await,
        h.db.count("magic_link_tokens", "user_id", &id).await,
        h.db.count("sessions", "user_id", &id).await,
        h.db.accounts(&id).await,
    );
    assert_eq!(left, (0, 0, 0, 0));
    assert_eq!(
        h.admin("DELETE", &path, Value::Null)
            .await
            .refused(404, "user_not_found"),
        "No such user"
    );
}

// --- what anyone may read ----------------------------------------------------------------------------

// --- the audit log -----------------------------------------------------------------------------------

#[tokio::test]
async fn what_matters_to_security_leaves_an_audit_entry() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let (verifier, challenge) = pkce();

    // Asked for a link, too soon for another, and for an address nobody has.
    h.ask_link(&user.email, &challenge).await.ok();
    h.ask_link(&user.email, &challenge).await.ok();
    let stranger = format!("nobody-{}@example.test", Uuid::new_v4().simple());
    h.ask_link(&stranger, &challenge).await.ok();
    // Opened, and traded with another browser's verifier, which uses the code up; asked for again,
    // opened, and traded with its own.
    let (_, query, _) = h.open(&h.link_to(&user.email)).await.landing();
    h.exchange(&query["code"], &pkce().0)
        .await
        .refused(400, "invalid_grant");
    h.advance(61);
    h.ask_link(&user.email, &challenge).await.ok();
    let (_, query, _) = h.open(&h.link_to(&user.email)).await.landing();
    let session = h.exchange(&query["code"], &verifier).await.ok().clone();
    let token = session["access_token"].as_str().unwrap();
    // Renewed, metadata changed, the admin's door tried, signed out.
    let renewed = h.refresh(&session["refresh_token"]).await.ok().clone();
    h.refresh(&renewed["refresh_token"]).await.ok();
    let named = json!({"user_metadata": {"account_role": "student", "first_name": "Maria"}});
    h.as_user(token, "PATCH", "/me", named).await.ok();
    h.as_user(token, "GET", "/admin/users", Value::Null)
        .await
        .refused(403, "not_admin");
    assert_eq!(h.revoke(&format!("token={token}")).await.status, StatusCode::OK);
    // Another session, renewed, and a used token of it sent again, which ends it.
    let other = h.sign_in(&user).await;
    let next = h.refresh(&other["refresh_token"]).await.ok().clone();
    h.refresh(&next["refresh_token"]).await.ok();
    h.advance(11);
    h.refresh(&other["refresh_token"])
        .await
        .refused(401, "refresh_token_reused");
    // An admin's link: good once, then expired, then for a banned user.
    let kept = h.sign_in(&user).await;
    let late = h.generate(&user).await["token"].clone();
    h.advance(901);
    h.verify_link(&late).await.refused(401, "link_invalid");
    let path = format!("/admin/users/{}", user.id);
    h.admin(
        "PATCH",
        &path,
        json!({"banned": true, "ban_duration": "1h", "app_metadata": {"plan": "x"}}),
    )
    .await
    .ok();
    let banned = h.generate(&user).await["token"].clone();
    h.verify_link(&banned).await.refused(403, "user_banned");
    h.refresh(&kept["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
    assert_eq!(
        h.admin("DELETE", &path, Value::Null).await.status,
        StatusCode::NO_CONTENT
    );

    assert_eq!(
        h.audited(&user.id).await,
        [
            "admin_refused:not_admin",
            "link_generated",
            "link_generated",
            "link_generated",
            "link_generated",
            "link_opened",
            "link_opened",
            "refresh_token_reuse_detected:refresh_token_reused",
            "sign_in_refused:banned",
            "sign_in_refused:expired",
            "sign_in_refused:wrong_verifier",
            "sign_in_request_refused:too_soon",
            "sign_in_requested",
            "sign_in_requested",
            "signed_in",
            "signed_in",
            "signed_in",
            "signed_out",
            "token_refreshed",
            "token_refreshed",
            "token_refreshed",
            "token_refreshed",
            "user_changed",
            "user_changed",
            "user_created",
            "user_deleted",
        ]
    );
    // An address is written only where there is no user to name: the stranger's, never the user's.
    assert_eq!(h.audited(&stranger).await, ["sign_in_request_refused:no_user"]);
    assert!(h.audit(&user.email).await.is_empty());
    let entries = h.audit(&user.id).await;
    let of = |action: &str| {
        entries
            .iter()
            .find(|entry| entry["action"] == action)
            .unwrap_or_else(|| panic!("{action}"))
    };
    for entry in &entries {
        // No client address unless the settings name a header for it; and never the user's address.
        assert_eq!(entry["ip"], "", "{entry}");
        assert!(entry.get("email").is_none(), "{entry}");
    }
    // The details are plain: a session's id, the names of what changed (never a name itself).
    let session_id = &claims_of(token)["sid"];
    let signed_in = |entry: &&Value| entry["action"] == "signed_in" && &entry["session_id"] == session_id;
    assert!(entries.iter().any(|entry| signed_in(&entry)), "{entries:?}");
    assert_eq!(of("signed_in")["method"], "magic_link");
    assert_eq!(of("signed_out")["revoked"], "access_token");
    let changed = |by: &str| {
        let change = |entry: &&Value| entry["action"] == "user_changed" && entry["by"] == by;
        entries.iter().find(change).unwrap_or_else(|| panic!("changed by {by}"))
    };
    assert_eq!(changed("user")["changed"], json!(["user_metadata"]));
    assert_eq!(changed("user")["keys"], json!(["account_role", "first_name"]));
    assert!(!entries.iter().any(|entry| entry.to_string().contains("Maria")));
    assert_eq!(changed("admin")["changed"], json!(["app_metadata", "banned"]));
    assert_eq!(changed("admin")["ban"], "timed");
    assert_eq!(of("user_created")["by"], "admin");
    assert_eq!(of("sign_in_requested")["method"], "magic_link");
    assert_eq!(of("link_opened")["method"], "magic_link");
    assert_eq!(of("sign_in_refused")["method"], "magic_link");
}

const FIREFOX: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:140.0) Gecko/20100101 Firefox/140.0";
const SAFARI: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 \
    (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1";

/// A user signed in from a device and an address, then what `GET /session` and the admin's list show
/// of that session, the sign-in's and after a renewal from another device and address, and its row.
async fn kept_of_a_session(h: &Harness) -> (Value, Value, Value, Value) {
    let user = h.user(json!({})).await;
    let link = h.generate(&user).await;
    let body = json!({"token": link["token"]}).to_string();
    let home = [("user-agent", FIREFOX), ("x-client-address", "203.0.113.7")];
    let session = h.send("POST", "/magic-link/verify", &home, Some(&body)).await;
    let session = session.ok().clone();
    let token = session["access_token"].as_str().unwrap();
    let mine = |answer: Answer| answer.ok()["sessions"][0].clone();
    let opened = mine(h.as_user(token, "GET", "/session", Value::Null).await);
    let admins = mine(
        h.admin("GET", &format!("/admin/users/{}/sessions", user.id), Value::Null)
            .await,
    );
    let body = json!({"refresh_token": session["refresh_token"]}).to_string();
    let away = [("user-agent", SAFARI), ("x-client-address", "2001:db8::9")];
    h.send("POST", "/session/refresh", &away, Some(&body)).await.ok();
    let renewed = mine(h.as_user(token, "GET", "/session", Value::Null).await);
    // The row, read whatever the settings show: what was not asked for was not kept.
    let id = opened["id"].as_str().unwrap();
    let cell = |column| h.db.the_cell("sessions", column, "id", id);
    let row = json!([cell("device_name").await, cell("address").await]);
    // A session ends with what was kept of it: no row, and nothing of it in the audit log or a token.
    assert_eq!(h.revoke(&format!("token={token}")).await.status, StatusCode::OK);
    assert_eq!(h.db.count("sessions", "id", id).await, 0);
    for entry in h.audit(&user.id).await {
        assert!(!entry.to_string().contains("Firefox") && !entry.to_string().contains("Safari"));
    }
    assert!(!claims_of(token).to_string().contains("Firefox"));
    (opened, admins, renewed, row)
}

#[tokio::test]
async fn a_session_keeps_nothing_of_its_device_or_address_unless_the_host_turns_each_on() {
    let header = |config: &mut aeacus::AuthConfig| config.client_address_header = Some("X-Client-Address".to_owned());
    // Neither on: nothing more is shown, and nothing more is stored.
    let h = harness!(header, None);
    let (opened, admins, renewed, row) = kept_of_a_session(&h).await;
    for shown in [&opened, &admins, &renewed] {
        assert!(shown.get("device_name").is_none() && shown.get("address").is_none());
    }
    assert_eq!(row, json!([null, null]));

    // The name alone.
    let h = harness!(
        |config| {
            header(config);
            config.session_device_name = true;
        },
        None
    );
    let (opened, admins, renewed, row) = kept_of_a_session(&h).await;
    assert_eq!(opened["device_name"], "Firefox on macOS");
    assert_eq!(admins["device_name"], "Firefox on macOS");
    // The latest only: a renewal's replaces the sign-in's.
    assert_eq!(renewed["device_name"], "Safari on iOS");
    assert!(opened.get("address").is_none() && renewed.get("address").is_none());
    assert_eq!(row, json!(["Safari on iOS", null]));

    // The address alone, whole.
    let h = harness!(
        |config| {
            header(config);
            config.session_address = true;
        },
        None
    );
    let (opened, admins, renewed, row) = kept_of_a_session(&h).await;
    assert_eq!(opened["address"], "203.0.113.7");
    assert_eq!(admins["address"], "203.0.113.7");
    assert_eq!(renewed["address"], "2001:db8::9");
    assert!(opened.get("device_name").is_none() && renewed.get("device_name").is_none());
    assert_eq!(row, json!([null, "2001:db8::9"]));
}

#[tokio::test]
async fn a_device_s_name_is_never_the_client_s_own_text() {
    let h = harness!(|config| config.session_device_name = true, None);
    let name_of = |user_agent: String| {
        let h = &h;
        async move {
            let user = h.user(json!({})).await;
            let link = h.generate(&user).await;
            let body = json!({"token": link["token"]}).to_string();
            let from = [("user-agent", user_agent.as_str())];
            let session = h.send("POST", "/magic-link/verify", &from, Some(&body)).await;
            let token = session.ok()["access_token"].as_str().unwrap().to_owned();
            let sessions = h.as_user(&token, "GET", "/session", Value::Null).await;
            sessions.ok()["sessions"][0]["device_name"].clone()
        }
    };
    // Too long, or markup: a known browser's words or nothing, and the sign-in is not refused for it.
    assert_eq!(name_of(format!("Firefox/1 {}", "x".repeat(7000))).await, "Firefox");
    assert_eq!(name_of("<script>alert(1)</script>".to_owned()).await, Value::Null);
    assert_eq!(name_of("x".repeat(7000)).await, Value::Null);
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
            h.send("POST", "/email-code", &headers, Some(&body)).await.ok();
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

    // The ways to sign in that are on, each with its terms, and who may sign up.
    let settings = h.send("GET", "/settings", &[], None).await.ok().clone();
    assert_eq!(
        settings,
        json!({"methods": {"email_code": code_terms(), "magic_link": link_terms()}, "sign_up": "off", "languages": ["en", "el"]})
    );
    assert!(h.send("GET", "/health", &[], None).await.ok()["version"].is_string());

    // No other route, and a route that isn't there says nothing else.
    for path in ["/signup", "/token", "/"] {
        let answer = h.send("POST", path, &[], Some("{}")).await;
        assert_eq!(
            (answer.status, answer.text.as_str()),
            (StatusCode::NOT_FOUND, ""),
            "{path}"
        );
    }
    assert_eq!(
        h.send("GET", "/me", &[], None).await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
}

/// A refusal is an RFC 9457 problem: its type, its status, the code a client switches on, its title.
#[tokio::test]
async fn a_refusal_is_a_problem_in_json() {
    let h = harness!();
    let refused = h.send("PATCH", "/me", &[], Some("{}")).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused.headers["content-type"], "application/problem+json");
    // RFC 9457 section 4.2.1: with `about:blank`, the title is the status phrase; this occurrence's
    // words are the detail.
    assert_eq!(
        refused.body,
        json!({"type": "about:blank", "status": 401, "title": "Unauthorized", "code": "token_missing",
            "detail": "A bearer token is required"})
    );
    // What a client sent is not quoted back: serde's words would.
    let quoted = h
        .call(
            "POST",
            "/magic-link/verify",
            json!({"token": "x", "confirmation": "secret-value"}),
        )
        .await;
    assert!(
        quoted
            .refused(400, "invalid_json")
            .starts_with("The body is not the JSON asked for: ")
    );
    assert!(!quoted.text.contains("secret-value"), "{}", quoted.text);
    // No header repeats the code.
    assert!(refused.headers.get("x-auth-error-code").is_none());
    // Every route refuses so: a method's too.
    let code = h.verify_code("nobody@example.test", "123456").await;
    assert_eq!(code.headers["content-type"], "application/problem+json");
    assert_eq!(code.body["type"], "about:blank");
}

/// RFC 9110 section 15.6.4: a server that can't be asked now says so with a 503, and when to ask again.
#[tokio::test]
async fn a_database_that_cannot_be_asked_now_is_a_503_that_says_when_to_ask_again() {
    let h = harness!();
    let user = h.user(json!({})).await;
    let session = h.sign_in(&user).await;
    let (_, challenge) = pkce();
    h.advance(61);
    h.ask_link(&user.email, &challenge).await.ok();
    let link = h.link_to(&user.email);

    h.db.close().await;
    let token = session["access_token"].as_str().unwrap();
    let revoked = format!("token={}", session["refresh_token"].as_str().unwrap());
    // RFC 7009 section 2.2.1: by a 503 to a revocation the client knows that the token still exists.
    for answer in [
        h.revoke(&revoked).await,
        h.refresh(&session["refresh_token"]).await,
        h.as_user(token, "GET", "/session", Value::Null).await,
        h.admin("GET", &format!("/admin/users/{}", user.id), Value::Null).await,
    ] {
        answer.refused(503, "temporarily_unavailable");
        assert_eq!(answer.headers["retry-after"], "5");
    }
    // It tells no address with a user from one without; and what is answered before the store is asked
    // is answered all the same.
    let known = h.verify_code(&user.email, "123456").await;
    known.refused(503, "temporarily_unavailable");
    assert_eq!(known.text, h.verify_code("nobody@example.test", "123456").await.text);
    h.ask_code(&user.email).await.ok();
    // RFC 6749 section 4.1.2.1 has the value for a landing, which can't carry the status.
    let (_, said, _) = h.open(&link).await.landing();
    assert_eq!(said["error"], "temporarily_unavailable");
    assert_eq!(said["error_code"], "temporarily_unavailable");
}

/// A host's tests sign an address in with one call, with the `testing` feature: a session as any
/// sign-in makes one, its user made if the address has none, and a banned user refused all the same.
#[cfg(feature = "testing")]
#[tokio::test]
async fn a_host_s_test_signs_an_address_in_with_one_call() {
    let h = harness!();
    let email = format!("tested-{}@example.test", Uuid::new_v4().simple());
    let session = aeacus::testing::sign_in(&h.service, &email.to_uppercase())
        .await
        .unwrap();
    assert_eq!(session.user.email, email);
    assert!(session.user.confirmed_at.is_some());
    let token = session.access_token.expose().clone();
    assert_eq!(claims_of(&token)["amr"], json!(["otp"]));
    h.as_user(&token, "PATCH", "/me", json!({})).await.ok();
    assert_eq!(
        h.audited(&session.user.id.to_string()).await,
        ["signed_in", "user_created"]
    );
    // Again: the same user, and its session renews as any does.
    let again = aeacus::testing::sign_in(&h.service, &email).await.unwrap();
    assert_eq!(again.user.id, session.user.id);
    h.refresh(&json!(again.refresh_token.expose())).await.ok();

    let banned = h.user(json!({"banned": true, "ban_duration": "1h"})).await;
    let refused = aeacus::testing::sign_in(&h.service, &banned.email).await.unwrap_err();
    assert_eq!(refused.code, Some("user_banned"));
}

/// A token signed with the tests' key, of the type named: what only this server should be able to make.
fn es256(typ: Option<&str>, claims: &Value) -> String {
    let private = URL_SAFE_NO_PAD.decode(PRIVATE_PART).unwrap();
    let der = p256::SecretKey::from_slice(&private).unwrap().to_pkcs8_der().unwrap();
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some("test-key".to_owned());
    header.typ = typ.map(str::to_owned);
    jsonwebtoken::encode(&header, claims, &EncodingKey::from_ec_der(der.as_bytes())).unwrap()
}

// --- what a user is told of a sign-in (OWASP ASVS 5.0, 6.3.5) -----------------------------------------------

#[tokio::test]
async fn a_sign_in_after_a_long_time_away_is_told_to_the_user() {
    const DAY: i64 = 86_400;
    let h = harness!();
    let user = h.user(json!({})).await;
    // The first sign-in ever, and one a day short of ninety after it: nothing.
    h.sign_in(&user).await;
    h.advance(89 * DAY);
    h.sign_in(&user).await;
    assert!(h.attempts_to(&user.email).is_empty());
    // Past ninety days since the last: told, once.
    h.advance(91 * DAY);
    h.sign_in(&user).await;
    h.sign_in(&user).await;
    assert_eq!(
        h.attempts_to(&user.email),
        ["It was the first sign-in in a long time. E-mailed link"]
    );

    // The host's own length, or none at all.
    let h = harness!(
        |config| config.notify_after_away = Some(std::time::Duration::from_hours(2 * 24)),
        None
    );
    let user = h.user(json!({})).await;
    h.sign_in(&user).await;
    h.advance(3 * DAY);
    h.sign_in(&user).await;
    assert_eq!(h.attempts_to(&user.email).len(), 1);
    let h = harness!(|config| config.notify_after_away = None, None);
    let user = h.user(json!({})).await;
    h.sign_in(&user).await;
    h.advance(400 * DAY);
    h.sign_in(&user).await;
    assert!(h.attempts_to(&user.email).is_empty());
}

/// A user signs in from Firefox at one address, again from the same, then from Safari at another:
/// what it was told of.
async fn told_of_new_places(h: &Harness) -> Vec<String> {
    let user = h.user(json!({})).await;
    let home = [("user-agent", FIREFOX), ("x-client-address", "203.0.113.7")];
    let away = [("user-agent", SAFARI), ("x-client-address", "2001:db8::9")];
    for from in [home, home, away, away] {
        // The first has no other session to be compared with, and the second and fourth are as one before.
        let body = json!({"token": h.generate(&user).await["token"]}).to_string();
        h.send("POST", "/magic-link/verify", &from, Some(&body)).await.ok();
    }
    h.attempts_to(&user.email)
}

#[tokio::test]
async fn a_sign_in_from_a_new_device_or_address_is_told_only_where_the_host_keeps_and_asks_for_each() {
    let header = |config: &mut aeacus::AuthConfig| config.client_address_header = Some("X-Client-Address".to_owned());
    // Nothing kept of a session: nothing to compare, and nothing told.
    let h = harness!(header, None);
    assert!(told_of_new_places(&h).await.is_empty());

    // The device's name kept: a new one is told. The address, kept too, is not unless asked for.
    let h = harness!(
        |config| {
            header(config);
            config.session_device_name = true;
            config.session_address = true;
        },
        None
    );
    assert_eq!(
        told_of_new_places(&h).await,
        ["The sign-in was on a new browser or device. E-mailed link"]
    );

    // Both asked for; and the device's turned off.
    let both = |config: &mut aeacus::AuthConfig| {
        header(config);
        config.session_device_name = true;
        config.session_address = true;
        config.notify_new_address = true;
    };
    let h = harness!(both, None);
    assert_eq!(
        told_of_new_places(&h).await,
        [
            "The sign-in was on a new browser or device. E-mailed link",
            "The sign-in was from a new network address. E-mailed link"
        ]
    );
    let h = harness!(
        |config| {
            both(config);
            config.notify_new_device = false;
        },
        None
    );
    assert_eq!(
        told_of_new_places(&h).await,
        ["The sign-in was from a new network address. E-mailed link"]
    );
}
