//! What has run out is deleted, and nothing else: each rule of `expiry::rules` a second before its
//! time and a second after, by a clock the tests move. In a file of its own, so a database of its
//! own: a run deletes whatever has run out in the whole database, whoever made it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::harness;

use crate::common::*;
use aeacus::core::expiry::{BATCH, Deleted};
use serde_json::{Value, json};

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

const DAY: i64 = 86_400;
/// The schedule's interval, as a host says it.
const HOUR: chrono::Duration = chrono::Duration::hours(1);
/// A revoked refresh token is kept a month here ([`long_lived`]), what has run out a day, the default.
const REVOKED_KEPT: i64 = 30 * DAY;
const EXPIRED_KEPT: i64 = DAY;
/// How long a session may go unrenewed: a week.
const UNUSED: i64 = 7 * DAY;

/// One test at a time: each run deletes across the database.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn users(h: &Harness, email: &str) -> i64 {
    h.db.count("users", "email", email).await
}

async fn refresh_tokens(h: &Harness, token: &Value) -> i64 {
    let hash = sha256_hex(token.as_str().unwrap());
    h.db.count("refresh_tokens", "token_hash", &hash).await
}

async fn sessions(h: &Harness, user: &User) -> i64 {
    h.db.count("sessions", "user_id", &user.id).await
}

async fn flows(h: &Harness, user: &User) -> i64 {
    h.db.count("magic_link_flows", "user_id", &user.id).await
}

async fn link_tokens(h: &Harness, user: &User) -> i64 {
    h.db.count("magic_link_tokens", "user_id", &user.id).await
}

/// A session renewed twice: its first two refresh tokens revoked, its third current.
async fn renewed_twice(h: &Harness, user: &User) -> [Value; 3] {
    let first = h.sign_in(user).await["refresh_token"].clone();
    let second = h.refresh(&first).await.ok()["refresh_token"].clone();
    let third = h.refresh(&second).await.ok()["refresh_token"].clone();
    [first, second, third]
}

/// A session that outlasts its revoked tokens, which otherwise go with it: one that may go a year
/// unrenewed, its revoked tokens kept a month.
fn long_lived(config: &mut aeacus::AuthConfig) {
    config.session_inactivity = chrono::Duration::days(365);
    config.revoked_refresh_token_retention = chrono::Duration::days(30);
}

#[tokio::test]
async fn a_revoked_refresh_token_goes_after_its_time_and_a_live_session_stays() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!(long_lived, None);
    let (user, other) = (h.user(json!({})).await, h.user(json!({})).await);
    let [first, second, current] = renewed_twice(&h, &user).await;
    let [reused, _, _] = renewed_twice(&h, &other).await;

    // A second before its time is up, a revoked token is there, and its reuse is detected as ever.
    h.advance(REVOKED_KEPT - 1);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(refresh_tokens(&h, &first).await, 1);
    assert_eq!(refresh_tokens(&h, &second).await, 1);
    h.refresh(&reused).await.refused(401, "refresh_token_reused");
    // At the very second, still.
    h.advance(1);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(refresh_tokens(&h, &first).await, 1);

    // A second after, both revoked ones are gone; the current one never goes, nor its session.
    h.advance(1);
    let deleted = h.service.delete_expired(HOUR).await.unwrap();
    assert!(deleted.refresh_tokens >= 2, "{deleted:?}");
    assert_eq!(refresh_tokens(&h, &first).await, 0);
    assert_eq!(refresh_tokens(&h, &second).await, 0);
    assert_eq!(refresh_tokens(&h, &current).await, 1);
    assert_eq!(sessions(&h, &user).await, 1);
    // A deleted token is one nobody knows: no session for it, and the live session is as it was.
    h.refresh(&first).await.refused(401, "refresh_token_invalid");
    let renewed = h.refresh(&current).await.ok().clone();
    assert_eq!(renewed["user"]["id"], user.id.as_str());
}

#[tokio::test]
async fn a_session_goes_only_when_nothing_can_renew_it() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!();
    let (user, live) = (h.user(json!({})).await, h.user(json!({})).await);
    let [first, _, current] = renewed_twice(&h, &user).await;
    let kept = h.sign_in(&live).await;

    // Reuse ends the session at once, its tokens with it: nothing is left for a run to delete.
    h.advance(11);
    h.refresh(&first).await.refused(401, "refresh_token_reused");
    assert_eq!((sessions(&h, &user).await, refresh_tokens(&h, &current).await), (0, 0));
    h.refresh(&current).await.refused(401, "refresh_token_invalid");

    // A session with no refresh token left, which nothing can renew, goes at the next run.
    let orphan = h.sign_in(&user).await;
    let hash = sha256_hex(orphan["refresh_token"].as_str().unwrap());
    h.db.delete("refresh_tokens", "token_hash", &hash).await;
    let deleted = h.service.delete_expired(HOUR).await.unwrap();
    assert!(deleted.sessions >= 1, "{deleted:?}");
    assert_eq!(sessions(&h, &user).await, 0);

    // The session that was only left alone, for less than it may be, is there, and renews.
    h.advance(UNUSED - 11);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(sessions(&h, &live).await, 1);
    h.refresh(&kept["refresh_token"]).await.ok();
}

/// The `tokio` feature's glue: work spawned runs, and the loop runs a deletion at once, then stops when
/// its task is aborted.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_loop_deletes_at_once_and_stops_when_aborted() {
    use aeacus::core::ports::Background;
    let _one = ONE_AT_A_TIME.lock().await;
    let (told, ran) = tokio::sync::oneshot::channel();
    aeacus::runtime::Spawn.run(Box::pin(async move {
        told.send(()).unwrap();
    }));
    ran.await.unwrap();

    let h = harness!();
    let user = h.user(json!({})).await;
    let orphan = h.sign_in(&user).await;
    let hash = sha256_hex(orphan["refresh_token"].as_str().unwrap());
    h.db.delete("refresh_tokens", "token_hash", &hash).await;
    let every = std::time::Duration::from_secs(3600);
    let running = tokio::spawn(aeacus::runtime::delete_expired_every(h.service.clone(), every));
    for _ in 0..500 {
        if sessions(&h, &user).await == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(sessions(&h, &user).await, 0);
    running.abort();
    assert!(running.await.unwrap_err().is_cancelled());
}

/// RFC 9700 section 4.14.2: refresh tokens "SHOULD expire if the client has been inactive for some
/// time". A week by default, counted from the last renewal.
#[tokio::test]
async fn a_session_unrenewed_for_a_week_ends_and_one_renewed_goes_on() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!();
    let (user, other, away) = (
        h.user(json!({})).await,
        h.user(json!({})).await,
        h.user(json!({})).await,
    );
    let mut used = h.sign_in(&user).await;
    let me = |session: &Value| session["access_token"].as_str().unwrap().to_owned();

    // Renewed within the week, again and again, a session outlives any number of weeks: no lifetime
    // is set.
    for _ in 0..6 {
        h.advance(UNUSED);
        h.service.delete_expired(HOUR).await.unwrap();
        used = h.refresh(&used["refresh_token"]).await.ok().clone();
        h.as_user(&me(&used), "PATCH", "/me", json!({})).await.ok();
    }

    // Left alone a week and a second (its access tokens ran out long before): a renewal is refused
    // as a session that has ended, and ends it in that step, its refresh tokens with it.
    let fresh = h.sign_in(&other).await;
    let unseen = h.sign_in(&away).await;
    h.advance(UNUSED + 1);
    assert_eq!(sessions(&h, &other).await, 1);
    h.refresh(&fresh["refresh_token"]).await.refused(401, "session_ended");
    assert_eq!(sessions(&h, &other).await, 0);
    assert_eq!(refresh_tokens(&h, &fresh["refresh_token"]).await, 0);
    // Gone, its token is one nobody knows. The audit log says why it ended.
    h.refresh(&fresh["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
    let reasons = h.reasons(|entry| entry["user_id"] == other.id.as_str()).await;
    assert!(reasons.contains(&"session_unused".to_owned()), "{reasons:?}");

    // One nobody tries goes at the next run, and does not wait to be tried; one just made stays.
    let made = h.sign_in(&away).await;
    assert_eq!(sessions(&h, &away).await, 2);
    let deleted = h.service.delete_expired(HOUR).await.unwrap();
    assert!(deleted.sessions >= 1, "{deleted:?}");
    assert_eq!(sessions(&h, &away).await, 1);
    h.refresh(&unseen["refresh_token"])
        .await
        .refused(401, "refresh_token_invalid");
    h.refresh(&made["refresh_token"]).await.ok();
}

/// OWASP ASVS 5.0, 7.3.2: a lifetime, for a host that sets one, counted from the sign-in and reset by
/// nothing.
#[tokio::test]
async fn a_session_past_the_lifetime_a_host_set_ends_however_lately_it_was_renewed() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!(
        |config| config.session_lifetime = Some(chrono::Duration::days(30)),
        None
    );
    let (user, other) = (h.user(json!({})).await, h.user(json!({})).await);
    let mut used = h.sign_in(&user).await;
    let mut unseen = h.sign_in(&other).await;
    // Renewed every six days, to the lifetime's very second.
    for _ in 0..5 {
        h.advance(6 * DAY);
        used = h.refresh(&used["refresh_token"]).await.ok().clone();
        unseen = h.refresh(&unseen["refresh_token"]).await.ok().clone();
    }
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!((sessions(&h, &user).await, sessions(&h, &other).await), (1, 1));
    let token = used["access_token"].as_str().unwrap().to_owned();
    h.as_user(&token, "PATCH", "/me", json!({})).await.ok();

    // A second past it, renewed a second ago or not: ended, at the bearer check and at a renewal.
    h.advance(1);
    h.as_user(&token, "PATCH", "/me", json!({}))
        .await
        .refused(401, "session_ended");
    h.refresh(&used["refresh_token"]).await.refused(401, "session_ended");
    assert_eq!(sessions(&h, &user).await, 0);
    let reasons = h.reasons(|entry| entry["user_id"] == user.id.as_str()).await;
    assert!(reasons.contains(&"session_too_old".to_owned()), "{reasons:?}");
    // And at a run.
    assert_eq!(sessions(&h, &other).await, 1);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(sessions(&h, &other).await, 0);
}

/// OWASP ASVS 5.0, 7.4.5: an admin ends every session of every user. Here, where the database is
/// the test's own: it ends whoever's sessions the database holds.
#[tokio::test]
async fn an_admin_ends_every_session_of_every_user() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!();
    let (user, other) = (h.user(json!({})).await, h.user(json!({})).await);
    let mine = [h.sign_in(&user).await, h.sign_in(&user).await];
    let theirs = h.sign_in(&other).await;
    h.call("DELETE", "/admin/sessions", Value::Null)
        .await
        .refused(401, "token_missing");
    assert_eq!((sessions(&h, &user).await, sessions(&h, &other).await), (2, 1));

    let ended = h.admin("DELETE", "/admin/sessions", Value::Null).await.ok().clone();
    assert!(ended["sessions_ended"].as_u64().unwrap() >= 3, "{ended}");
    assert_eq!((sessions(&h, &user).await, sessions(&h, &other).await), (0, 0));
    for ended in mine.iter().chain([&theirs]) {
        let token = ended["access_token"].as_str().unwrap();
        h.as_user(token, "PATCH", "/me", json!({}))
            .await
            .refused(401, "session_ended");
        h.refresh(&ended["refresh_token"])
            .await
            .refused(401, "refresh_token_invalid");
    }
    let entries = h.db.audit_log().await;
    let entry = entries.iter().rfind(|entry| entry["action"] == "all_signed_out");
    let entry = entry.expect("no audit entry");
    assert_eq!(
        (&entry["by"], &entry["sessions_ended"]),
        (&json!("admin"), &ended["sessions_ended"])
    );
    assert!(entry["users"].as_u64().unwrap() >= 2, "{entry}");
    // And each user's own entry says how many of its sessions ended.
    for (user, sessions) in [(&user, 2), (&other, 1)] {
        let entries = h.audit(&user.id).await;
        let entry = entries.iter().find(|entry| entry["action"] == "signed_out").unwrap();
        assert_eq!(
            (&entry["by"], &entry["scope"], &entry["sessions_ended"]),
            (&json!("admin"), &json!("all"), &json!(sessions))
        );
    }
    // Nothing is left to end, and they sign in again.
    assert_eq!(
        h.admin("DELETE", "/admin/sessions", Value::Null).await.ok()["sessions_ended"],
        0
    );
    h.sign_in(&user).await;
}

/// RFC 6749 section 4.1.2: a used code is remembered, so its second use is told apart and ends the
/// session it made, until it would have run out; then it goes with its flow.
#[tokio::test]
async fn a_traded_code_is_remembered_until_it_would_have_run_out() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!();
    let user = h.user(json!({})).await;
    let (code, verifier) = h.opened_link(&user).await;
    h.exchange(&code, &verifier).await.ok();
    h.advance(300 + EXPIRED_KEPT - 1);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(flows(&h, &user).await, 1);
    h.advance(2);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(flows(&h, &user).await, 0);
}

#[tokio::test]
async fn a_flow_whose_code_was_never_traded_goes_a_day_after_it_ran_out() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!();
    let (unopened, opened) = (h.user(json!({})).await, h.user(json!({})).await);
    h.ask_link(&unopened.email, &pkce().1).await.ok();
    let (code, verifier) = h.opened_link(&opened).await;

    // A code lasts five minutes from when its link was opened; the flow, a day more.
    h.advance(300 + EXPIRED_KEPT - 1);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!((flows(&h, &opened).await, flows(&h, &unopened).await), (1, 1));
    h.exchange(&code, &verifier).await.refused(400, "invalid_grant");
    h.advance(2);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!((flows(&h, &opened).await, flows(&h, &unopened).await), (0, 1));
    h.exchange(&code, &verifier).await.refused(400, "invalid_grant");

    // A link lasts ten minutes; the flow of one never opened, a day more.
    h.advance(300 - 2);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(flows(&h, &unopened).await, 1);
    // One just made is not touched.
    let fresh = h.user(json!({})).await;
    h.ask_link(&fresh.email, &pkce().1).await.ok();
    h.advance(2);
    let deleted = h.service.delete_expired(HOUR).await.unwrap();
    assert!(deleted.methods["magic_link"] >= 1, "{deleted:?}");
    assert_eq!((flows(&h, &unopened).await, flows(&h, &fresh).await), (0, 1));
    // And still works.
    let (_, query, _) = h.open(&h.link_to(&fresh.email)).await.landing();
    assert!(query.contains_key("code"), "{query:?}");
}

#[tokio::test]
async fn a_link_s_token_never_used_goes_a_day_after_the_link_ran_out() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!();
    let user = h.user(json!({})).await;
    h.ask_link(&user.email, &pkce().1).await.ok();
    let link = h.link_to(&user.email);
    // Only the token's hash is kept: nothing in the table is the link's.
    let kept =
        h.db.the_cell("magic_link_tokens", "token_hash", "user_id", &user.id)
            .await;
    let kept = kept.as_str().unwrap();
    assert!(kept.len() == 64 && !link.contains(kept), "{kept}");

    h.advance(600 + EXPIRED_KEPT - 1);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(link_tokens(&h, &user).await, 1);
    // One just made is not touched: an admin's link, good for a session.
    let fresh = h.user(json!({})).await;
    let generated = h.generate(&fresh).await;

    h.advance(2);
    let deleted = h.service.delete_expired(HOUR).await.unwrap();
    assert!(deleted.methods["magic_link"] >= 1, "{deleted:?}");
    assert_eq!(link_tokens(&h, &user).await, 0);
    // The link is answered as it was the moment it ran out.
    assert_eq!(h.open(&link).await.landing().1["error_code"], "link_invalid");
    assert_eq!(link_tokens(&h, &fresh).await, 1);
    h.verify_link(&generated["token"]).await.ok();
}

async fn audit_entries_older_than(h: &Harness, age: chrono::Duration) -> i64 {
    use aeacus::core::ports::Clock;
    let before = (h.clock.now() - age).timestamp_micros();
    let written = h.db.audit_times().await;
    written.into_iter().filter(|at| *at < before).count() as i64
}

/// An entry written `age` ago by the test's clock, marked so that it can be found again.
async fn audit_entry_aged(h: &Harness, mark: &str, age: chrono::Duration) {
    use aeacus::core::audit::{AuditEntry, Who};
    use aeacus::core::ports::Clock;
    use aeacus::store::AuditLog;
    let entry = AuditEntry {
        at: h.clock.now() - age,
        action: "test",
        who: Who::Address(mark.to_owned()),
        reason: None,
        details: serde_json::Map::new(),
        address: None,
    };
    h.store().record_audit(entry).await.unwrap();
}

/// The schedule as a host runs it, at two intervals: a run at start, then one every interval, each told
/// how long until the next. Just before every run, no audit entry is older than 90 days; and an entry
/// goes no sooner than an interval short of 90 days.
#[tokio::test]
async fn no_audit_entry_is_ever_older_than_ninety_days_nor_deleted_long_before() {
    let _one = ONE_AT_A_TIME.lock().await;
    let retention = chrono::Duration::days(90);
    for interval in [chrono::Duration::hours(1), chrono::Duration::days(1)] {
        let h = harness!();
        let second = chrono::Duration::seconds(1);
        // Entries of every age around the two edges, a few minutes apart, and the server's own as it works.
        let step = interval / 12;
        for k in -30..=30 {
            audit_entry_aged(&h, "spread", retention - interval + step * k).await;
        }
        let young = format!("young-{}", interval.num_seconds());
        let old = format!("old-{}", interval.num_seconds());
        // A second younger than the earliest age an entry goes at (90 days less the interval): it stays
        // this run. A second older: it would be over 90 days old before the next run, so it goes now.
        audit_entry_aged(&h, &young, retention - interval - second).await;
        audit_entry_aged(&h, &old, retention - interval + second).await;
        let user = h.user(json!({})).await;

        // The run at start.
        let deleted = h.service.delete_expired(interval).await.unwrap();
        assert!(deleted.audit_entries >= 31, "{deleted:?}");
        assert_eq!((h.audit(&young).await.len(), h.audit(&old).await.len()), (1, 0));
        assert_eq!(audit_entries_older_than(&h, retention - interval).await, 0);

        for _ in 0..40 {
            // Until just before the next run: nothing is older than 90 days, to the second.
            h.advance(interval.num_seconds() - 1);
            h.sign_in(&user).await;
            assert_eq!(audit_entries_older_than(&h, retention).await, 0);
            h.advance(1);
            assert_eq!(audit_entries_older_than(&h, retention).await, 0);
            h.service.delete_expired(interval).await.unwrap();
            // And none went that the next run could still have deleted in time.
            assert_eq!(audit_entries_older_than(&h, retention - interval).await, 0);
        }
        // The entries of the user's sign-ins, days younger than that, were never touched.
        assert_eq!(
            h.audited(&user.id)
                .await
                .iter()
                .filter(|said| *said == "signed_in")
                .count(),
            40
        );
        assert!(h.audit(&young).await.is_empty());
    }
}

#[tokio::test]
async fn more_than_a_batch_is_deleted_a_batch_at_a_time_and_nothing_twice() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!();
    h.service.delete_expired(HOUR).await.unwrap();
    let user = h.user(json!({})).await;
    let many = i64::from(BATCH) * 2 + 500;
    let made = (chrono::Utc::now() - chrono::Duration::days(30)).timestamp();
    let postgres = format!(
        "INSERT INTO magic_link_flows (id, user_id, code_challenge, created_at) \
         SELECT gen_random_uuid(), $1::uuid, 'challenge', to_timestamp({made}) FROM generate_series(1, {many})"
    );
    let sqlite = format!(
        "WITH RECURSIVE counted (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM counted WHERE n < {many}) \
         INSERT INTO auth_magic_link_flows (id, user_id, code_challenge, created_at) \
         SELECT randomblob(16), unhex(replace($1, '-', '')), 'challenge', {made} * 1000000 FROM counted"
    );
    assert_eq!(h.db.execute(&postgres, &sqlite, &[&user.id]).await, many as u64);
    let deleted = h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(
        deleted,
        Deleted {
            methods: [("magic_link", many as u64)].into(),
            ..Deleted::default()
        }
    );
    assert_eq!(h.service.delete_expired(HOUR).await.unwrap(), Deleted::default());
}

#[tokio::test]
async fn a_user_signed_up_and_never_confirmed_goes_a_day_after_its_proof_ran_out() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!(|config| config.sign_up = true, None);
    let address = || format!("new-{}@example.test", uuid::Uuid::new_v4().simple());
    let (kept, gone) = (address(), address());
    h.ask_code(&gone).await.ok();
    h.ask_code(&kept).await.ok();
    h.verify_code(&kept, &h.code_to(&kept)).await.ok();
    // An admin's user never confirmed is the admin's to delete.
    let admins = h.user(json!({"confirmed": false})).await;

    // Its code good for ten minutes, then kept a day, as what has run out is.
    h.advance(600 + EXPIRED_KEPT - 1);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(users(&h, &gone).await, 1);
    h.advance(2);
    let deleted = h.service.delete_expired(HOUR).await.unwrap();
    assert!(deleted.unconfirmed_users >= 1, "{deleted:?}");
    assert_eq!(users(&h, &gone).await, 0);
    assert_eq!(users(&h, &kept).await, 1);
    assert_eq!(users(&h, &admins.email).await, 1);
    // Gone, it signs up again.
    h.ask_code(&gone).await.ok();
    assert_eq!(users(&h, &gone).await, 1);
}
