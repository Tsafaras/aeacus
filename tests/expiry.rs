//! What has run out is deleted, and nothing else: each rule of `expiry::rules` a second before its
//! time and a second after, by a clock the tests move. In a test binary of its own, so a database of
//! its own: a run deletes whatever has run out in the whole database, whoever made it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use aeacus::core::expiry::{BATCH, Deleted};
use common::*;
use serde_json::{Value, json};

const DAY: i64 = 86_400;
/// The schedule's interval, as a host says it.
const HOUR: chrono::Duration = chrono::Duration::hours(1);
/// The settings' defaults: a revoked refresh token is kept a year, what has run out a day.
const REVOKED_KEPT: i64 = 365 * DAY;
const EXPIRED_KEPT: i64 = DAY;

/// One test at a time: each run deletes across the database.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn count(h: &Harness, query: &str, value: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(query.to_owned()))
        .bind(value)
        .fetch_one(&h.pool)
        .await
        .unwrap()
}

async fn users(h: &Harness, email: &str) -> i64 {
    count(h, "SELECT count(*) FROM users WHERE email = $1", email).await
}

async fn refresh_tokens(h: &Harness, token: &Value) -> i64 {
    let query = "SELECT count(*) FROM refresh_tokens WHERE token_hash = encode(sha256(convert_to($1, 'UTF8')), 'hex')";
    count(h, query, token.as_str().unwrap()).await
}

async fn sessions(h: &Harness, user: &User) -> i64 {
    count(h, "SELECT count(*) FROM sessions WHERE user_id = $1::uuid", &user.id).await
}

async fn flows(h: &Harness, user: &User) -> i64 {
    count(
        h,
        "SELECT count(*) FROM magic_link_flows WHERE user_id = $1::uuid",
        &user.id,
    )
    .await
}

async fn link_tokens(h: &Harness, user: &User) -> i64 {
    let query = "SELECT count(*) FROM magic_link_tokens WHERE user_id = $1::uuid";
    count(h, query, &user.id).await
}

/// A session renewed twice: its first two refresh tokens revoked, its third current.
async fn renewed_twice(h: &Harness, user: &User) -> [Value; 3] {
    let first = h.sign_in(user).await["refresh_token"].clone();
    let second = h.refresh(&first).await.ok()["refresh_token"].clone();
    let third = h.refresh(&second).await.ok()["refresh_token"].clone();
    [first, second, third]
}

#[tokio::test]
async fn a_revoked_refresh_token_goes_after_its_time_and_a_live_session_stays() {
    let _one = ONE_AT_A_TIME.lock().await;
    let h = harness!();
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

    // However long it is left alone, a session that can be renewed is.
    h.advance(10 * REVOKED_KEPT);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(sessions(&h, &user).await, 1);
    h.refresh(&renewed["refresh_token"]).await.ok();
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
    sqlx::query("DELETE FROM refresh_tokens WHERE token_hash = encode(sha256(convert_to($1, 'UTF8')), 'hex')")
        .bind(orphan["refresh_token"].as_str().unwrap())
        .execute(&h.pool)
        .await
        .unwrap();
    let deleted = h.service.delete_expired(HOUR).await.unwrap();
    assert!(deleted.sessions >= 1, "{deleted:?}");
    assert_eq!(sessions(&h, &user).await, 0);

    // The session that was only left alone all this time is there, and renews.
    h.advance(REVOKED_KEPT);
    h.service.delete_expired(HOUR).await.unwrap();
    assert_eq!(sessions(&h, &live).await, 1);
    h.refresh(&kept["refresh_token"]).await.ok();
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
    let kept: String = sqlx::query_scalar("SELECT token_hash FROM magic_link_tokens WHERE user_id = $1::uuid")
        .bind(&user.id)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert!(kept.len() == 64 && !link.contains(&kept), "{kept}");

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
    sqlx::query_scalar("SELECT count(*) FROM audit_log_entries WHERE created_at < $1")
        .bind(h.clock.now() - age)
        .fetch_one(&h.pool)
        .await
        .unwrap()
}

/// An entry written `age` ago by the test's clock, marked so that it can be found again.
async fn audit_entry_aged(h: &Harness, mark: &str, age: chrono::Duration) {
    use aeacus::core::ports::Clock;
    sqlx::query("INSERT INTO audit_log_entries (id, payload, created_at) VALUES (gen_random_uuid(), $1::jsonb, $2)")
        .bind(json!({"action": "test", "email": mark}))
        .bind(h.clock.now() - age)
        .execute(&h.pool)
        .await
        .unwrap();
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
    sqlx::query(
        "INSERT INTO magic_link_flows (id, user_id, code_challenge, created_at) \
         SELECT gen_random_uuid(), $1::uuid, 'challenge', $2 FROM generate_series(1, $3)",
    )
    .bind(&user.id)
    .bind(chrono::Utc::now() - chrono::Duration::days(30))
    .bind(many)
    .execute(&h.pool)
    .await
    .unwrap();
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
