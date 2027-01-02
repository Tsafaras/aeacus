//! The second step's part of the suite every store must pass ([`crate::store::testing`]): a code, a
//! recovery code and a ticket used once, the tries each counted, a secret kept once confirmed.

// A suite of tests: it fails as a test does.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use uuid::Uuid;

use super::{Attempt, Code, Confirm, Sealed, TotpStore, Use};
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::store::testing::{
    TASKS, alive, at, at_once, entry, forget_entries, grant, hash, long_ago, new_session, step, user, wrote,
};
use crate::store::{Grant, NewTicket, Store};

/// A secret as it is kept, under a key of the check's own.
fn sealed() -> Sealed {
    Sealed {
        key_id: format!("key-{}", Uuid::new_v4().simple()),
        secret: Uuid::new_v4().as_bytes().to_vec(),
    }
}

/// A right try at a user's secret, to use up.
fn right(user: &User, sealed: &Sealed, code: Code) -> Use {
    Use {
        user_id: user.id,
        sealed: sealed.secret.clone(),
        code,
        ticket_hash: None,
        confirm: None,
        reseal: None,
    }
}

/// What a secret's first code turns on: these recovery codes, as their hashes.
fn confirm(recovery_codes: Vec<Secret<String>>) -> Option<Confirm> {
    Some(Confirm {
        recovery_codes,
        entry: entry(),
    })
}

async fn attempt<S: TotpStore>(store: &S, user: &User, recovery: Option<&Secret<String>>, now: i64) -> Attempt {
    let attempt = store.attempt(user.id, recovery, at(now), at(now - 3600));
    attempt.await.unwrap().expect("the user has a secret")
}

/// Uses a right try up for a session: whether it was good.
async fn redeemed<S: TotpStore>(store: &S, used: Use) -> bool {
    let session = Grant::Session(new_session(used.user_id));
    store.redeem(used, session, at(1)).await.unwrap().is_some()
}

/// A user with a second step: its secret, confirmed by a code of time step 100, and its three recovery
/// codes, as their hashes.
async fn turned_on<S: Store + TotpStore>(store: &S) -> (User, Sealed, Vec<Secret<String>>) {
    let (user, secret, codes) = (user(store).await, sealed(), vec![hash(), hash(), hash()]);
    assert!(store.save_secret(user.id, &secret, at(0)).await.unwrap());
    let mut first = right(&user, &secret, Code::Step(100));
    first.confirm = confirm(codes.clone());
    assert!(redeemed(store, first).await, "a secret's first code did not confirm it");
    (user, secret, codes)
}

/// The second step's part of the suite.
pub async fn suite<S: Store + TotpStore + 'static>(store: Arc<S>) {
    used_once(&store).await;
    ticket_used_once(&store).await;
    tries_at_once(&store).await;
    secrets(&*store).await;
    recovery_codes(&*store).await;
    entries(&*store).await;
    expiry(&*store).await;
}

async fn used_once<S: Store + TotpStore + 'static>(store: &Arc<S>) {
    // A secret is confirmed once, by the first code typed.
    let (user, secret) = (user(&**store).await, sealed());
    assert!(store.save_secret(user.id, &secret, at(0)).await.unwrap());
    let mut first = right(&user, &secret, Code::Step(100));
    first.confirm = confirm(vec![hash()]);
    let confirmed = at_once(|_| {
        let (store, first) = (store.clone(), first.clone());
        async move { redeemed(&*store, first).await }
    })
    .await;
    let times = confirmed.iter().filter(|confirmed| **confirmed).count();
    assert_eq!(times, 1, "a secret was confirmed {times} times at once");
    assert_eq!(store.recovery_codes_left(user.id).await.unwrap(), Some(1));

    // Of the requests that come with one code at once, one gets the session.
    let (user, secret, codes) = turned_on(&**store).await;
    let uses = at_once(|_| {
        let (store, used, new) = (
            store.clone(),
            right(&user, &secret, Code::Step(200)),
            new_session(user.id),
        );
        async move {
            let made = store.redeem(used, Grant::Session(new.clone()), at(1)).await.unwrap();
            (new.id, made.is_some())
        }
    })
    .await;
    let used = uses.iter().filter(|(_, used)| *used).count();
    assert_eq!(used, 1, "a code was used {used} times at once");
    for (session, used) in uses {
        assert_eq!(alive(&**store, session).await, used, "a session without its code");
    }
    // No code of that time step, or of an earlier one, after (RFC 6238 section 5.2).
    for step in [200, 199, 100] {
        let again = right(&user, &secret, Code::Step(step));
        assert!(!redeemed(&**store, again).await, "a code of a time step past was used");
    }
    assert!(redeemed(&**store, right(&user, &secret, Code::Step(201))).await);

    // The same of a recovery code, which is used up.
    let uses = at_once(|_| {
        let (store, used) = (store.clone(), right(&user, &secret, Code::Recovery(codes[0].clone())));
        async move { redeemed(&*store, used).await }
    })
    .await;
    let used = uses.iter().filter(|used| **used).count();
    assert_eq!(used, 1, "a recovery code was used {used} times at once");
    assert_eq!(store.recovery_codes_left(user.id).await.unwrap(), Some(2));
    assert!(!attempt(&**store, &user, Some(&codes[0]), 2).await.recovery);
    assert!(attempt(&**store, &user, Some(&codes[1]), 2).await.recovery);
}

async fn ticket_used_once<S: Store + TotpStore + 'static>(store: &Arc<S>) {
    // Of two right codes that come with one ticket at once, one gets the session, and the other is not
    // used up.
    let (user, secret, codes) = turned_on(&**store).await;
    let ticket = NewTicket {
        token_hash: hash(),
        user_id: user.id,
        session_id: None,
        step: step("first", 0),
        account_role: None,
        entry: entry(),
    };
    assert!(
        grant(&**store, &user, Grant::Ticket(ticket.clone()), at(0))
            .await
            .is_some()
    );
    let uses = at_once(|task| {
        let mut used = right(&user, &secret, Code::Recovery(codes[task % 2].clone()));
        used.ticket_hash = Some(ticket.token_hash.clone());
        let store = store.clone();
        async move { redeemed(&*store, used).await }
    })
    .await;
    let used = uses.iter().filter(|used| **used).count();
    assert_eq!(used, 1, "a ticket was used {used} times at once");
    assert!(store.ticket(&ticket.token_hash).await.unwrap().is_none());
    let left = store.recovery_codes_left(user.id).await.unwrap();
    assert_eq!(left, Some(2), "a code that came with a ticket used was used up");
    // A ticket that is gone makes nothing, whatever the code.
    let mut late = right(&user, &secret, Code::Step(300));
    late.ticket_hash = Some(ticket.token_hash);
    assert!(!redeemed(&**store, late).await, "a ticket was used twice");
    // Nor a session that has ended; and the code is not used up.
    let steps = Grant::Steps {
        user_id: user.id,
        session_id: Uuid::new_v4(),
        steps: vec![step("totp", 1)],
        entry: entry(),
    };
    let used = right(&user, &secret, Code::Step(300));
    assert!(store.redeem(used.clone(), steps, at(1)).await.unwrap().is_none());
    assert!(redeemed(&**store, used).await, "a code that made nothing was used up");
}

async fn tries_at_once<S: Store + TotpStore + 'static>(store: &Arc<S>) {
    // Tries made at once are each counted, before anything is compared.
    let (user, secret) = (user(&**store).await, sealed());
    assert!(store.save_secret(user.id, &secret, at(0)).await.unwrap());
    let mut counts = at_once(|_| {
        let (store, user) = (store.clone(), user.clone());
        async move { attempt(&*store, &user, None, 1).await.attempts }
    })
    .await;
    counts.sort_unstable();
    let each: Vec<u32> = (1..=TASKS as u32).collect();
    assert_eq!(counts, each, "tries made at once were not each counted");
    // A new secret is no way round them; a quiet spell is.
    assert!(store.save_secret(user.id, &sealed(), at(2)).await.unwrap());
    assert_eq!(attempt(&**store, &user, None, 3).await.attempts, TASKS as u32 + 1);
    let quiet = store.attempt(user.id, None, at(5000), at(4000)).await.unwrap();
    assert_eq!(quiet.map(|attempt| attempt.attempts), Some(1));
    // A right code starts the count over.
    let (user, secret, _) = turned_on(&**store).await;
    attempt(&**store, &user, None, 1).await;
    assert!(redeemed(&**store, right(&user, &secret, Code::Step(200))).await);
    assert_eq!(attempt(&**store, &user, None, 2).await.attempts, 1);
    assert!(
        store
            .attempt(Uuid::new_v4(), None, at(0), at(0))
            .await
            .unwrap()
            .is_none()
    );
}

async fn secrets<S: Store + TotpStore>(store: &S) {
    let (user, first, second) = (user(store).await, sealed(), sealed());
    assert!(!store.is_on(user.id).await.unwrap());
    assert_eq!(store.recovery_codes_left(user.id).await.unwrap(), None);
    // A secret never confirmed is no second step, and gives way to a new one.
    assert!(store.save_secret(user.id, &first, at(0)).await.unwrap());
    assert!(!store.is_on(user.id).await.unwrap());
    let kept = attempt(store, &user, None, 1).await;
    assert_eq!(
        (kept.sealed, kept.key_id, kept.confirmed, kept.last_step),
        (first.secret.clone(), first.key_id.clone(), false, 0)
    );
    assert!(store.save_secret(user.id, &second, at(1)).await.unwrap());
    // The try is good only while the secret is the one checked.
    assert!(
        !redeemed(store, right(&user, &first, Code::Step(100))).await,
        "a secret replaced was confirmed"
    );
    let mut first = right(&user, &second, Code::Step(100));
    first.confirm = confirm(vec![hash()]);
    assert!(redeemed(store, first.clone()).await);
    assert!(store.is_on(user.id).await.unwrap());
    // One confirmed is kept: not confirmed again, nor replaced.
    first.code = Code::Step(101);
    assert!(!redeemed(store, first).await, "a secret was confirmed twice");
    assert!(
        !store.save_secret(user.id, &sealed(), at(2)).await.unwrap(),
        "a confirmed secret was replaced"
    );
    assert!(!store.save_secret(Uuid::new_v4(), &sealed(), at(2)).await.unwrap());
    let kept = attempt(store, &user, None, 3).await;
    assert_eq!(
        (kept.sealed, kept.confirmed, kept.last_step),
        (second.secret.clone(), true, 100)
    );

    // Sealed again under the newest key, in the step that uses the code.
    let newest = sealed();
    let mut used = right(&user, &second, Code::Step(200));
    used.reseal = Some(newest.clone());
    assert!(redeemed(store, used).await);
    let kept = attempt(store, &user, None, 4).await;
    assert_eq!(
        (kept.sealed, kept.key_id),
        (newest.secret.clone(), newest.key_id.clone())
    );
    let keys = store.count_by_key().await.unwrap();
    assert!(keys.contains(&(newest.key_id.clone(), 1)));
    assert!(
        !keys.iter().any(|(key, _)| *key == second.key_id),
        "a key with no secret under it was counted"
    );

    // Removed with a try only if it is good; without one, if it is on.
    let remove = |used| store.remove(user.id, Some(used), at(5), entry());
    assert!(!remove(right(&user, &newest, Code::Step(200))).await.unwrap());
    assert!(
        store.is_on(user.id).await.unwrap(),
        "a second step was removed by a code used"
    );
    assert!(remove(right(&user, &newest, Code::Step(201))).await.unwrap());
    assert!(!store.is_on(user.id).await.unwrap());
    assert_eq!(store.recovery_codes_left(user.id).await.unwrap(), None);
    let (user, ..) = turned_on(store).await;
    assert!(store.remove(user.id, None, at(5), entry()).await.unwrap());
    assert!(!store.remove(user.id, None, at(5), entry()).await.unwrap());
    // A secret never confirmed is no second step: nothing is removed, nor given recovery codes.
    assert!(store.save_secret(user.id, &sealed(), at(6)).await.unwrap());
    assert!(!store.remove(user.id, None, at(7), entry()).await.unwrap());
    let given = store.replace_recovery_codes(user.id, None, vec![hash()], at(7), entry());
    assert!(!given.await.unwrap());
    assert!(
        store.attempt(user.id, None, at(8), at(0)).await.unwrap().is_some(),
        "a secret never confirmed was removed"
    );
}

async fn recovery_codes<S: Store + TotpStore>(store: &S) {
    let (user, secret, old) = turned_on(store).await;
    let new = vec![hash(), hash()];
    // New ones in place of all the user's, only with a try that is good.
    let replace = |used| store.replace_recovery_codes(user.id, Some(used), new.clone(), at(1), entry());
    assert!(!replace(right(&user, &secret, Code::Step(100))).await.unwrap());
    assert_eq!(store.recovery_codes_left(user.id).await.unwrap(), Some(3));
    assert!(replace(right(&user, &secret, Code::Step(200))).await.unwrap());
    assert_eq!(store.recovery_codes_left(user.id).await.unwrap(), Some(2));
    assert!(
        !redeemed(store, right(&user, &secret, Code::Recovery(old[0].clone()))).await,
        "a recovery code replaced was used"
    );
    assert!(redeemed(store, right(&user, &secret, Code::Recovery(new[0].clone()))).await);
    // Without a try, for one whose second step is on.
    let newest = vec![hash()];
    let replaced = store.replace_recovery_codes(user.id, None, newest.clone(), at(2), entry());
    assert!(replaced.await.unwrap());
    assert_eq!(store.recovery_codes_left(user.id).await.unwrap(), Some(1));
    assert!(!redeemed(store, right(&user, &secret, Code::Recovery(new[1].clone()))).await);
    assert!(redeemed(store, right(&user, &secret, Code::Recovery(newest[0].clone()))).await);
    // A recovery code is one user's.
    let (other, theirs, _) = turned_on(store).await;
    assert!(!redeemed(store, right(&other, &theirs, Code::Recovery(new[1].clone()))).await);
}

/// A second step turned on, used, given new recovery codes and removed each writes its audit entry in the
/// step that does it, and a step that did nothing writes none.
async fn entries<S: Store + TotpStore>(store: &S) {
    let (user, secret) = (user(store).await, sealed());
    assert!(store.save_secret(user.id, &secret, at(0)).await.unwrap());
    forget_entries(store).await;
    let try_at = |step| right(&user, &secret, Code::Step(step));
    let mut first = try_at(100);
    first.confirm = confirm(vec![hash()]);
    assert!(redeemed(store, first).await);
    wrote(store, 2, "a sign-in that turned a second step on").await;
    for (step, entries) in [(200, 1), (200, 0)] {
        assert_eq!(redeemed(store, try_at(step)).await, entries == 1);
        wrote(store, entries, "a code used").await;
    }
    for (step, entries) in [(300, 1), (300, 0)] {
        let renewed = store.replace_recovery_codes(user.id, Some(try_at(step)), vec![hash()], at(1), entry());
        assert_eq!(renewed.await.unwrap(), entries == 1);
        wrote(store, entries, "recovery codes renewed").await;
    }
    for entries in [1, 0] {
        let removed = store.remove(user.id, None, at(2), entry()).await.unwrap();
        assert_eq!(removed, entries == 1);
        wrote(store, entries, "a second step removed").await;
    }
}

async fn expiry<S: Store + TotpStore>(store: &S) {
    let (never, confirmed, secret) = (user(store).await, user(store).await, sealed());
    for user in [&never, &confirmed] {
        assert!(store.save_secret(user.id, &secret, long_ago(0)).await.unwrap());
    }
    let mut first = right(&confirmed, &secret, Code::Step(100));
    first.confirm = confirm(Vec::new());
    assert!(redeemed(store, first).await);
    // A secret never confirmed, by when it was made: never one confirmed.
    let deleted = |made| async move { store.delete_unconfirmed(long_ago(made), 10).await.unwrap() };
    assert_eq!(deleted(0).await, 0, "a secret was deleted before its time");
    assert_eq!(deleted(1).await, 1);
    assert!(store.attempt(never.id, None, at(0), at(0)).await.unwrap().is_none());
    assert!(
        store.is_on(confirmed.id).await.unwrap(),
        "a confirmed secret was deleted"
    );
}
