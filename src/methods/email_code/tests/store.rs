//! E-mailed codes' part of the suite every store must pass ([`crate::store::testing`]): a code used
//! once, its tries each counted, a new code in place of the one before.

// A suite of tests: it fails as a test does.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use uuid::Uuid;

use super::{CodeAttempt, EmailCodeStore, Tried};
use crate::core::model::{EMAIL, User};
use crate::core::secret::Secret;
use crate::methods::NotUsed;
use crate::store::testing::{
    TASKS, alive, at, at_once, entry, forget_entries, hash, long_ago, new_session, signed_in, step, unconfirmed, user,
    wrote,
};
use crate::store::{Grant, Store};

/// A try at a code, an hour's quiet behind it at most.
async fn tried<S: EmailCodeStore>(
    store: &S,
    user: &User,
    confirmation: bool,
    session: Option<Uuid>,
    now: i64,
) -> Tried {
    let attempt = store.code_attempt(user.id, confirmation, session, at(now), at(now - 3600));
    attempt.await.unwrap()
}

/// A try that finds a code.
async fn code<S: EmailCodeStore>(store: &S, user: &User, session: Option<Uuid>, now: i64) -> CodeAttempt {
    match tried(store, user, false, session, now).await {
        Tried::Code(code) => code,
        other => panic!("a try found no code: {other:?}"),
    }
}

async fn redeemed<S: EmailCodeStore>(store: &S, user: &User, code: &Secret<String>) -> Result<User, NotUsed> {
    let session = Grant::Session(new_session(user.id));
    store.redeem_code(false, code, false, session, at(1)).await.unwrap()
}

/// E-mailed codes' part of the suite.
pub async fn suite<S: Store + EmailCodeStore + 'static>(store: Arc<S>) {
    used_once(&store).await;
    entries(&*store).await;
    tries_at_once(&store).await;
    replaced(&*store).await;
    not_used(&*store).await;
    again(&*store).await;
    expiry(&*store).await;
}

async fn used_once<S: Store + EmailCodeStore + 'static>(store: &Arc<S>) {
    // Of the requests that come with one code at once, one gets the session.
    let user = user(&**store).await;
    let (sign_in, confirmation) = (hash(), hash());
    store.save_code(&user, false, &sign_in, None, at(0)).await.unwrap();
    store.save_code(&user, true, &confirmation, None, at(0)).await.unwrap();
    let uses = at_once(|_| {
        let (store, code, session) = (store.clone(), sign_in.clone(), new_session(user.id));
        async move {
            let grant = Grant::Session(session.clone());
            let used = store.redeem_code(false, &code, false, grant, at(1)).await.unwrap();
            (session.id, used)
        }
    })
    .await;
    let used = uses.iter().filter(|(_, used)| used.is_ok()).count();
    assert_eq!(used, 1, "a code was used {used} times at once");
    for (session, used) in uses {
        assert_eq!(
            alive(&**store, session).await,
            used.is_ok(),
            "a session without its code"
        );
        assert!(matches!(used, Ok(_) | Err(NotUsed::Gone)));
    }
    assert!(
        redeemed(&**store, &user, &sign_in).await.is_err(),
        "a code was used twice"
    );
    // The user's other code went with it.
    let other = tried(&**store, &user, true, None, 2).await;
    assert!(
        matches!(other, Tried::NoCode),
        "a code outlived the user's sign-in: {other:?}"
    );
}

/// A sign-in's audit entry is written in the step that uses its code up, and none by one that uses
/// nothing.
async fn entries<S: Store + EmailCodeStore>(store: &S) {
    let (user, code) = (user(store).await, hash());
    store.save_code(&user, false, &code, None, at(0)).await.unwrap();
    forget_entries(store).await;
    assert!(redeemed(store, &user, &hash()).await.is_err());
    wrote(store, 0, "no code used").await;
    assert!(redeemed(store, &user, &code).await.is_ok());
    wrote(store, 1, "a code used").await;
    assert!(redeemed(store, &user, &code).await.is_err());
    wrote(store, 0, "a code used again").await;
}

async fn tries_at_once<S: Store + EmailCodeStore + 'static>(store: &Arc<S>) {
    // Tries made at once are each counted, before anything is compared.
    let user = user(&**store).await;
    store.save_code(&user, false, &hash(), None, at(0)).await.unwrap();
    let mut counts = at_once(|_| {
        let (store, user) = (store.clone(), user.clone());
        async move { code(&*store, &user, None, 1).await.attempts }
    })
    .await;
    counts.sort_unstable();
    let each: Vec<u32> = (1..=TASKS as u32).collect();
    assert_eq!(counts, each, "tries made at once were not each counted");
}

async fn replaced<S: Store + EmailCodeStore>(store: &S) {
    let user = user(store).await;
    let (first, second) = (hash(), hash());
    store.save_code(&user, false, &first, None, at(0)).await.unwrap();
    // A code e-mailed stamps the address's last e-mail.
    let stamped = store.user_by_id(user.id).await.unwrap().unwrap().email_sent_at;
    assert_eq!(stamped, Some(at(0)));
    let found = code(store, &user, None, 1).await;
    assert_eq!(
        (found.code_hash, found.attempts, found.saved_at),
        (first.clone(), 1, at(0))
    );
    assert_eq!(found.again_attempts, None);
    // A new code replaces the one before, its tries none.
    store.save_code(&user, false, &second, None, at(60)).await.unwrap();
    let found = code(store, &user, None, 61).await;
    assert_eq!(
        (found.code_hash, found.attempts, found.saved_at),
        (second.clone(), 1, at(60))
    );
    let old = redeemed(store, &user, &first).await;
    assert!(matches!(old, Err(NotUsed::Gone)), "a code replaced was used");
    // A sign-in's code is no confirmation's.
    let session = Grant::Session(new_session(user.id));
    let other = store.redeem_code(true, &second, false, session, at(61)).await.unwrap();
    assert!(matches!(other, Err(NotUsed::Gone)), "a sign-in's code confirmed");
    assert!(redeemed(store, &user, &second).await.is_ok());
    assert!(matches!(tried(store, &user, false, None, 62).await, Tried::NoCode));
    assert!(matches!(
        tried(store, &self::user(store).await, false, None, 62).await,
        Tried::NoCode
    ));

    // A confirmation's code confirms the address in the step that uses it.
    let user = unconfirmed(store).await;
    let code = hash();
    store.save_code(&user, true, &code, None, at(0)).await.unwrap();
    let session = Grant::Session(new_session(user.id));
    let confirmed = store.redeem_code(true, &code, true, session, at(5)).await.unwrap();
    assert_eq!(confirmed.ok().and_then(|user| user.confirmed_at), Some(at(5)));
}

async fn not_used<S: Store + EmailCodeStore>(store: &S) {
    // The session it was to be added to has ended: nothing is made, and the code is not used up.
    let user = user(store).await;
    let code = hash();
    store.save_code(&user, false, &code, None, at(0)).await.unwrap();
    let steps = Grant::Steps {
        user_id: user.id,
        session_id: Uuid::new_v4(),
        steps: vec![step("email_code", 1)],
        entry: entry(),
    };
    let used = store.redeem_code(false, &code, false, steps, at(1)).await.unwrap();
    assert!(matches!(used, Err(NotUsed::Gone)));
    let kept = self::code(store, &user, None, 2).await;
    assert_eq!(kept.code_hash, code, "a code that made nothing was used up");

    // The address is no longer a way in: no code e-mailed to it works.
    signed_in(store, &user, at(2)).await;
    let ways = store.identities(user.id).await.unwrap();
    let address = ways.iter().find(|way| way.kind == EMAIL).unwrap();
    store.remove_identity(user.id, address.id, entry()).await.unwrap();
    let used = redeemed(store, &user, &code).await;
    assert!(matches!(used, Err(NotUsed::WayInRemoved)), "a code outlived its way in");
}

async fn again<S: Store + EmailCodeStore>(store: &S) {
    let user = user(store).await;
    let session = signed_in(store, &user, at(0)).await.id;
    let (plain, first, second) = (hash(), hash(), hash());
    store.save_code(&user, false, &plain, None, at(0)).await.unwrap();
    // A code to prove the user again waits beside its sign-in code, and leaves its last e-mail as it was.
    store
        .save_code(&user, false, &first, Some(session), at(10))
        .await
        .unwrap();
    let stamped = store.user_by_id(user.id).await.unwrap().unwrap().email_sent_at;
    assert_eq!(stamped, Some(at(0)));
    // Only the session that asked reaches it: any other try is at the code beside it.
    for stranger in [None, Some(Uuid::new_v4())] {
        let found = code(store, &user, stranger, 11).await;
        assert_eq!((found.code_hash, found.again_attempts), (plain.clone(), None));
    }
    let found = code(store, &user, Some(session), 12).await;
    assert_eq!(
        (found.code_hash, found.attempts, found.again_attempts),
        (first, 1, Some(1))
    );
    // Its tries are the user's too, across codes: a new code is no way round them.
    store
        .save_code(&user, false, &second, Some(session), at(20))
        .await
        .unwrap();
    let found = code(store, &user, Some(session), 21).await;
    assert_eq!(
        (found.code_hash, found.attempts, found.again_attempts),
        (second.clone(), 1, Some(2))
    );
    // A stranger's request for a sign-in code takes no such code away.
    store.save_code(&user, false, &hash(), None, at(30)).await.unwrap();
    assert_eq!(code(store, &user, Some(session), 31).await.again_attempts, Some(3));
    // From one after a quiet spell.
    let quiet = store.code_attempt(user.id, false, Some(session), at(5000), at(4000));
    let Tried::Code(found) = quiet.await.unwrap() else {
        panic!("a try found no code")
    };
    assert_eq!((found.code_hash, found.again_attempts), (second.clone(), Some(1)));

    // The right one used: the user's codes go, and its tries at codes that prove it again.
    let steps = Grant::Steps {
        user_id: user.id,
        session_id: session,
        steps: vec![step("email_code", 5001)],
        entry: entry(),
    };
    assert!(
        store
            .redeem_code(false, &second, false, steps, at(5001))
            .await
            .unwrap()
            .is_ok()
    );
    assert!(matches!(
        tried(store, &user, false, Some(session), 5002).await,
        Tried::NoCode
    ));
    store
        .save_code(&user, false, &hash(), Some(session), at(5003))
        .await
        .unwrap();
    assert_eq!(code(store, &user, Some(session), 5004).await.again_attempts, Some(1));
    // Only such a code waits, for another session: not tried, the try not counted, and told from none.
    assert!(matches!(
        tried(store, &user, false, None, 5005).await,
        Tried::OtherSession
    ));
    assert_eq!(code(store, &user, Some(session), 5006).await.attempts, 2);
}

async fn expiry<S: Store + EmailCodeStore>(store: &S) {
    let user = user(store).await;
    let session = signed_in(store, &user, long_ago(0)).await.id;
    store.save_code(&user, false, &hash(), None, long_ago(0)).await.unwrap();
    store
        .save_code(&user, false, &hash(), Some(session), long_ago(0))
        .await
        .unwrap();
    let attempt = store.code_attempt(user.id, false, Some(session), long_ago(5), long_ago(0));
    assert!(matches!(attempt.await.unwrap(), Tried::Code(_)));
    let deleted = |saved, tried, limit| async move {
        let deleted = store.delete_expired_codes(long_ago(saved), long_ago(tried), limit);
        deleted.await.unwrap()
    };
    assert_eq!(deleted(0, 5, 10).await, 0, "a code was deleted before its time");
    // A batch at a time, of each.
    assert_eq!(deleted(1, 5, 1).await, 1);
    assert_eq!(deleted(1, 6, 10).await, 2);
    let left = store.code_attempt(user.id, false, Some(session), long_ago(7), long_ago(0));
    assert!(matches!(left.await.unwrap(), Tried::NoCode));
}
