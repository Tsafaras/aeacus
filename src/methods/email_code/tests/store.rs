//! E-mailed codes' part of the suite every store must pass ([`crate::store::testing`]): a code reached by
//! its own request alone and used once, its tries each counted, a new code in place of its request's.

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

/// A request's code, saved: the request's hash and the code's.
async fn saved<S: EmailCodeStore>(
    store: &S,
    user: &User,
    again: Option<Uuid>,
    now: i64,
) -> (Secret<String>, Secret<String>) {
    let (request, code) = (hash(), hash());
    store.save_code(&request, user, &code, again, at(now)).await.unwrap();
    (request, code)
}

/// A try at a request, an hour's quiet behind it at most.
async fn tried<S: EmailCodeStore>(store: &S, request: &Secret<String>, session: Option<Uuid>, now: i64) -> Tried {
    let attempt = store.code_attempt(request, session, at(now), at(now - 3600));
    attempt.await.unwrap()
}

/// A try that finds a code.
async fn code<S: EmailCodeStore>(store: &S, request: &Secret<String>, session: Option<Uuid>, now: i64) -> CodeAttempt {
    match tried(store, request, session, now).await {
        Tried::Code(code) => code,
        other => panic!("a try found no code: {other:?}"),
    }
}

async fn redeemed<S: EmailCodeStore>(
    store: &S,
    user: &User,
    (request, code): (&Secret<String>, &Secret<String>),
) -> Result<User, NotUsed> {
    let session = Grant::Session(new_session(user.id));
    store.redeem_code(request, code, false, session, at(1)).await.unwrap()
}

/// E-mailed codes' part of the suite.
pub async fn suite<S: Store + EmailCodeStore + 'static>(store: Arc<S>) {
    used_once(&store).await;
    entries(&*store).await;
    tries_at_once(&store).await;
    by_its_own_request(&*store).await;
    replaced(&*store).await;
    not_used(&*store).await;
    again(&*store).await;
    expiry(&*store).await;
}

async fn used_once<S: Store + EmailCodeStore + 'static>(store: &Arc<S>) {
    // Of those that come with one code at once, one gets the session.
    let user = user(&**store).await;
    let (request, sent) = saved(&**store, &user, None, 0).await;
    let (other, _) = saved(&**store, &user, None, 0).await;
    let uses = at_once(|_| {
        let (store, request, code) = (store.clone(), request.clone(), sent.clone());
        let session = new_session(user.id);
        async move {
            let grant = Grant::Session(session.clone());
            let used = store.redeem_code(&request, &code, false, grant, at(1)).await.unwrap();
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
    let twice = redeemed(&**store, &user, (&request, &sent)).await;
    assert!(twice.is_err(), "a code was used twice");
    // The user's other request's code went with it.
    let left = tried(&**store, &other, None, 2).await;
    assert!(
        matches!(left, Tried::NoCode),
        "a code outlived the user's sign-in: {left:?}"
    );
}

/// A sign-in's audit entry is written in the step that uses its code up, and none by one that uses
/// nothing.
async fn entries<S: Store + EmailCodeStore>(store: &S) {
    let user = user(store).await;
    let (request, code) = saved(store, &user, None, 0).await;
    forget_entries(store).await;
    assert!(redeemed(store, &user, (&request, &hash())).await.is_err());
    wrote(store, 0, "no code used").await;
    assert!(redeemed(store, &user, (&request, &code)).await.is_ok());
    wrote(store, 1, "a code used").await;
    assert!(redeemed(store, &user, (&request, &code)).await.is_err());
    wrote(store, 0, "a code used again").await;
}

async fn tries_at_once<S: Store + EmailCodeStore + 'static>(store: &Arc<S>) {
    // Tries made at once are each counted, before anything is compared.
    let user = user(&**store).await;
    let (request, _) = saved(&**store, &user, None, 0).await;
    let mut counts = at_once(|_| {
        let (store, request) = (store.clone(), request.clone());
        async move { code(&*store, &request, None, 1).await.attempts }
    })
    .await;
    counts.sort_unstable();
    let each: Vec<u32> = (1..=TASKS as u32).collect();
    assert_eq!(counts, each, "tries made at once were not each counted");
}

/// A code is reached by the request that asked for it and no other, so what anyone else asks or tries
/// for the same user leaves it as it was.
async fn by_its_own_request<S: Store + EmailCodeStore>(store: &S) {
    let user = user(store).await;
    let (request, sent) = saved(store, &user, None, 0).await;
    // Others for the same user, at the same time and later, and tries at them and at one never made.
    let (same_time, same_time_code) = saved(store, &user, None, 0).await;
    let (later, _) = saved(store, &user, None, 60).await;
    let never = hash();
    for now in 61..70 {
        code(store, &same_time, None, now).await;
        code(store, &later, None, now).await;
        let none = tried(store, &never, None, now).await;
        assert!(
            matches!(none, Tried::NoCode),
            "a request without a code has one: {none:?}"
        );
    }
    let found = code(store, &request, None, 70).await;
    assert_eq!(
        (found.user_id, &found.code_hash, found.attempts, found.saved_at),
        (user.id, &sent, 1, at(0)),
        "another request changed a code"
    );
    assert_eq!(found.again_attempts, None);
    // Each code at its own request, and for its own user.
    for (request, code) in [(&request, &same_time_code), (&same_time, &sent), (&never, &sent)] {
        let used = redeemed(store, &user, (request, code)).await;
        assert!(
            matches!(used, Err(NotUsed::Gone)),
            "a code was used at another's request"
        );
    }
    let stranger = self::user(store).await;
    let used = redeemed(store, &stranger, (&request, &sent)).await;
    assert!(matches!(used, Err(NotUsed::Gone)), "a code signed another user in");
    assert!(redeemed(store, &user, (&request, &sent)).await.is_ok());
    // A code asked for after a try at its request starts with none.
    let code = hash();
    store.save_code(&never, &user, &code, None, at(80)).await.unwrap();
    let found = self::code(store, &never, None, 81).await;
    assert_eq!((found.code_hash, found.attempts), (code, 1));
}

async fn replaced<S: Store + EmailCodeStore>(store: &S) {
    let user = user(store).await;
    let (request, first) = saved(store, &user, None, 0).await;
    // A code e-mailed stamps the address's last e-mail.
    let stamped = store.user_by_id(user.id).await.unwrap().unwrap().email_sent_at;
    assert_eq!(stamped, Some(at(0)));
    assert_eq!(code(store, &request, None, 1).await.attempts, 1);
    // Asked again by the same request, the new code replaces the one before, its tries none.
    let second = hash();
    store.save_code(&request, &user, &second, None, at(60)).await.unwrap();
    let found = code(store, &request, None, 61).await;
    assert_eq!(
        (found.code_hash, found.attempts, found.saved_at),
        (second.clone(), 1, at(60))
    );
    let old = redeemed(store, &user, (&request, &first)).await;
    assert!(matches!(old, Err(NotUsed::Gone)), "a code replaced was used");
    // Whoever it was for: the request's one code is now another user's.
    let other = self::user(store).await;
    let third = hash();
    store.save_code(&request, &other, &third, None, at(70)).await.unwrap();
    let old = redeemed(store, &user, (&request, &second)).await;
    assert!(matches!(old, Err(NotUsed::Gone)), "a code replaced was used");
    let found = code(store, &request, None, 71).await;
    assert_eq!((found.user_id, found.attempts), (other.id, 1));
    assert!(redeemed(store, &other, (&request, &third)).await.is_ok());
    assert!(matches!(tried(store, &request, None, 72).await, Tried::NoCode));

    // A code confirms the address in the step that uses it, when it is asked to.
    let user = unconfirmed(store).await;
    let (request, code) = saved(store, &user, None, 0).await;
    let session = Grant::Session(new_session(user.id));
    let confirmed = store.redeem_code(&request, &code, true, session, at(5)).await.unwrap();
    let confirmed = confirmed.expect("the code was good");
    assert_eq!(confirmed.confirmed_at, Some(at(5)));
    // Signed in with, it ends the address's interval.
    assert_eq!(confirmed.email_sent_at, None, "an e-mail used held the next one back");
}

async fn not_used<S: Store + EmailCodeStore>(store: &S) {
    // The session it was to be added to has ended: nothing is made, and the code is not used up.
    let user = user(store).await;
    let (request, code) = saved(store, &user, None, 0).await;
    let steps = Grant::Steps {
        user_id: user.id,
        session_id: Uuid::new_v4(),
        steps: vec![step("email_code", 1)],
        entry: entry(),
    };
    let used = store.redeem_code(&request, &code, false, steps, at(1)).await.unwrap();
    assert!(matches!(used, Err(NotUsed::Gone)));
    let kept = self::code(store, &request, None, 2).await;
    assert_eq!(kept.code_hash, code, "a code that made nothing was used up");

    // The address is no longer a way in: no code e-mailed to it works.
    signed_in(store, &user, at(2)).await;
    let ways = store.identities(user.id).await.unwrap();
    let address = ways.iter().find(|way| way.kind == EMAIL).unwrap();
    store.remove_identity(user.id, address.id, entry()).await.unwrap();
    let used = redeemed(store, &user, (&request, &code)).await;
    assert!(matches!(used, Err(NotUsed::WayInRemoved)), "a code outlived its way in");
}

async fn again<S: Store + EmailCodeStore>(store: &S) {
    let user = user(store).await;
    let session = signed_in(store, &user, at(0)).await.id;
    let (plain, _) = saved(store, &user, None, 0).await;
    // A code to prove the user again leaves the user's last e-mail as it was.
    let (request, first) = saved(store, &user, Some(session), 10).await;
    let stamped = store.user_by_id(user.id).await.unwrap().unwrap().email_sent_at;
    assert_eq!(stamped, Some(at(0)));
    // Only the session that asked reaches it, its request in hand or not: any other try is not counted,
    // and told from a request with no code.
    for stranger in [None, Some(Uuid::new_v4())] {
        let found = tried(store, &request, stranger, 11).await;
        assert!(
            matches!(found, Tried::OtherSession(id) if id == user.id),
            "a code to prove a user again was reached by another session: {found:?}"
        );
    }
    let found = code(store, &request, Some(session), 12).await;
    assert_eq!(
        (found.code_hash, found.attempts, found.again_attempts),
        (first, 1, Some(1))
    );
    // A sign-in's code takes no session, and its tries are its own.
    assert_eq!(code(store, &plain, Some(session), 13).await.again_attempts, None);
    // Its tries are the user's too, across codes: a new code is no way round them, at the same request or
    // at another.
    let second = hash();
    let again = store.save_code(&request, &user, &second, Some(session), at(20));
    again.await.unwrap();
    let found = code(store, &request, Some(session), 21).await;
    assert_eq!(
        (found.code_hash, found.attempts, found.again_attempts),
        (second, 1, Some(2))
    );
    let (request, third) = saved(store, &user, Some(session), 30).await;
    let found = code(store, &request, Some(session), 31).await;
    assert_eq!((found.attempts, found.again_attempts), (1, Some(3)));
    // From one after a quiet spell.
    let quiet = store.code_attempt(&request, Some(session), at(5000), at(4000));
    let Tried::Code(found) = quiet.await.unwrap() else {
        panic!("a try found no code")
    };
    assert_eq!((found.attempts, found.again_attempts), (2, Some(1)));

    // The right one used: the user's codes go, and its tries at codes that prove it again.
    let steps = Grant::Steps {
        user_id: user.id,
        session_id: session,
        steps: vec![step("email_code", 5001)],
        entry: entry(),
    };
    let used = store.redeem_code(&request, &third, false, steps, at(5001)).await;
    // A proof made again leaves the address's interval.
    assert_eq!(used.unwrap().expect("the code was good").email_sent_at, Some(at(0)));
    for request in [&request, &plain] {
        let left = tried(store, request, Some(session), 5002).await;
        assert!(matches!(left, Tried::NoCode), "a code outlived one used: {left:?}");
    }
    let (request, _) = saved(store, &user, Some(session), 5003).await;
    assert_eq!(code(store, &request, Some(session), 5004).await.again_attempts, Some(1));
}

async fn expiry<S: Store + EmailCodeStore>(store: &S) {
    let user = user(store).await;
    let session = signed_in(store, &user, long_ago(0)).await.id;
    let (plain, again, none, code) = (hash(), hash(), hash(), hash());
    for (request, asked_by) in [(&plain, None), (&again, Some(session))] {
        let saved = store.save_code(request, &user, &code, asked_by, long_ago(0));
        saved.await.unwrap();
    }
    let attempt = store.code_attempt(&again, Some(session), long_ago(5), long_ago(0));
    assert!(matches!(attempt.await.unwrap(), Tried::Code(_)));
    // What a try left at a request with no code goes as a code does.
    let attempt = store.code_attempt(&none, None, long_ago(0), long_ago(0));
    assert!(matches!(attempt.await.unwrap(), Tried::NoCode));
    let deleted = |saved, tried, limit| async move {
        let deleted = store.delete_expired_codes(long_ago(saved), long_ago(tried), limit);
        deleted.await.unwrap()
    };
    assert_eq!(deleted(0, 5, 10).await, 0, "a code was deleted before its time");
    // A batch at a time, of each: the three codes' rows, and the user's tries.
    assert_eq!(deleted(1, 5, 1).await, 1);
    assert_eq!(deleted(1, 6, 10).await, 3);
    let left = store.code_attempt(&again, Some(session), long_ago(7), long_ago(0));
    assert!(matches!(left.await.unwrap(), Tried::NoCode));
}
