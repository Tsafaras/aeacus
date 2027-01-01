//! The suite every store must pass: what the crate's security rests on, checked against the store
//! traits and no database. Each backend runs it on its own store: [`suite`] for the core's traits, and
//! each method's part beside its store trait (`methods::*::store::testing::suite`).
//!
//! A check fails by panicking, as a test does, with what the store got wrong. Each makes the users it
//! needs, so the suite runs beside itself; but give it a store of its own, because it deletes what
//! has run out, whoever made it. What is done at once is done by [`TASKS`] tasks: run it on a runtime
//! with more than one thread (`#[tokio::test(flavor = "multi_thread")]`), and a pool that lets them
//! wait for each other.

// A suite of tests: it fails as a test does.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use serde_json::json;
use uuid::Uuid;

use super::{
    Changed, EmailClaim, Expired, Grant, Link, Linked, NewSession, NewTicket, NewUser, Outlived, Removal, Rotation,
    Seen, SignOutScope, Store, UserAfter, UserChange,
};
use crate::core::audit::{AuditEntry, Who};
use crate::core::language::Language;
use crate::core::model::{AmrEntry, Ban, EMAIL, Json, Ticket, User};
use crate::core::secret::Secret;

/// How many tasks do at once what must be done once.
pub const TASKS: usize = 12;

/// The most metadata a user may have, where a check is of something else.
const MOST: u32 = 2048;

/// The kind of the way in the suite gives its users to make their sessions by.
const KIND: &str = "suite";

/// The suite's time: whole seconds from a fixed moment, so a time read back is the time written.
pub(crate) fn at(seconds: i64) -> Timestamp {
    Timestamp::from_second(1_700_000_000 + seconds).unwrap_or_default()
}

/// A time long before every other check's: what a check of expiry makes, so that its deletions find
/// its own rows only.
pub(crate) fn long_ago(seconds: i64) -> Timestamp {
    at(seconds - 1_000_000_000)
}

/// What stands for the hash of a token or a code: one no other check has.
pub(crate) fn hash() -> Secret<String> {
    Secret::new(format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()))
}

/// A user to make.
pub(crate) fn new_user(email: &str, confirmed: bool, signed_up: bool) -> NewUser {
    NewUser {
        id: Uuid::new_v4(),
        email: email.to_owned(),
        confirmed,
        user_metadata: Json::new(),
        app_metadata: Json::new(),
        ban: Ban::None,
        signed_up,
    }
}

/// An audit entry for a step to write: the suite counts them ([`wrote`]).
pub(crate) fn entry() -> AuditEntry {
    AuditEntry {
        at: at(0),
        action: "suite",
        who: Who::Unknown,
        reason: None,
        details: Json::new(),
        address: None,
    }
}

/// Whether this many audit entries were written since this was last asked: a step that does something
/// writes its own in it, and one that did nothing writes none. They are counted by deleting them all.
pub(crate) async fn wrote<S: Store>(store: &S, entries: u64, what: &str) {
    let all = Expired::AuditEntries {
        written_before: at(1_000_000_000),
    };
    let written = store.delete_expired(all, u32::MAX).await.unwrap();
    assert_eq!(written, entries, "the audit entries written of {what}");
}

/// Forgets the audit entries written until now, for what comes to be counted by itself ([`wrote`]).
pub(crate) async fn forget_entries<S: Store>(store: &S) {
    let all = Expired::AuditEntries {
        written_before: at(1_000_000_000),
    };
    store.delete_expired(all, u32::MAX).await.unwrap();
}

/// An address no other check has.
pub(crate) fn address() -> String {
    format!("suite-{}@example.test", Uuid::new_v4().simple())
}

/// A user of the check's own, its address confirmed.
pub(crate) async fn user<S: Store>(store: &S) -> User {
    made(store, true, false, at(0)).await
}

/// A user of the check's own, its address not confirmed.
pub(crate) async fn unconfirmed<S: Store>(store: &S) -> User {
    made(store, false, false, at(0)).await
}

async fn made<S: Store>(store: &S, confirmed: bool, signed_up: bool, now: Timestamp) -> User {
    let new = new_user(&address(), confirmed, signed_up);
    let made = store.create_user(new, now, entry()).await.unwrap();
    let made = made.expect("a user made");
    assert_eq!(made.signed_up, signed_up, "how a user was made was not kept");
    made
}

pub(crate) fn step(method: &str, seconds: i64) -> AmrEntry {
    AmrEntry {
        method: method.to_owned(),
        amr: "otp".to_owned(),
        at: at(seconds).as_second(),
        ..AmrEntry::default()
    }
}

/// A session to make, for a proof to be used up with.
pub(crate) fn new_session(user_id: Uuid) -> NewSession {
    NewSession {
        id: Uuid::new_v4(),
        user_id,
        refresh_token_hash: hash(),
        steps: vec![step(KIND, 0)],
        account_role: None,
        limit: None,
        seen: Seen::default(),
        language: None,
        entry: entry(),
    }
}

/// Makes what is granted to a confirmed user, by the core's own step that makes one: linking an account
/// the suite gives the user, matched by its address the first time.
pub(crate) async fn grant<S: Store>(store: &S, user: &User, grant: Grant, now: Timestamp) -> Option<Linked> {
    let link = Link {
        kind: KIND.to_owned(),
        subject: user.id.to_string(),
        email: Some(user.email.clone()),
        sign_up: None,
    };
    store.link_identity(link, grant, now).await.unwrap()
}

/// A session of a confirmed user's.
pub(crate) async fn signed_in<S: Store>(store: &S, user: &User, now: Timestamp) -> NewSession {
    let new = new_session(user.id);
    let made = grant(store, user, Grant::Session(new.clone()), now).await;
    assert!(made.is_some(), "a session was not made");
    new
}

/// Whether a session is there.
pub(crate) async fn alive<S: Store>(store: &S, session_id: Uuid) -> bool {
    store.session(session_id).await.unwrap().is_some()
}

/// How a session was authenticated, newest first.
async fn steps_of<S: Store>(store: &S, session_id: Uuid) -> Option<Vec<AmrEntry>> {
    store.session(session_id).await.unwrap().map(|kept| kept.steps)
}

/// Nothing kept of where a session is used from.
pub(crate) static NOWHERE: Seen = Seen {
    device_name: None,
    address: None,
};

/// No limit to a session's age: none was made or used before the epoch.
pub(crate) const NO_LIMIT: Outlived = Outlived {
    made_before: Timestamp::UNIX_EPOCH,
    used_before: Timestamp::UNIX_EPOCH,
};

/// The same thing done by [`TASKS`] tasks at once: what each got, in the tasks' order.
pub(crate) async fn at_once<T, F>(each: impl Fn(usize) -> F) -> Vec<T>
where
    T: Send + 'static,
    F: Future<Output = T> + Send + 'static,
{
    let tasks: Vec<_> = (0..TASKS).map(|task| tokio::spawn(each(task))).collect();
    let mut got = Vec::with_capacity(TASKS);
    for task in tasks {
        got.push(task.await.expect("a task of the suite failed"));
    }
    got
}

/// The core's part: users, ways in, sessions and their refresh tokens, and what has run out.
pub async fn suite<S: Store + 'static>(store: Arc<S>) {
    users(&store).await;
    metadata_held_to_its_size(&store).await;
    listing(&store).await;
    email_claimed_once(&store).await;
    ways_in(&store).await;
    linking(&store).await;
    grants(&store).await;
    rotation(&store).await;
    seen(&store).await;
    rotation_at_once(&store).await;
    outlived(&store).await;
    limit(&store).await;
    ended(&store).await;
    sign_out(&store).await;
    entries_of_users(&*store).await;
    entries_of_sessions(&*store).await;
    expiry(&store).await;
}

async fn users<S: Store + 'static>(store: &Arc<S>) {
    // One user to an address, whoever asks first.
    let email = address();
    let made = at_once(|_| {
        let (store, new) = (store.clone(), new_user(&email, true, false));
        async move { store.create_user(new, at(0), entry()).await.unwrap() }
    })
    .await;
    assert_eq!(made.iter().flatten().count(), 1, "one address made two users");
    let user = made.into_iter().flatten().next().unwrap();
    assert_eq!((user.created_at, user.confirmed_at), (at(0), Some(at(0))));
    let found = store.user_by_email(&email).await.unwrap();
    assert_eq!(found.map(|found| found.id), Some(user.id));
    // Its address is its first way in.
    let found = store.user_by_identity(EMAIL, &email).await.unwrap();
    assert_eq!(found.map(|found| found.id), Some(user.id));

    // In the metadata, a key with null is removed and any other is set.
    let object = |value: serde_json::Value| value.as_object().cloned();
    let change = UserChange {
        user_metadata: object(json!({"kept": 1, "removed": 2})),
        ..UserChange::default()
    };
    store.update_user(user.id, change, MOST, at(1), entry()).await.unwrap();
    let change = UserChange {
        user_metadata: object(json!({"removed": null, "added": 3})),
        ban: Some(Ban::Until(at(100))),
        ..UserChange::default()
    };
    // A ban ends the user's sessions in its step, and no session is made behind it: a proof checked
    // before the ban makes nothing.
    let before = signed_in(&**store, &user, at(1)).await;
    let changed = store
        .update_user(user.id, change, MOST, at(2), entry())
        .await
        .unwrap()
        .user()
        .unwrap();
    assert_eq!(object(json!({"kept": 1, "added": 3})), Some(changed.user_metadata));
    assert_eq!((changed.ban, changed.updated_at), (Ban::Until(at(100)), at(2)));
    assert!(!alive(&**store, before.id).await, "a session outlived its user's ban");
    let owner = store.refresh_token_owner(&before.refresh_token_hash).await.unwrap();
    assert!(owner.is_none(), "a refresh token outlived its user's ban");
    let behind = new_session(user.id);
    let made = grant(&**store, &user, Grant::Session(behind.clone()), at(99)).await;
    assert!(
        made.is_none() && !alive(&**store, behind.id).await,
        "a banned user got a session"
    );
    // Once the ban has run out, a session is made again.
    signed_in(&**store, &user, at(100)).await;
    let change = UserChange {
        ban: Some(Ban::NoEnd),
        ..UserChange::default()
    };
    // A ban with no end ends the sessions too, and is kept as one.
    let before = signed_in(&**store, &user, at(101)).await;
    let changed = store.update_user(user.id, change, MOST, at(3), entry()).await;
    let changed = changed.unwrap().user().unwrap();
    assert_eq!(changed.ban, Ban::NoEnd, "a ban with no end was not kept");
    assert!(!alive(&**store, before.id).await, "a session outlived its user's ban");
    // The last time there is, to the microsecond, is kept as any other.
    let last = Ban::Until(Timestamp::from_microsecond(Timestamp::MAX.as_microsecond()).unwrap());
    let change = UserChange {
        ban: Some(last),
        ..UserChange::default()
    };
    store.update_user(user.id, change, MOST, at(3), entry()).await.unwrap();
    let found = store.user_by_id(user.id).await.unwrap().unwrap();
    assert_eq!(found.ban, last, "a ban until the last time there is was not kept");
    let change = UserChange {
        ban: Some(Ban::None),
        ..UserChange::default()
    };
    let changed = store.update_user(user.id, change, MOST, at(3), entry()).await;
    let changed = changed.unwrap().user().unwrap();
    assert_eq!(changed.ban, Ban::None, "a ban was not lifted");

    // What is a user's goes with it.
    let session = signed_in(&**store, &user, at(4)).await;
    assert!(store.delete_user(user.id, entry()).await.unwrap());
    let again = store.delete_user(user.id, entry()).await.unwrap();
    assert!(!again, "a user was deleted twice");
    assert!(store.user_by_id(user.id).await.unwrap().is_none());
    assert!(!alive(&**store, session.id).await, "a session outlived its user");
    let owner = store.refresh_token_owner(&session.refresh_token_hash).await.unwrap();
    assert!(owner.is_none(), "a refresh token outlived its user");
    let change = UserChange::default();
    let changed = store.update_user(user.id, change, MOST, at(5), entry()).await;
    assert!(matches!(changed.unwrap(), Changed::NoUser));
}

/// A user's own metadata is held to a size, measured in the bytes of the whole once merged: at the limit it
/// is saved, and past it no part of the change is.
async fn metadata_held_to_its_size<S: Store + 'static>(store: &Arc<S>) {
    let object = |value: serde_json::Value| value.as_object().cloned();
    let metadata = |value| UserChange {
        user_metadata: object(value),
        ..UserChange::default()
    };
    let owner = unconfirmed(&**store).await;
    let update = |change, most| store.update_user(owner.id, change, most, at(1), entry());
    let too_large = |changed| matches!(changed, Ok(Changed::TooLarge));

    // `{"a":"ωω"}` is eight letters and signs and two letters of two bytes each: twelve bytes. No other
    // text of it is measured, such as PostgreSQL's, which has spaces.
    let saved = update(metadata(json!({"a": "ωω"})), 12).await.unwrap().user();
    assert_eq!(saved.map(|user| user.user_metadata), object(json!({"a": "ωω"})));
    forget_entries(&**store).await;
    assert!(too_large(update(metadata(json!({"a": "ωωx"})), 12).await));
    // What is kept counts, not only what is sent; and nothing beside it is done, nor written.
    let all = UserChange {
        app_metadata: object(json!({"plan": "paid"})),
        confirm: true,
        ban: Some(Ban::NoEnd),
        ..metadata(json!({"b": 1}))
    };
    assert!(too_large(update(all, 17).await), "{{\"a\":\"ωω\",\"b\":1}} is 18 bytes");
    let kept = store.user_by_id(owner.id).await.unwrap().unwrap();
    assert_eq!(Some(kept.user_metadata), object(json!({"a": "ωω"})));
    assert_eq!(
        (kept.app_metadata, kept.confirmed_at, kept.ban),
        (Json::new(), None, Ban::None)
    );
    wrote(&**store, 0, "a change past the limit").await;

    // A user past a limit since lowered: what does not touch its metadata is done, and its metadata is
    // saved again once what remains fits.
    let ban = UserChange {
        ban: Some(Ban::NoEnd),
        app_metadata: object(json!({"plan": "longer than the limit"})),
        ..UserChange::default()
    };
    assert!(
        update(ban, 7).await.unwrap().user().is_some(),
        "a ban was held to the limit"
    );
    assert!(too_large(update(metadata(json!({"b": 1})), 7).await));
    let saved = update(metadata(json!({"a": null, "b": 1})), 7).await.unwrap().user();
    assert_eq!(saved.map(|user| user.user_metadata), object(json!({"b": 1})));

    // Of changes at once that each fit by themselves and not together, one is saved.
    let changed = at_once(|task| {
        let (store, id) = (store.clone(), owner.id);
        let change = metadata(json!({"b": null, format!("k{task:02}"): 1}));
        async move { store.update_user(id, change, 9, at(2), entry()).await.unwrap().user() }
    })
    .await;
    let times = changed.iter().flatten().count();
    assert_eq!(times, 1, "a user with room for one key got {times} at once");
    let kept = store.user_by_id(owner.id).await.unwrap().unwrap();
    assert_eq!(kept.user_metadata.len(), 1);
}

async fn listing<S: Store + 'static>(store: &Arc<S>) {
    // Two made at once, one after them, and one whose address holds `_` as written.
    let mark = Uuid::new_v4().simple().to_string();
    let mut made = Vec::new();
    for (name, seconds) in [("a", 0), ("b", 0), ("c", 1), ("_d", 1)] {
        let new = new_user(&format!("list-{mark}-{name}@example.test"), true, false);
        made.push(store.create_user(new, at(seconds), entry()).await.unwrap().unwrap());
    }
    // Newest first, then by id, highest first.
    made.sort_by_key(|user| std::cmp::Reverse((user.created_at, user.id)));
    let ids = |users: &[User]| users.iter().map(|user| user.id).collect::<Vec<_>>();
    let (all, total) = store.list_users(&mark, None, 10).await.unwrap();
    assert_eq!((ids(&all), total), (ids(&made), 4), "the list is out of order");
    // A page starts after the last user of the one before, and the total is all of them still.
    let (first, total) = store.list_users(&mark, None, 3).await.unwrap();
    assert_eq!((ids(&first), total), (ids(&made[..3]), 4));
    let after = first.last().map(|last| UserAfter {
        created_at: last.created_at,
        id: last.id,
    });
    let (rest, total) = store.list_users(&mark, after, 3).await.unwrap();
    assert_eq!(
        (ids(&rest), total),
        (ids(&made[3..]), 4),
        "a page did not go on from the last"
    );
    // `_` and `%` are no wildcards.
    let (found, total) = store.list_users(&format!("{mark}-_"), None, 10).await.unwrap();
    assert_eq!((found.len(), total), (1, 1), "`_` was taken for a wildcard");
    let (found, total) = store.list_users(&format!("{mark}%"), None, 10).await.unwrap();
    assert_eq!((found.len(), total), (0, 0), "`%` was taken for a wildcard");
}

async fn email_claimed_once<S: Store + 'static>(store: &Arc<S>) {
    let minute = Duration::from_secs(60);
    let user = user(&**store).await;
    // Of the requests made at once, one has the address's interval.
    let claims = at_once(|_| {
        let store = store.clone();
        async move { store.claim_email(user.id, at(0), minute, &|| true).await.unwrap() }
    })
    .await;
    let claimed = claims.iter().filter(|claim| **claim == EmailClaim::Claimed).count();
    assert_eq!(claimed, 1, "an address's interval was claimed {claimed} times at once");
    assert!(claims.iter().all(|claim| *claim != EmailClaim::OverAllowance));
    let claim = |seconds, allowed: bool| {
        let store = store.clone();
        async move {
            let allowed = move || allowed;
            store.claim_email(user.id, at(seconds), minute, &allowed).await.unwrap()
        }
    };
    assert_eq!(claim(59, true).await, EmailClaim::TooSoon);
    // A request the allowance refuses leaves the interval as it was.
    assert_eq!(claim(60, false).await, EmailClaim::OverAllowance);
    assert_eq!(claim(60, true).await, EmailClaim::Claimed);
    let stamped = store.user_by_id(user.id).await.unwrap().unwrap().email_sent_at;
    assert_eq!(stamped, Some(at(60)));
}

async fn ways_in<S: Store + 'static>(store: &Arc<S>) {
    // A way in is one user's.
    let (one, other) = (user(&**store).await, user(&**store).await);
    let subject = hash().into_inner();
    let added = at_once(|task| {
        let (store, subject) = (store.clone(), subject.clone());
        let owner = if task % 2 == 0 { one.id } else { other.id };
        async move {
            let added = store.add_identity(owner, KIND, &subject, at(1), entry());
            added.await.unwrap()
        }
    })
    .await;
    assert_eq!(added.iter().flatten().count(), 1, "one way in was added twice");
    let owner = added.into_iter().flatten().next().unwrap().user_id;
    let found = store.user_by_identity(KIND, &subject).await.unwrap();
    assert_eq!(found.map(|found| found.id), Some(owner));
    // Oldest first.
    let kinds = |ways: Vec<crate::core::model::Identity>| ways.into_iter().map(|way| way.kind).collect::<Vec<_>>();
    let ways = store.identities(owner).await.unwrap();
    assert_eq!(kinds(ways.clone()), [EMAIL, KIND]);

    // Never the last: of a user's two ways in removed at once, one stays.
    let stranger = if owner == one.id { other.id } else { one.id };
    let removal = store.remove_identity(stranger, ways[0].id, entry()).await.unwrap();
    assert!(
        matches!(removal, Removal::NotFound),
        "another user's way in was removed"
    );
    let removed = at_once(|task| {
        let (store, id) = (store.clone(), ways[task % 2].id);
        async move { store.remove_identity(owner, id, entry()).await.unwrap() }
    })
    .await;
    let gone = removed.iter().filter(|removal| matches!(removal, Removal::Removed(..)));
    assert_eq!(gone.count(), 1, "a user's last way in was removed");
    assert!(removed.iter().any(|removal| matches!(removal, Removal::Last)));
    assert_eq!(store.identities(owner).await.unwrap().len(), 1);

    let nobody = Uuid::new_v4();
    let subject = hash().into_inner();
    let added = store.add_identity(nobody, KIND, &subject, at(2), entry()).await;
    assert!(added.unwrap().is_none(), "a way in was added to no user");
}

async fn linking<S: Store + 'static>(store: &Arc<S>) {
    let account = |subject: &str, email: Option<&str>| Link {
        kind: "provider".to_owned(),
        subject: subject.to_owned(),
        email: email.map(str::to_owned),
        sign_up: None,
    };
    // An account is one user's: of two users linking it at once, each by its own address, one has it.
    let (one, other) = (user(&**store).await, user(&**store).await);
    let subject = hash().into_inner();
    let linked = at_once(|task| {
        let user = if task % 2 == 0 { one.clone() } else { other.clone() };
        let (store, link) = (store.clone(), account(&subject, Some(&user.email)));
        async move {
            let session = new_session(user.id);
            let linked = store.link_identity(link, Grant::Session(session.clone()), at(1));
            (session.id, linked.await.unwrap())
        }
    })
    .await;
    let owners: Vec<Uuid> = linked
        .iter()
        .filter_map(|(_, linked)| linked.as_ref()?.added.as_ref())
        .map(|way| way.user_id)
        .collect();
    assert_eq!(owners.len(), 1, "one account was linked {} times at once", owners.len());
    // What was refused made nothing; the account's own user signs in by it from then on.
    for (session, linked) in &linked {
        let made = linked.as_ref().is_some_and(|linked| linked.user.id == owners[0]);
        assert_eq!(alive(&**store, *session).await, made, "a refused link made a session");
    }

    // Matched by an address that is no longer the user's: nothing.
    let user = user(&**store).await;
    let session = new_session(user.id);
    let link = account(&hash().into_inner(), Some(&address()));
    let linked = store.link_identity(link, Grant::Session(session.clone()), at(2)).await;
    assert!(linked.unwrap().is_none(), "an account was linked by another address");
    assert!(!alive(&**store, session.id).await);

    // An address never confirmed, confirmed by its owner's proof: what whoever made the user attached
    // goes, its sessions and its other ways in.
    let user = unconfirmed(&**store).await;
    let theirs = hash().into_inner();
    let added = store.add_identity(user.id, KIND, &theirs, at(3), entry()).await;
    added.unwrap();
    let before = new_session(user.id);
    let link = Link {
        kind: KIND.to_owned(),
        subject: theirs,
        email: None,
        sign_up: None,
    };
    let linked = store.link_identity(link, Grant::Session(before.clone()), at(3)).await;
    assert!(linked.unwrap().is_some_and(|linked| linked.added.is_none()));
    assert!(alive(&**store, before.id).await);
    let after = new_session(user.id);
    let link = account(&hash().into_inner(), Some(&user.email));
    let linked = store.link_identity(link, Grant::Session(after.clone()), at(4)).await;
    let linked = linked.unwrap().expect("an account linked by the address");
    assert_eq!(linked.user.confirmed_at, Some(at(4)));
    assert_eq!((linked.removed.len(), linked.sessions_ended), (1, Some(1)));
    assert!(linked.added.is_some());
    assert!(
        !alive(&**store, before.id).await,
        "a session outlived the address's confirmation"
    );
    assert!(alive(&**store, after.id).await);
    let ways = store.identities(user.id).await.unwrap();
    let kinds: Vec<&str> = ways.iter().map(|way| way.kind.as_str()).collect();
    assert_eq!(kinds, [EMAIL, "provider"]);
    signing_up(store).await;
}

/// A sign-up by an account at a provider: the user, its two ways in and what is granted, in one step.
async fn signing_up<S: Store + 'static>(store: &Arc<S>) {
    let signing_up = |subject: &str, email: &str| {
        let new = new_user(email, true, true);
        let link = Link {
            kind: "provider".to_owned(),
            subject: subject.to_owned(),
            email: Some(email.to_owned()),
            sign_up: Some(new.clone()),
        };
        (link, new_session(new.id))
    };
    // Of the sign-ups with one account at once, each with a user of its own to make, one makes it.
    let (subject, email) = (hash().into_inner(), address());
    let made = at_once(|_| {
        let (store, (link, session)) = (store.clone(), signing_up(&subject, &email));
        async move {
            let linked = store.link_identity(link, Grant::Session(session.clone()), at(5));
            (session, linked.await.unwrap())
        }
    })
    .await;
    let users: Vec<&Linked> = made.iter().filter_map(|(_, linked)| linked.as_ref()).collect();
    assert_eq!(users.len(), 1, "one account signed up {} times at once", users.len());
    let user = store.user_by_email(&email).await.unwrap().expect("the user made");
    assert!(users[0].signed_up && users[0].user.id == user.id && users[0].added.is_some());
    assert_eq!(user.confirmed_at, Some(at(5)), "a provider's address is confirmed");
    assert!(user.signed_up, "how a user was made was not kept");
    for (session, linked) in &made {
        assert_eq!(alive(&**store, session.id).await, linked.is_some());
        let found = store.user_by_id(session.user_id).await.unwrap();
        assert_eq!(found.is_some(), linked.is_some(), "a sign-up refused left a user");
    }
    let ways = store.identities(user.id).await.unwrap();
    let ways: Vec<(&str, &str)> = ways
        .iter()
        .map(|way| (way.kind.as_str(), way.subject.as_str()))
        .collect();
    assert_eq!(ways, [(EMAIL, email.as_str()), ("provider", subject.as_str())]);
    // The account signs the user in from then on, and makes no other.
    let owner = store.user_by_identity("provider", &subject).await.unwrap();
    assert_eq!(owner.map(|owner| owner.id), Some(user.id));
    let again = Link {
        kind: "provider".to_owned(),
        subject: subject.clone(),
        email: None,
        sign_up: None,
    };
    let linked = store
        .link_identity(again, Grant::Session(new_session(user.id)), at(6))
        .await;
    assert!(
        linked
            .unwrap()
            .is_some_and(|linked| !linked.signed_up && linked.added.is_none())
    );

    // An address a user has is never signed up again, nor an account that is a user's: nothing is made.
    for (subject, email) in [(hash().into_inner(), email), (subject, address())] {
        let (link, session) = signing_up(&subject, &email);
        let linked = store.link_identity(link, Grant::Session(session.clone()), at(7)).await;
        assert!(linked.unwrap().is_none(), "a second user was signed up");
        assert!(!alive(&**store, session.id).await);
        let left = store.user_by_id(session.user_id).await.unwrap();
        assert!(left.is_none(), "a sign-up refused left a user");
    }
}

async fn grants<S: Store + 'static>(store: &Arc<S>) {
    let store = &**store;
    let user = user(store).await;
    // A session: its steps as given, its first refresh token, and the user's last sign-in.
    let mut new = new_session(user.id);
    new.account_role = Some("role".to_owned());
    assert!(grant(store, &user, Grant::Session(new.clone()), at(1)).await.is_some());
    assert_eq!(steps_of(store, new.id).await, Some(new.steps.clone()));
    let owner = store
        .refresh_token_owner(&new.refresh_token_hash)
        .await
        .unwrap()
        .unwrap();
    assert_eq!((owner.session_id, owner.user.id), (new.id, user.id));
    assert_eq!(owner.account_role.as_deref(), Some("role"));
    assert_eq!(owner.user.last_sign_in_at, Some(at(1)));
    assert_eq!(owner.user.language, None);

    // The first session that says a language leaves it to the user, and no later one changes it.
    for (said, kept) in [
        (Some(Language::GREEK), Some(Language::GREEK)),
        (Some(Language::ENGLISH), Some(Language::GREEK)),
        (None, Some(Language::GREEK)),
    ] {
        let mut spoken = new_session(user.id);
        spoken.language = said;
        let made = grant(store, &user, Grant::Session(spoken), at(1)).await.unwrap();
        assert_eq!(made.user.language, kept, "after a session in {said:?}");
    }
    // Chosen, as it is written; forgotten, and said again by the next.
    for chosen in [Some("zh-Hant-TW".parse().unwrap()), None] {
        let change = UserChange {
            language: Some(chosen),
            ..UserChange::default()
        };
        let changed = store.update_user(user.id, change, MOST, at(1), entry()).await;
        assert_eq!(changed.unwrap().user().unwrap().language, chosen);
    }
    let mut spoken = new_session(user.id);
    spoken.language = Some(Language::ENGLISH);
    let made = grant(store, &user, Grant::Session(spoken), at(1)).await.unwrap();
    assert_eq!(made.user.language, Some(Language::ENGLISH));

    // A ticket, and no session.
    let ticket = NewTicket {
        token_hash: hash(),
        user_id: user.id,
        session_id: Some(new.id),
        step: step("first", 2),
        account_role: Some("role".to_owned()),
        entry: entry(),
    };
    assert!(
        grant(store, &user, Grant::Ticket(ticket.clone()), at(2))
            .await
            .is_some()
    );
    let kept = Ticket {
        user_id: user.id,
        session_id: Some(new.id),
        step: ticket.step,
        account_role: ticket.account_role,
        created_at: at(2),
    };
    assert_eq!(store.ticket(&ticket.token_hash).await.unwrap(), Some(kept));
    assert_eq!(store.ticket(&hash()).await.unwrap(), None);

    // Steps of a session that exists: newest first, each in place of its method's step before.
    let steps = |session_id, steps| Grant::Steps {
        user_id: user.id,
        session_id,
        steps,
        entry: entry(),
    };
    let (second, again) = (step("second", 3), step(KIND, 4));
    assert!(
        grant(store, &user, steps(new.id, vec![second.clone()]), at(3))
            .await
            .is_some()
    );
    let amr = steps_of(store, new.id).await;
    assert_eq!(amr, Some(vec![second.clone(), new.steps[0].clone()]));
    assert!(
        grant(store, &user, steps(new.id, vec![again.clone()]), at(4))
            .await
            .is_some()
    );
    assert_eq!(steps_of(store, new.id).await, Some(vec![again, second]));

    // A session that is gone, or another user's: nothing is made.
    let made = grant(store, &user, steps(Uuid::new_v4(), vec![step(KIND, 5)]), at(5)).await;
    assert!(made.is_none(), "steps were added to a session that is gone");
    let other = self::user(store).await;
    let theirs = signed_in(store, &other, at(5)).await;
    let made = grant(store, &user, steps(theirs.id, vec![step("second", 5)]), at(5)).await;
    assert!(made.is_none(), "steps were added to another user's session");
    assert_eq!(steps_of(store, theirs.id).await, Some(theirs.steps));
}

/// The reuse interval the checks of rotation renew with.
const INTERVAL: i64 = 10;
const REUSE: Duration = Duration::from_secs(INTERVAL.unsigned_abs());

/// A refresh token sent for another: what became of it, and the other.
async fn rotate<S: Store>(store: &S, token: &Secret<String>, seconds: i64) -> (Rotation, Secret<String>) {
    let (next, interval) = (hash(), REUSE);
    let rotation = store.rotate_refresh_token(token, &next, None, &NOWHERE, interval, NO_LIMIT, at(seconds), entry());
    (rotation.await.unwrap(), next)
}

async fn issued<S: Store>(store: &S, token: &Secret<String>, seconds: i64) -> Secret<String> {
    let (rotation, next) = rotate(store, token, seconds).await;
    assert!(
        matches!(rotation, Rotation::Issued),
        "a refresh token got {rotation:?} at {seconds}"
    );
    next
}

/// What a session keeps of where it is used from: made with it in the step that makes the session,
/// replaced by each renewal's, by nothing for nothing, and gone with the session.
async fn seen<S: Store + 'static>(store: &Arc<S>) {
    let store = &**store;
    let user = user(store).await;
    let from = |name: &str, address: &str| Seen {
        device_name: Some(name.to_owned()),
        address: Some(address.parse().unwrap()),
    };
    let seen_of = |id| async move { store.session(id).await.unwrap().map(|kept| kept.seen) };

    // Nothing asked to be kept, nothing kept.
    let plain = signed_in(store, &user, at(0)).await;
    assert_eq!(seen_of(plain.id).await, Some(Seen::default()));

    // An IPv6 address at its longest, whole.
    let home = from("Firefox on macOS", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff");
    let new = NewSession {
        seen: home.clone(),
        ..new_session(user.id)
    };
    assert!(grant(store, &user, Grant::Session(new.clone()), at(1)).await.is_some());
    assert_eq!(seen_of(new.id).await, Some(home.clone()));
    let listed = store.sessions(user.id).await.unwrap();
    let listed = listed.iter().find(|kept| kept.id == new.id).unwrap();
    assert_eq!(listed.seen, home, "the list and the session disagree");

    // A renewal's replaces both, and only its own session's.
    let (interval, away) = (REUSE, from("Safari on iOS", "198.51.100.9"));
    let (token, next) = (&new.refresh_token_hash, hash());
    let renewed = store.rotate_refresh_token(token, &next, None, &away, interval, NO_LIMIT, at(100), entry());
    assert!(matches!(renewed.await.unwrap(), Rotation::Issued));
    assert_eq!(seen_of(new.id).await, Some(away));
    assert_eq!(seen_of(plain.id).await, Some(Seen::default()));

    // Nothing in place of something: a host that keeps it no longer, or a renewal that says none.
    issued(store, &next, 200).await;
    assert_eq!(seen_of(new.id).await, Some(Seen::default()));

    // A name past what the column holds is refused by the store, whatever the core let through.
    let long = NewSession {
        seen: Seen {
            device_name: Some("x".repeat(65)),
            address: None,
        },
        ..new_session(user.id)
    };
    let link = Link {
        kind: KIND.to_owned(),
        subject: user.id.to_string(),
        email: Some(user.email.clone()),
        sign_up: None,
    };
    let refused = store.link_identity(link, Grant::Session(long.clone()), at(300)).await;
    assert!(refused.is_err(), "a name of 65 characters was kept");
    assert!(!alive(store, long.id).await);

    // It goes with the session.
    let ended = store.sign_out(user.id, new.id, SignOutScope::Local, entry()).await;
    assert_eq!(ended.unwrap(), 1);
    assert_eq!(seen_of(new.id).await, None);
}

async fn rotation<S: Store + 'static>(store: &Arc<S>) {
    let store = &**store;
    let user = user(store).await;
    assert!(matches!(rotate(store, &hash(), 0).await.0, Rotation::NotFound));

    // Used again within the interval of its first use (clients racing): a sibling, nothing revoked.
    let session = signed_in(store, &user, at(0)).await;
    let first = issued(store, &session.refresh_token_hash, 100).await;
    let sibling = issued(store, &session.refresh_token_hash, 100 + INTERVAL - 1).await;
    let owner = store.refresh_token_owner(&first).await.unwrap().unwrap();
    assert_eq!((owner.session_id, owner.user.id), (session.id, user.id));
    issued(store, &first, 120).await;
    issued(store, &sibling, 121).await;
    // With the swap, the session takes the role named.
    let (next, interval) = (hash(), REUSE);
    let role = Some("role");
    let named = store.rotate_refresh_token(&sibling, &next, role, &NOWHERE, interval, NO_LIMIT, at(122), entry());
    assert!(matches!(named.await.unwrap(), Rotation::Issued));
    let owner = store.refresh_token_owner(&next).await.unwrap().unwrap();
    assert_eq!(owner.account_role.as_deref(), Some("role"));

    // With no interval (RFC 9700 section 4.14.2) there is no race, even at the moment of the first use:
    // the token issued first gives way to the second, as after an answer lost, and is reuse when sent.
    let strict = signed_in(store, &user, at(0)).await;
    let mut given = Vec::new();
    for _ in 0..2 {
        let next = hash();
        let (token, none) = (&strict.refresh_token_hash, Duration::ZERO);
        let rotated = store.rotate_refresh_token(token, &next, None, &NOWHERE, none, NO_LIMIT, at(100), entry());
        assert!(matches!(rotated.await.unwrap(), Rotation::Issued));
        given.push(next);
    }
    let (reuse, _) = rotate(store, &given[0], 101).await;
    assert!(
        matches!(reuse, Rotation::AlreadyUsed),
        "with no interval, two tokens of one were both live: {reuse:?}"
    );

    // After the interval, none of its replacements used (the answer was lost): a new token, and the
    // one issued before gives way. That one sent later is reuse: it was revoked without being used.
    let session = signed_in(store, &user, at(0)).await;
    let lost = issued(store, &session.refresh_token_hash, 100).await;
    let kept = issued(store, &session.refresh_token_hash, 101 + INTERVAL).await;
    let current = issued(store, &kept, 200).await;
    assert!(alive(store, session.id).await);
    let (reuse, _) = rotate(store, &lost, 201).await;
    assert!(
        matches!(reuse, Rotation::AlreadyUsed),
        "a token that gave way was renewed: {reuse:?}"
    );
    assert!(!alive(store, session.id).await, "reuse did not end the session");
    assert!(store.refresh_token_owner(&current).await.unwrap().is_none());
    assert!(matches!(rotate(store, &current, 202).await.0, Rotation::NotFound));

    // After the interval, a replacement used: reuse, and the session ends with its refresh tokens.
    let session = signed_in(store, &user, at(0)).await;
    let second = issued(store, &session.refresh_token_hash, 100).await;
    let third = issued(store, &second, 101).await;
    let (reuse, _) = rotate(store, &session.refresh_token_hash, 101 + INTERVAL).await;
    assert!(
        matches!(reuse, Rotation::AlreadyUsed),
        "a used refresh token was renewed: {reuse:?}"
    );
    assert!(!alive(store, session.id).await, "reuse did not end the session");
    assert!(matches!(rotate(store, &third, 300).await.0, Rotation::NotFound));
}

async fn rotation_at_once<S: Store + 'static>(store: &Arc<S>) {
    let user = user(&**store).await;
    // Clients racing with one token: every one holds a live token after.
    let session = signed_in(&**store, &user, at(0)).await;
    let racers = at_once(|_| {
        let (store, token) = (store.clone(), session.refresh_token_hash.clone());
        async move { rotate(&*store, &token, 100).await }
    })
    .await;
    for (rotation, next) in &racers {
        assert!(matches!(rotation, Rotation::Issued), "a racing client got {rotation:?}");
        let owner = store.refresh_token_owner(next).await.unwrap();
        assert_eq!(owner.map(|owner| owner.session_id), Some(session.id));
    }
    for (seconds, (_, next)) in (200..).zip(&racers) {
        issued(&**store, next, seconds).await;
    }

    // A used token sent again by many at once: none is given a token, and the session ends.
    let session = signed_in(&**store, &user, at(0)).await;
    let second = issued(&**store, &session.refresh_token_hash, 100).await;
    let third = issued(&**store, &second, 101).await;
    let thieves = at_once(|_| {
        let (store, token) = (store.clone(), session.refresh_token_hash.clone());
        async move { rotate(&*store, &token, 500).await.0 }
    })
    .await;
    let renewed = thieves.iter().filter(|rotation| matches!(rotation, Rotation::Issued));
    assert_eq!(renewed.count(), 0, "a used refresh token was renewed");
    assert!(thieves.iter().any(|rotation| matches!(rotation, Rotation::AlreadyUsed)));
    assert!(!alive(&**store, session.id).await, "reuse did not end the session");
    assert!(matches!(rotate(&**store, &third, 501).await.0, Rotation::NotFound));
}

async fn outlived<S: Store + 'static>(store: &Arc<S>) {
    let store = &**store;
    let user = user(store).await;
    let interval = REUSE;
    let limits = |made: i64, used: i64| Outlived {
        made_before: at(made),
        used_before: at(used),
    };
    let rotate = |token: Secret<String>, limits, seconds| async move {
        let next = hash();
        let rotation =
            store.rotate_refresh_token(&token, &next, None, &NOWHERE, interval, limits, at(seconds), entry());
        (rotation.await.unwrap(), next)
    };

    // Made at the very limit, and renewed at it: good. It is kept with when it was made and renewed.
    let session = signed_in(store, &user, at(100)).await;
    let (rotation, second) = rotate(session.refresh_token_hash.clone(), limits(100, 100), 200).await;
    assert!(
        matches!(rotation, Rotation::Issued),
        "a session at its limit got {rotation:?}"
    );
    let kept = store.session(session.id).await.unwrap().unwrap();
    assert_eq!((kept.created_at, kept.refreshed_at), (at(100), Some(at(200))));
    // Last renewed before the limit: ended in the step, its tokens with it, and no token given.
    let (rotation, next) = rotate(second.clone(), limits(100, 201), 300).await;
    assert!(
        matches!(rotation, Rotation::Ended("session_unused")),
        "a session unused got {rotation:?}"
    );
    assert!(!alive(store, session.id).await, "a session past its limit was kept");
    assert!(store.refresh_token_owner(&next).await.unwrap().is_none());
    assert!(matches!(rotate(second, NO_LIMIT, 301).await.0, Rotation::NotFound));

    // Never renewed, it was last used when it was made.
    let session = signed_in(store, &user, at(100)).await;
    let (rotation, _) = rotate(session.refresh_token_hash, limits(0, 101), 300).await;
    assert!(matches!(rotation, Rotation::Ended("session_unused")), "{rotation:?}");

    // Made before the limit: ended however lately it was renewed.
    let session = signed_in(store, &user, at(100)).await;
    let second = issued(store, &session.refresh_token_hash, 200).await;
    let (rotation, _) = rotate(second.clone(), limits(101, 0), 300).await;
    assert!(matches!(rotation, Rotation::Ended("session_too_old")), "{rotation:?}");
    assert!(!alive(store, session.id).await);

    // Reuse is told as reuse, though the session is past its limit too.
    let session = signed_in(store, &user, at(100)).await;
    let second = issued(store, &session.refresh_token_hash, 200).await;
    issued(store, &second, 201).await;
    let (rotation, _) = rotate(session.refresh_token_hash, limits(101, 0), 300).await;
    assert!(matches!(rotation, Rotation::AlreadyUsed), "{rotation:?}");
    assert!(!alive(store, session.id).await);
}

async fn limit<S: Store + 'static>(store: &Arc<S>) {
    let user = user(&**store).await;
    let limited = |limit| NewSession {
        limit: Some(limit),
        ..new_session(user.id)
    };
    let mut before = Vec::new();
    for seconds in 1..=3 {
        before.push(signed_in(&**store, &user, at(seconds)).await);
    }
    // The oldest of them is renewed, and so used last.
    issued(&**store, &before[0].refresh_token_hash, 10).await;
    // A sign-in past the limit is made, and the sessions last used longest ago give way to it.
    let new = limited(2);
    let made = grant(&**store, &user, Grant::Session(new.clone()), at(20)).await;
    assert!(made.is_some(), "a sign-in past the limit was refused");
    let alive_of = |sessions: &[NewSession]| {
        let (store, ids) = (
            store.clone(),
            sessions.iter().map(|session| session.id).collect::<Vec<_>>(),
        );
        async move {
            let mut there = Vec::new();
            for id in ids {
                there.push(alive(&*store, id).await);
            }
            there
        }
    };
    assert!(alive(&**store, new.id).await, "the session just made gave way");
    assert_eq!(alive_of(&before).await, [true, false, false]);
    let owner = store.refresh_token_owner(&before[1].refresh_token_hash).await.unwrap();
    assert!(owner.is_none(), "a refresh token outlived its session");

    // Sign-ins at once never pass the limit together, and none is refused.
    let made = at_once(|_| {
        let (store, user, new) = (store.clone(), user.clone(), limited(2));
        async move {
            let made = grant(&*store, &user, Grant::Session(new.clone()), at(30)).await;
            assert!(made.is_some(), "a sign-in past the limit was refused");
            new
        }
    })
    .await;
    let left = alive_of(&made).await.into_iter().filter(|alive| *alive).count();
    assert_eq!(left, 2, "sign-ins at once left {left} sessions past a limit of 2");
    assert_eq!(alive_of(&[new, before[0].clone()]).await, [false, false]);

    // Another user's sessions are never counted, nor ended.
    let other = self::user(&**store).await;
    let theirs = signed_in(&**store, &other, at(0)).await;
    let one = limited(1);
    assert!(
        grant(&**store, &user, Grant::Session(one.clone()), at(40))
            .await
            .is_some()
    );
    assert_eq!(alive_of(&made).await.into_iter().filter(|alive| *alive).count(), 0);
    assert!(alive(&**store, one.id).await && alive(&**store, theirs.id).await);
}

async fn ended<S: Store + 'static>(store: &Arc<S>) {
    // The sessions of the check's own that are claimed, whoever else's are: other checks end sessions
    // beside it, and nothing else claims.
    let claimed = |seconds: i64, before: i64, of: Vec<Uuid>| {
        let store = store.clone();
        async move {
            let all = store.claim_ended(at(seconds), at(before), u32::MAX).await.unwrap();
            let mut own: Vec<_> = all.into_iter().filter(|ended| of.contains(&ended.session_id)).collect();
            own.sort_by_key(|ended| of.iter().position(|id| *id == ended.session_id));
            own.into_iter()
                .map(|ended| (ended.session_id, ended.user_id, ended.tries))
                .collect::<Vec<_>>()
        }
    };
    let store = &**store;
    let (user, gone) = (user(store).await, user(store).await);
    // However a session ends, it is one to tell of: signed out, reused, past a limit of its age at a
    // renewal or at a run, or gone with its user.
    let mut sessions = Vec::new();
    for _ in 0..7 {
        sessions.push(signed_in(store, &user, long_ago(-100)).await);
    }
    let last = signed_in(store, &gone, at(0)).await;
    let ids: Vec<Uuid> = sessions.iter().chain([&last]).map(|session| session.id).collect();
    assert!(
        claimed(0, 0, ids.clone()).await.is_empty(),
        "a live session was told of as ended"
    );
    let scope = SignOutScope::Local;
    assert_eq!(store.sign_out(user.id, ids[0], scope, entry()).await.unwrap(), 1);
    let second = issued(store, &sessions[1].refresh_token_hash, 100).await;
    issued(store, &second, 101).await;
    let (reuse, _) = rotate(store, &sessions[1].refresh_token_hash, 200).await;
    assert!(matches!(reuse, Rotation::AlreadyUsed));
    let old = Outlived {
        made_before: long_ago(-99),
        used_before: Timestamp::UNIX_EPOCH,
    };
    let interval = REUSE;
    let (token, next) = (&sessions[2].refresh_token_hash, hash());
    let aged = store.rotate_refresh_token(token, &next, None, &NOWHERE, interval, old, at(0), entry());
    assert!(matches!(aged.await.unwrap(), Rotation::Ended(_)));
    // The rest, at a run: whatever was made that long ago is the check's own.
    assert_eq!(store.delete_expired(Expired::Sessions(old), 10).await.unwrap(), 4);
    assert!(store.delete_user(gone.id, entry()).await.unwrap());
    let told = claimed(1000, 1000, ids.clone()).await;
    let owners: Vec<Uuid> = ids
        .iter()
        .map(|id| if *id == last.id { gone.id } else { user.id })
        .collect();
    let all: Vec<_> = ids.iter().zip(&owners).map(|(id, owner)| (*id, *owner, 1)).collect();
    assert_eq!(told, all, "a session that ended was not told of, or not as its user's");

    // Claimed, it is not claimed again until the claim is old, and then counted again; forgotten,
    // never.
    assert!(
        claimed(1001, 1000, ids.clone()).await.is_empty(),
        "an ended session was claimed twice"
    );
    store.forget_ended(&ids[1..]).await.unwrap();
    assert_eq!(claimed(1060, 1001, ids.clone()).await, [(ids[0], user.id, 2)]);
    store.forget_ended(&ids[..1]).await.unwrap();
    assert!(
        claimed(2000, 2000, ids).await.is_empty(),
        "a forgotten session was told of"
    );

    // Of the servers claiming at once, one has each.
    let user = self::user(store).await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(signed_in(store, &user, at(0)).await.id);
    }
    let signed_out = store.sign_out(user.id, Uuid::nil(), SignOutScope::Global, entry());
    assert_eq!(signed_out.await.unwrap(), 3);
    let claims = at_once(|_| claimed(3000, 3000, ids.clone())).await;
    let times = claims.iter().flatten().count();
    assert_eq!(times, 3, "three ended sessions were claimed {times} times at once");
    store.forget_ended(&ids).await.unwrap();
}

async fn sign_out<S: Store + 'static>(store: &Arc<S>) {
    let store = &**store;
    let (user, other) = (user(store).await, user(store).await);
    let theirs = signed_in(store, &other, at(0)).await;
    let mut sessions = Vec::new();
    for _ in 0..3 {
        sessions.push(signed_in(store, &user, at(0)).await);
    }
    let ended = |session_id, scope| store.sign_out(user.id, session_id, scope, entry());
    // All but the one named, then the one named, and never another user's.
    assert_eq!(ended(sessions[0].id, SignOutScope::Others).await.unwrap(), 2);
    assert!(alive(store, sessions[0].id).await);
    for gone in &sessions[1..] {
        assert!(!alive(store, gone.id).await);
        let owner = store.refresh_token_owner(&gone.refresh_token_hash).await.unwrap();
        assert!(owner.is_none(), "a refresh token outlived its session");
    }
    // A user's sessions, the newest made first, and never another user's.
    let fourth = signed_in(store, &user, at(1)).await;
    let listed = store.sessions(user.id).await.unwrap();
    let ids: Vec<Uuid> = listed.iter().map(|kept| kept.id).collect();
    assert_eq!(ids, [fourth.id, sessions[0].id]);
    assert_eq!((listed[0].created_at, listed[0].refreshed_at), (at(1), None));
    assert_eq!(listed[0].steps, fourth.steps);
    assert_eq!(ended(fourth.id, SignOutScope::Local).await.unwrap(), 1);
    assert_eq!(ended(theirs.id, SignOutScope::Local).await.unwrap(), 0);
    assert_eq!(ended(sessions[0].id, SignOutScope::Local).await.unwrap(), 1);
    assert_eq!(ended(sessions[0].id, SignOutScope::Local).await.unwrap(), 0);
    for _ in 0..2 {
        signed_in(store, &user, at(1)).await;
    }
    // Who has a session made by a time: each user once, and never one whose sessions are all later
    // or ended.
    let late = self::user(store).await;
    signed_in(store, &late, at(2)).await;
    let listed = store.signed_in_users(at(1), u32::MAX).await.unwrap();
    let times = |id| listed.iter().filter(|listed| **listed == id).count();
    assert_eq!((times(user.id), times(other.id), times(late.id)), (1, 1, 0));
    assert_eq!(store.signed_in_users(at(1), 1).await.unwrap().len(), 1);
    assert_eq!(ended(Uuid::new_v4(), SignOutScope::Global).await.unwrap(), 2);
    assert!(alive(store, theirs.id).await, "a sign-out ended another user's session");
    assert!(!store.signed_in_users(at(1), u32::MAX).await.unwrap().contains(&user.id));
}

/// The audit entries of what is done to users and their ways in: each written by the step that does it.
async fn entries_of_users<S: Store>(store: &S) {
    forget_entries(store).await;
    let new = new_user(&address(), true, false);
    let made = store.create_user(new.clone(), at(0), entry()).await;
    let user = made.unwrap().expect("a user made");
    wrote(store, 1, "a user made").await;
    let taken = NewUser {
        id: Uuid::new_v4(),
        ..new
    };
    assert!(store.create_user(taken, at(0), entry()).await.unwrap().is_none());
    wrote(store, 0, "no user made").await;

    let change = || UserChange {
        confirm: true,
        ..UserChange::default()
    };
    let changed = store.update_user(user.id, change(), MOST, at(1), entry()).await;
    assert!(changed.unwrap().user().is_some());
    wrote(store, 1, "a user changed").await;
    let nobody = store.update_user(Uuid::new_v4(), change(), MOST, at(1), entry()).await;
    assert!(matches!(nobody.unwrap(), Changed::NoUser));
    wrote(store, 0, "no user changed").await;

    let subject = hash().into_inner();
    let add = || store.add_identity(user.id, KIND, &subject, at(1), entry());
    let way = add().await.unwrap().expect("a way in added");
    wrote(store, 1, "a way in added").await;
    assert!(add().await.unwrap().is_none());
    wrote(store, 0, "a way in that was a user's already").await;
    let remove = |id| store.remove_identity(user.id, id, entry());
    assert!(matches!(remove(way.id).await.unwrap(), Removal::Removed(..)));
    wrote(store, 1, "a way in removed").await;
    assert!(matches!(remove(way.id).await.unwrap(), Removal::NotFound));
    let last = store.identities(user.id).await.unwrap()[0].id;
    assert!(matches!(remove(last).await.unwrap(), Removal::Last));
    wrote(store, 0, "no way in removed").await;

    // Linking says what it granted, and each thing it did before it.
    signed_in(store, &user, at(2)).await;
    wrote(store, 2, "a sign-in that added its account").await;
    signed_in(store, &user, at(3)).await;
    wrote(store, 1, "a sign-in").await;
    let link = |subject: String, email: &str, sign_up| Link {
        kind: "provider".to_owned(),
        subject,
        email: Some(email.to_owned()),
        sign_up,
    };
    let refused = link(hash().into_inner(), &address(), None);
    let linked = store.link_identity(refused, Grant::Session(new_session(user.id)), at(4));
    assert!(linked.await.unwrap().is_none());
    wrote(store, 0, "an account linked to nobody").await;
    let new = new_user(&address(), true, true);
    let session = new_session(new.id);
    let sign_up = link(hash().into_inner(), &new.email.clone(), Some(new));
    let linked = store.link_identity(sign_up, Grant::Session(session), at(5));
    assert!(linked.await.unwrap().is_some_and(|linked| linked.signed_up));
    wrote(store, 2, "a sign-up and its sign-in").await;
    let theirs = unconfirmed(store).await;
    let subject = hash().into_inner();
    let added = store.add_identity(theirs.id, KIND, &subject, at(6), entry());
    assert!(added.await.unwrap().is_some());
    forget_entries(store).await;
    let confirming = link(hash().into_inner(), &theirs.email, None);
    let linked = store.link_identity(confirming, Grant::Session(new_session(theirs.id)), at(7));
    assert!(linked.await.unwrap().is_some_and(|linked| linked.removed.len() == 1));
    wrote(store, 3, "a sign-in that added its account and removed another way in").await;

    assert!(store.delete_user(user.id, entry()).await.unwrap());
    wrote(store, 1, "a user deleted").await;
    assert!(!store.delete_user(user.id, entry()).await.unwrap());
    wrote(store, 0, "no user deleted").await;
}

/// The audit entries of what is done to sessions: each written by the step that does it.
async fn entries_of_sessions<S: Store>(store: &S) {
    let user = user(store).await;
    signed_in(store, &user, at(0)).await;
    signed_in(store, &user, at(1)).await;
    forget_entries(store).await;
    // A session that gives way is ended by no request of its own, and is said beside the sign-in.
    let new = NewSession {
        limit: Some(1),
        ..new_session(user.id)
    };
    assert!(grant(store, &user, Grant::Session(new.clone()), at(2)).await.is_some());
    wrote(store, 3, "a sign-in that two sessions gave way to").await;
    let gone = Grant::Steps {
        user_id: user.id,
        session_id: Uuid::new_v4(),
        steps: vec![step(KIND, 3)],
        entry: entry(),
    };
    assert!(grant(store, &user, gone, at(3)).await.is_none());
    wrote(store, 0, "no step added").await;

    assert!(matches!(rotate(store, &hash(), 100).await.0, Rotation::NotFound));
    wrote(store, 0, "no session renewed").await;
    let second = issued(store, &new.refresh_token_hash, 100).await;
    wrote(store, 1, "a session renewed").await;
    issued(store, &second, 101).await;
    forget_entries(store).await;
    let (reuse, _) = rotate(store, &new.refresh_token_hash, 200).await;
    assert!(matches!(reuse, Rotation::AlreadyUsed));
    wrote(store, 1, "a session ended by reuse").await;
    let old = signed_in(store, &user, at(0)).await;
    forget_entries(store).await;
    let limits = Outlived {
        made_before: at(1),
        used_before: at(1),
    };
    let (token, next, interval) = (&old.refresh_token_hash, hash(), REUSE);
    let aged = store.rotate_refresh_token(token, &next, None, &NOWHERE, interval, limits, at(300), entry());
    assert!(matches!(aged.await.unwrap(), Rotation::Ended(_)));
    wrote(store, 1, "a session ended by its age").await;

    let session = signed_in(store, &user, at(0)).await;
    signed_in(store, &user, at(0)).await;
    forget_entries(store).await;
    let end = |scope| store.sign_out(user.id, session.id, scope, entry());
    assert_eq!(end(SignOutScope::Local).await.unwrap(), 1);
    wrote(store, 1, "a session ended").await;
    assert_eq!(end(SignOutScope::Local).await.unwrap(), 0);
    wrote(store, 0, "no session ended").await;
    // All of a user's are ended whether or not there are any, and it is said how many.
    for sessions in [1, 0] {
        assert_eq!(end(SignOutScope::Global).await.unwrap(), sessions);
        wrote(store, 1, "a user signed out").await;
    }
}

async fn expiry<S: Store + 'static>(store: &Arc<S>) {
    let store = &**store;
    let user = user(store).await;
    let deleted = |expired, limit| async move { store.delete_expired(expired, limit).await.unwrap() };
    let revoked = |seconds| Expired::RevokedRefreshTokens {
        revoked_before: long_ago(seconds),
    };
    let renew = |token: Secret<String>, seconds| async move {
        let (next, interval) = (hash(), REUSE);
        let now = long_ago(seconds);
        let rotation = store.rotate_refresh_token(&token, &next, None, &NOWHERE, interval, NO_LIMIT, now, entry());
        assert!(matches!(rotation.await.unwrap(), Rotation::Issued));
        next
    };

    // A revoked refresh token, once its time is past; never a session's current one, however old.
    let session = signed_in(store, &user, long_ago(0)).await;
    let current = renew(session.refresh_token_hash.clone(), 10).await;
    assert_eq!(
        deleted(revoked(10), 10).await,
        0,
        "a refresh token was deleted before its time"
    );
    assert_eq!(deleted(revoked(11), 10).await, 1);
    let owner = |token: Secret<String>| async move { store.refresh_token_owner(&token).await.unwrap() };
    assert!(owner(session.refresh_token_hash).await.is_none());
    assert!(
        owner(current).await.is_some(),
        "a session's current refresh token was deleted"
    );
    assert_eq!(deleted(Expired::SessionsWithoutRefreshToken, 10).await, 0);
    assert!(
        alive(store, session.id).await,
        "a session with a refresh token was deleted"
    );

    // A session past a limit of its age, by when it was made or last used, with its tokens; never
    // one within both.
    let aged = |made, used| {
        Expired::Sessions(Outlived {
            made_before: long_ago(made),
            used_before: long_ago(used),
        })
    };
    assert_eq!(
        deleted(aged(0, 10), 10).await,
        0,
        "a session was deleted before its time"
    );
    assert_eq!(deleted(aged(0, 11), 10).await, 1);
    assert!(!alive(store, session.id).await, "a session unused was kept");
    let session = signed_in(store, &user, long_ago(-5)).await;
    renew(session.refresh_token_hash.clone(), 10).await;
    assert_eq!(deleted(aged(-5, 0), 10).await, 0);
    assert_eq!(deleted(aged(-4, 0), 10).await, 1);
    assert!(!alive(store, session.id).await, "a session too old was kept");
    assert!(owner(session.refresh_token_hash).await.is_none());
    let never_renewed = signed_in(store, &user, long_ago(5)).await;
    assert_eq!(deleted(aged(0, 5), 10).await, 0);
    assert_eq!(deleted(aged(0, 6), 10).await, 1);
    assert!(!alive(store, never_renewed.id).await);

    // A batch at a time: fewer than the limit means none are left.
    for _ in 0..3 {
        let session = signed_in(store, &user, long_ago(0)).await;
        renew(session.refresh_token_hash, 20).await;
    }
    assert_eq!(deleted(revoked(21), 2).await, 2);
    assert_eq!(deleted(revoked(21), 2).await, 1);

    let written = |seconds| Expired::AuditEntries {
        written_before: long_ago(seconds),
    };
    for _ in 0..2 {
        let entry = AuditEntry {
            at: long_ago(30),
            ..entry()
        };
        store.record_audit(entry).await.unwrap();
    }
    assert_eq!(
        deleted(written(30), 10).await,
        0,
        "an audit entry was deleted before its time"
    );
    assert_eq!(deleted(written(31), 10).await, 2);

    let tickets = |seconds| Expired::Tickets {
        made_before: long_ago(seconds),
    };
    let ticket = NewTicket {
        token_hash: hash(),
        user_id: user.id,
        session_id: None,
        step: step("first", 0),
        account_role: None,
        entry: entry(),
    };
    assert!(
        grant(store, &user, Grant::Ticket(ticket.clone()), long_ago(40))
            .await
            .is_some()
    );
    assert_eq!(
        deleted(tickets(40), 10).await,
        0,
        "a ticket was deleted before its time"
    );
    assert!(store.ticket(&ticket.token_hash).await.unwrap().is_some());
    assert_eq!(deleted(tickets(41), 10).await, 1);
    assert!(store.ticket(&ticket.token_hash).await.unwrap().is_none());

    // A user who signed up and never confirmed, by its last e-mail: not one confirmed, nor an admin's.
    let signed_up = |seconds| Expired::UnconfirmedSignUps {
        emailed_before: long_ago(seconds),
    };
    let never = made(store, false, true, long_ago(50)).await;
    let emailed = made(store, false, true, long_ago(50)).await;
    let claim = store.claim_email(emailed.id, long_ago(60), Duration::from_secs(60), &|| true);
    assert_eq!(claim.await.unwrap(), EmailClaim::Claimed);
    let confirmed = made(store, true, true, long_ago(50)).await;
    let admins = made(store, false, false, long_ago(50)).await;
    let there = |id| async move { store.user_by_id(id).await.unwrap().is_some() };
    assert_eq!(
        deleted(signed_up(50), 10).await,
        0,
        "a sign-up was deleted before its time"
    );
    assert_eq!(deleted(signed_up(51), 10).await, 1);
    assert!(!there(never.id).await && there(emailed.id).await);
    assert_eq!(deleted(signed_up(61), 10).await, 1);
    assert!(!there(emailed.id).await);
    assert!(there(confirmed.id).await, "a confirmed user was deleted");
    assert!(there(admins.id).await, "an admin's user was deleted");
}
