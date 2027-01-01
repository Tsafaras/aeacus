//! Passkeys' part of the suite every store must pass ([`crate::store::testing`]): a challenge used
//! once, a credential one user's, a counter that only goes up.

// A suite of tests: it fails as a test does.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use uuid::Uuid;

use super::{NewPasskey, PasskeyStore, Record, Use};
use crate::core::model::User;
use crate::store::testing::{
    alive, at, at_once, entry, forget_entries, hash, long_ago, new_session, step, user, wrote,
};
use crate::store::{Grant, Removal, Store};

/// The record of a passkey that may be backed up, and is not yet.
fn record(sign_count: u32) -> Record {
    Record {
        public_key: vec![0xa0, sign_count as u8],
        sign_count,
        backup_eligible: true,
        backup_state: false,
    }
}

/// A passkey added to a user, its counter at `sign_count`: its credential's id.
async fn passkey<S: PasskeyStore>(store: &S, user: &User, sign_count: u32) -> String {
    let new = NewPasskey {
        credential_id: hash().into_inner(),
        record: record(sign_count),
        name: "a key".to_owned(),
    };
    let added = store.add_passkey(user.id, &new, at(0), entry()).await.unwrap();
    assert!(added.is_some(), "a passkey was not added");
    new.credential_id
}

/// A sign-in's challenge, kept.
async fn challenge<S: PasskeyStore>(store: &S) -> Uuid {
    let id = Uuid::new_v4();
    store.save_challenge(id, None, id.as_bytes(), at(0)).await.unwrap();
    id
}

/// A sign-in's answer, to use up: its challenge, and this counter, the passkey backed up by now.
fn answer(user: &User, challenge_id: Uuid, credential_id: &str, sign_count: u32) -> Use {
    Use {
        challenge_id,
        user_id: user.id,
        credential_id: credential_id.to_owned(),
        sign_count,
        backup_state: true,
    }
}

/// Uses an answer up for a session: whether it was good.
async fn redeemed<S: PasskeyStore>(store: &S, used: Use) -> bool {
    let session = Grant::Session(new_session(used.user_id));
    store.redeem(used, session, at(1)).await.unwrap().is_some()
}

/// Passkeys' part of the suite.
pub async fn suite<S: Store + PasskeyStore + 'static>(store: Arc<S>) {
    used_once(&store).await;
    counted_once(&store).await;
    challenge_taken_once(&store).await;
    one_users(&store).await;
    entries(&*store).await;
    expiry(&*store).await;
}

async fn used_once<S: Store + PasskeyStore + 'static>(store: &Arc<S>) {
    // Of the answers to one challenge that come at once, one gets the session.
    let user = user(&**store).await;
    let credential = passkey(&**store, &user, 5).await;
    let asked = challenge(&**store).await;
    let kept = store.challenge(asked).await.unwrap().expect("a challenge kept");
    assert_eq!((&kept.challenge[..], kept.created_at), (&asked.as_bytes()[..], at(0)));
    let uses = at_once(|_| {
        let (store, used, new) = (
            store.clone(),
            answer(&user, asked, &credential, 6),
            new_session(user.id),
        );
        async move {
            let made = store.redeem(used, Grant::Session(new.clone()), at(1)).await.unwrap();
            (new.id, made.is_some())
        }
    })
    .await;
    let used = uses.iter().filter(|(_, used)| *used).count();
    assert_eq!(used, 1, "a challenge was used {used} times at once");
    for (session, used) in uses {
        assert_eq!(alive(&**store, session).await, used, "a session without its challenge");
    }
    assert!(store.challenge(asked).await.unwrap().is_none());
    // The record is as the answer left it: its counter, and that it is backed up.
    let found = store.passkey(&credential).await.unwrap().expect("the passkey");
    let left = Record {
        sign_count: 6,
        backup_state: true,
        ..record(5)
    };
    assert_eq!((found.user.id, found.record), (user.id, left));

    // What makes nothing uses nothing up: a counter not past the one kept (WebAuthn section 6.1.1),
    // another user's passkey, a session that has ended.
    let asked = challenge(&**store).await;
    let stranger = self::user(&**store).await;
    for used in [
        answer(&user, asked, &credential, 6),
        answer(&stranger, asked, &credential, 7),
    ] {
        assert!(
            !redeemed(&**store, used).await,
            "a passkey's answer was taken that should not be"
        );
    }
    let steps = Grant::Steps {
        user_id: user.id,
        session_id: Uuid::new_v4(),
        steps: vec![step("passkeys", 1)],
        entry: entry(),
    };
    let used = answer(&user, asked, &credential, 7);
    assert!(store.redeem(used.clone(), steps, at(1)).await.unwrap().is_none());
    assert!(
        store.challenge(asked).await.unwrap().is_some(),
        "a challenge that made nothing was used up"
    );
    assert!(redeemed(&**store, used).await);
    // A counter that stays at zero is no counter: every answer is taken.
    let uncounted = passkey(&**store, &user, 0).await;
    for _ in 0..2 {
        let asked = challenge(&**store).await;
        assert!(redeemed(&**store, answer(&user, asked, &uncounted, 0)).await);
    }
}

async fn counted_once<S: Store + PasskeyStore + 'static>(store: &Arc<S>) {
    // Two answers with one counter, each to a challenge of its own, at once: the counter moves once.
    let user = user(&**store).await;
    let credential = passkey(&**store, &user, 5).await;
    let mut asked = Vec::new();
    for _ in 0..crate::store::testing::TASKS {
        asked.push(challenge(&**store).await);
    }
    let uses = at_once(|task| {
        let (store, used) = (store.clone(), answer(&user, asked[task], &credential, 6));
        async move { redeemed(&*store, used).await }
    })
    .await;
    let used = uses.iter().filter(|used| **used).count();
    assert_eq!(used, 1, "one counter was taken {used} times at once");
}

async fn challenge_taken_once<S: Store + PasskeyStore + 'static>(store: &Arc<S>) {
    // A registration's challenge is its user's, and read once.
    let (user, stranger) = (user(&**store).await, user(&**store).await);
    let id = Uuid::new_v4();
    let saved = store.save_challenge(id, Some(user.id), id.as_bytes(), at(0));
    saved.await.unwrap();
    assert!(
        store.challenge(id).await.unwrap().is_none(),
        "a registration's challenge signed in"
    );
    assert!(store.take_challenge(id, stranger.id).await.unwrap().is_none());
    let taken = at_once(|_| {
        let store = store.clone();
        async move { store.take_challenge(id, user.id).await.unwrap() }
    })
    .await;
    let times = taken.iter().flatten().count();
    assert_eq!(times, 1, "a challenge was taken {times} times at once");
    let taken = taken.into_iter().flatten().next().unwrap();
    assert_eq!((&taken.challenge[..], taken.created_at), (&id.as_bytes()[..], at(0)));
    // A sign-in's is nobody's to take.
    let asked = challenge(&**store).await;
    assert!(store.take_challenge(asked, user.id).await.unwrap().is_none());
}

async fn one_users<S: Store + PasskeyStore + 'static>(store: &Arc<S>) {
    // A credential is one user's (WebAuthn section 7.1 step 26).
    let (one, other) = (user(&**store).await, user(&**store).await);
    let new = NewPasskey {
        credential_id: hash().into_inner(),
        record: record(0),
        name: "first".to_owned(),
    };
    let added = at_once(|task| {
        let (store, new) = (store.clone(), new.clone());
        let owner = if task % 2 == 0 { one.id } else { other.id };
        async move { store.add_passkey(owner, &new, at(1), entry()).await.unwrap() }
    })
    .await;
    assert_eq!(added.iter().flatten().count(), 1, "one credential was added twice");
    let way = added.into_iter().flatten().next().unwrap();
    let (owner, stranger) = if way.user_id == one.id {
        (one.id, other.id)
    } else {
        (other.id, one.id)
    };
    assert_eq!(
        (way.kind.as_str(), way.subject.as_str()),
        (crate::methods::passkeys::NAME, new.credential_id.as_str())
    );
    let found = store.passkey(&new.credential_id).await.unwrap();
    assert_eq!(found.map(|found| found.user.id), Some(owner));
    let nobody = store.add_passkey(Uuid::new_v4(), &new, at(1), entry()).await;
    assert!(nobody.unwrap().is_none());

    // Shown to its user, and named by its user only.
    let listed = store.passkeys(owner).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        (listed[0].id, listed[0].name.as_str(), listed[0].created_at),
        (way.id, "first", at(1))
    );
    assert_eq!(listed[0].credential_id, new.credential_id);
    assert!(store.passkeys(stranger).await.unwrap().is_empty());
    let rename = |user, name| store.rename_passkey(user, way.id, name, entry());
    assert!(!rename(stranger, "theirs").await.unwrap(), "a stranger named a passkey");
    assert!(rename(owner, "second").await.unwrap());
    assert_eq!(store.passkeys(owner).await.unwrap()[0].name, "second");

    // The passkey goes with its way in.
    let removed = store.remove_identity(owner, way.id, entry()).await.unwrap();
    assert!(matches!(removed, Removal::Removed(..)));
    assert!(
        store.passkey(&new.credential_id).await.unwrap().is_none(),
        "a passkey outlived its way in"
    );
}

/// A passkey added, named and used each writes its audit entry in the step that does it, and a step that
/// did nothing writes none.
async fn entries<S: Store + PasskeyStore>(store: &S) {
    let user = user(store).await;
    forget_entries(store).await;
    let new = NewPasskey {
        credential_id: hash().into_inner(),
        record: record(5),
        name: "first".to_owned(),
    };
    let add = || store.add_passkey(user.id, &new, at(0), entry());
    let way = add().await.unwrap().expect("a passkey added");
    wrote(store, 1, "a passkey added").await;
    assert!(add().await.unwrap().is_none());
    wrote(store, 0, "no passkey added").await;
    for (id, entries) in [(way.id, 1), (Uuid::new_v4(), 0)] {
        let named = store.rename_passkey(user.id, id, "second", entry()).await.unwrap();
        assert_eq!(named, entries == 1);
        wrote(store, entries, "a passkey named").await;
    }
    let asked = challenge(store).await;
    for entries in [1, 0] {
        let used = answer(&user, asked, &new.credential_id, 6);
        assert_eq!(redeemed(store, used).await, entries == 1);
        wrote(store, entries, "a passkey used").await;
    }
}

async fn expiry<S: Store + PasskeyStore>(store: &S) {
    let user = user(store).await;
    let (sign_in, registration) = (Uuid::new_v4(), Uuid::new_v4());
    store.save_challenge(sign_in, None, &[7], long_ago(0)).await.unwrap();
    let saved = store.save_challenge(registration, Some(user.id), &[7], long_ago(0));
    saved.await.unwrap();
    let deleted = |made| async move { store.delete_expired_challenges(long_ago(made), 1).await.unwrap() };
    assert_eq!(deleted(0).await, 0, "a challenge was deleted before its time");
    // A batch at a time.
    assert_eq!(deleted(1).await, 1);
    assert_eq!(deleted(1).await, 1);
    assert!(store.challenge(sign_in).await.unwrap().is_none());
    assert!(store.take_challenge(registration, user.id).await.unwrap().is_none());
}
