//! Clients' part of the suite every store must pass ([`crate::store::testing`]): a client its user's,
//! no more of them than the most;
//! revoked once; an assertion used once, by one of the requests that come with it at once; a client
//! revoked, run out or gone, or of a banned user, used by none; its last use stamped to the hour; what has run out deleted at
//! its time, not before.

// A suite of tests: it fails as a test does.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::json;
use uuid::Uuid;

use super::{Added, Assertion, Client, ClientStore, Credential, NewClient};
use crate::core::model::{Ban, User};
use crate::store::testing::{at, at_once, entry, forget_entries, hash, long_ago, user, wrote};
use crate::store::{Store, UserChange};

/// More clients than a test's user has.
const MOST: u32 = 20;

/// A client to add: a key's, or an issuer's, running out at `expires_at` if given.
fn new_client(keyed: bool, expires_at: Option<DateTime<Utc>>) -> NewClient {
    let credential = if keyed {
        Credential::Key(json!({"kty": "EC", "crv": "P-256", "x": "x", "y": "y"}))
    } else {
        Credential::Issued {
            issuer: "https://ci.example.test".to_owned(),
            subject: format!("project:{}", Uuid::new_v4()),
        }
    };
    NewClient {
        id: Uuid::new_v4(),
        name: "deploys".to_owned(),
        scope: vec!["deploy".to_owned(), "read".to_owned()],
        credential,
        expires_at,
    }
}

/// A client added to a user at `now`.
async fn client<S: ClientStore>(store: &S, user: &User, keyed: bool, now: DateTime<Utc>) -> Client {
    let new = new_client(keyed, None);
    store
        .add_client(user.id, &new, MOST, now, entry())
        .await
        .unwrap()
        .client()
        .expect("a client added")
}

/// An assertion nobody used, good until `expires_at`.
fn assertion(expires_at: DateTime<Utc>) -> Assertion {
    Assertion {
        jti_hash: hash(),
        expires_at,
    }
}

/// Uses a client at `now`: whether it got a token.
async fn used<S: ClientStore>(store: &S, id: Uuid, assertion: Option<&Assertion>, now: DateTime<Utc>) -> bool {
    let user = store.use_client(id, assertion, now, now, entry()).await;
    user.unwrap().is_some()
}

/// Clients' part of the suite.
pub async fn suite<S: Store + ClientStore + 'static>(store: Arc<S>) {
    one_users(&*store).await;
    no_more_than_most(&store).await;
    assertion_used_once(&store).await;
    revoked_once(&store).await;
    good_only(&*store).await;
    stamped_to_the_hour(&*store).await;
    entries(&*store).await;
    expiry(&*store).await;
}

async fn one_users<S: Store + ClientStore>(store: &S) {
    // Added as asked, listed to its user alone, and found with its user.
    let (owner, stranger) = (user(store).await, user(store).await);
    let new = new_client(true, Some(at(100)));
    let added = store
        .add_client(owner.id, &new, MOST, at(1), entry())
        .await
        .unwrap()
        .client()
        .expect("a client added");
    let expected = Client {
        id: new.id,
        user_id: owner.id,
        name: new.name.clone(),
        scope: new.scope.clone(),
        credential: new.credential.clone(),
        created_at: at(1),
        expires_at: Some(at(100)),
        revoked_at: None,
        used_at: None,
    };
    assert_eq!(added, expected);
    let issued = client(store, &owner, false, at(2)).await;
    let listed = store.clients(owner.id).await.unwrap();
    assert_eq!(listed, vec![expected.clone(), issued], "a user's clients, oldest first");
    assert!(store.clients(stranger.id).await.unwrap().is_empty());
    let found = store.client(new.id).await.unwrap().expect("the client");
    assert_eq!((found.client, found.user.id), (expected, owner.id));
    assert!(store.client(Uuid::new_v4()).await.unwrap().is_none());
    // Nobody adds one to a user who is not there; a client goes with its user.
    let new = new_client(true, None);
    let nobody = store.add_client(Uuid::new_v4(), &new, MOST, at(1), entry()).await;
    assert_eq!(nobody.unwrap(), Added::NoUser);
    store.delete_user(owner.id, entry()).await.unwrap();
    assert!(
        store.client(new.id).await.unwrap().is_none(),
        "a client outlived its user"
    );
}

async fn no_more_than_most<S: Store + ClientStore + 'static>(store: &Arc<S>) {
    // Of requests at once for a user with one client and room for two, one adds a client; a client
    // revoked makes room for another.
    let owner = user(&**store).await;
    let first = client(&**store, &owner, true, at(0)).await;
    let added = at_once(|_| {
        let (store, id) = (store.clone(), owner.id);
        async move {
            let new = new_client(false, None);
            store.add_client(id, &new, 2, at(1), entry()).await.unwrap() != Added::Full
        }
    })
    .await;
    let times = added.iter().filter(|added| **added).count();
    assert_eq!(times, 1, "a user with room for one client got {times} at once");
    assert_eq!(store.clients(owner.id).await.unwrap().len(), 2);
    let revoked = store.revoke_client(owner.id, first.id, at(2), entry()).await;
    assert!(revoked.unwrap().is_some());
    let new = new_client(true, None);
    let room = store.add_client(owner.id, &new, 2, at(3), entry()).await;
    assert!(room.unwrap().client().is_some());
}

async fn assertion_used_once<S: Store + ClientStore + 'static>(store: &Arc<S>) {
    // Of the requests with one assertion that come at once, one gets a token.
    let owner = user(&**store).await;
    let keyed = client(&**store, &owner, true, at(0)).await;
    let once = assertion(at(60));
    let uses = at_once(|_| {
        let (store, once) = (store.clone(), once.clone());
        async move { used(&*store, keyed.id, Some(&once), at(1)).await }
    })
    .await;
    let times = uses.iter().filter(|used| **used).count();
    assert_eq!(times, 1, "an assertion was used {times} times at once");
    assert!(
        !used(&**store, keyed.id, Some(&once), at(2)).await,
        "an assertion was used again"
    );
    // Another assertion is another use; one assertion's `jti` is its client's alone.
    assert!(used(&**store, keyed.id, Some(&assertion(at(60))), at(2)).await);
    let other = client(&**store, &owner, true, at(0)).await;
    assert!(used(&**store, other.id, Some(&once), at(2)).await);
    // A client of an issuer's has no assertion: every use is one.
    let issued = client(&**store, &owner, false, at(0)).await;
    for now in [at(1), at(2)] {
        assert!(used(&**store, issued.id, None, now).await);
    }
    let user = store.use_client(issued.id, None, at(3), at(3), entry()).await.unwrap();
    assert_eq!(user.map(|user| user.id), Some(owner.id));
}

async fn revoked_once<S: Store + ClientStore + 'static>(store: &Arc<S>) {
    let (owner, stranger) = (user(&**store).await, user(&**store).await);
    let keyed = client(&**store, &owner, true, at(0)).await;
    assert!(
        store
            .revoke_client(stranger.id, keyed.id, at(1), entry())
            .await
            .unwrap()
            .is_none(),
        "a stranger revoked a client"
    );
    let revoked = at_once(|_| {
        let store = store.clone();
        async move {
            let revoked = store.revoke_client(owner.id, keyed.id, at(1), entry());
            revoked.await.unwrap()
        }
    })
    .await;
    let times = revoked.iter().flatten().count();
    assert_eq!(times, 1, "a client was revoked {times} times at once");
    let revoked = revoked.into_iter().flatten().next().unwrap();
    assert_eq!(revoked.revoked_at, Some(at(1)));
    // Revoked: no token, not listed, but found, for the audit log to say why.
    let once = assertion(at(60));
    assert!(
        !used(&**store, keyed.id, Some(&once), at(2)).await,
        "a revoked client got a token"
    );
    assert!(store.clients(owner.id).await.unwrap().is_empty());
    let found = store.client(keyed.id).await.unwrap().expect("a revoked client");
    assert_eq!(found.client.revoked_at, Some(at(1)));
}

async fn good_only<S: Store + ClientStore>(store: &S) {
    // A client runs out at its time: a use then, or after, gets nothing, and uses nothing up.
    let owner = user(store).await;
    let new = new_client(true, Some(at(5)));
    store
        .add_client(owner.id, &new, MOST, at(0), entry())
        .await
        .unwrap()
        .client()
        .expect("a client added");
    let late = assertion(at(60));
    assert!(
        !used(store, new.id, Some(&late), at(5)).await,
        "a client run out got a token"
    );
    assert!(
        used(store, new.id, Some(&late), at(4)).await,
        "a use that got nothing used its assertion up"
    );
    // A client nobody has gets nothing.
    assert!(!used(store, Uuid::new_v4(), Some(&assertion(at(60))), at(1)).await);
    // Nor one of a user banned at the time, and its assertion is good once the ban is over.
    let ban = UserChange {
        ban: Some(Ban::Until(at(3))),
        ..UserChange::default()
    };
    let banned = user(store).await;
    let held = client(store, &banned, true, at(0)).await;
    store.update_user(banned.id, ban, 2, at(1), entry()).await.unwrap();
    let kept = assertion(at(60));
    assert!(
        !used(store, held.id, Some(&kept), at(2)).await,
        "a banned user's client got a token"
    );
    assert!(
        used(store, held.id, Some(&kept), at(3)).await,
        "a use that got nothing used its assertion up"
    );
}

async fn stamped_to_the_hour<S: Store + ClientStore>(store: &S) {
    // The last use is stamped, and moved only once the stamp is older than asked.
    let owner = user(store).await;
    let issued = client(store, &owner, false, at(0)).await;
    let stamp = |now: i64, before: i64| store.use_client(issued.id, None, at(now), at(before), entry());
    let stamped = || async { store.client(issued.id).await.unwrap().unwrap().client.used_at };
    stamp(10, 10).await.unwrap().expect("a use");
    assert_eq!(stamped().await, Some(at(10)));
    stamp(20, 5).await.unwrap().expect("a use");
    assert_eq!(stamped().await, Some(at(10)), "a recent stamp was moved");
    stamp(30, 11).await.unwrap().expect("a use");
    assert_eq!(stamped().await, Some(at(30)));
}

/// A client added, used and revoked each writes its audit entry in the step that does it, and one that
/// was not writes none.
async fn entries<S: Store + ClientStore>(store: &S) {
    let owner = user(store).await;
    forget_entries(store).await;
    let keyed = client(store, &owner, true, at(0)).await;
    wrote(store, 1, "a client added").await;
    let new = new_client(true, None);
    let full = store.add_client(owner.id, &new, 1, at(0), entry());
    assert_eq!(full.await.unwrap(), Added::Full);
    wrote(store, 0, "no client added").await;
    let once = assertion(at(60));
    assert!(used(store, keyed.id, Some(&once), at(1)).await);
    wrote(store, 1, "a client's token").await;
    assert!(!used(store, keyed.id, Some(&once), at(1)).await);
    wrote(store, 0, "an assertion used again").await;
    let revoke = || store.revoke_client(owner.id, keyed.id, at(2), entry());
    assert!(revoke().await.unwrap().is_some());
    wrote(store, 1, "a client revoked").await;
    assert!(revoke().await.unwrap().is_none());
    wrote(store, 0, "no client revoked").await;
}

async fn expiry<S: Store + ClientStore>(store: &S) {
    let owner = user(store).await;
    // A client revoked, one run out, one good, and an assertion used, each long ago.
    let revoked = client(store, &owner, true, long_ago(-10)).await;
    store
        .revoke_client(owner.id, revoked.id, long_ago(0), entry())
        .await
        .unwrap()
        .expect("revoked");
    let ran_out = new_client(false, Some(long_ago(0)));
    store
        .add_client(owner.id, &ran_out, MOST, long_ago(-10), entry())
        .await
        .unwrap()
        .client()
        .expect("a client added");
    let good = client(store, &owner, true, long_ago(-10)).await;
    assert!(used(store, good.id, Some(&assertion(long_ago(0))), long_ago(-5)).await);
    let deleted = |before| async move { store.delete_expired_clients(long_ago(before), 1).await.unwrap() };
    assert_eq!(deleted(0).await, 0, "a client was deleted before its time");
    // A batch at a time.
    assert_eq!(deleted(1).await, 1);
    assert_eq!(deleted(1).await, 1);
    assert_eq!(deleted(1).await, 0);
    for gone in [revoked.id, ran_out.id] {
        assert!(store.client(gone).await.unwrap().is_none());
    }
    assert!(
        store.client(good.id).await.unwrap().is_some(),
        "a good client was deleted"
    );
    let assertions = |before| async move { store.delete_expired_assertions(long_ago(before), 10).await.unwrap() };
    assert_eq!(assertions(0).await, 0, "an assertion was forgotten before it ran out");
    assert_eq!(assertions(1).await, 1);
}
