//! Signing in with a provider's part of the suite every store must pass ([`crate::store::testing`]): a
//! state, a code and a link's start used once, and a sign-in's flow never taken for a link's.

// A suite of tests: it fails as a test does.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{Account, NewFlow, NewLink, OidcStore};
use crate::core::model::User;
use crate::core::secret::Secret;
use crate::methods::oidc::NAME;
use crate::store::testing::{
    address, alive, at, at_once, entry, forget_entries, hash, long_ago, new_session, new_user, signed_in, user, wrote,
};
use crate::store::{Grant, Link, Store};

/// A sign-in's flow, its browser sent to the provider: its state's hash.
async fn sent<S: OidcStore>(store: &S, now: DateTime<Utc>) -> (NewFlow, Secret<String>) {
    sent_for(store, now, false).await
}

/// The same, started to prove a user again or not.
async fn sent_for<S: OidcStore>(store: &S, now: DateTime<Utc>, again: bool) -> (NewFlow, Secret<String>) {
    let new = NewFlow {
        id: Uuid::new_v4(),
        state_hash: hash(),
        browser_hash: hash(),
        provider: "provider".to_owned(),
        code_challenge: hash(),
        redirect_to: "https://app.example.test/landing".to_owned(),
        again,
    };
    store.save_flow(&new, now).await.unwrap();
    let state = new.state_hash.clone();
    (new, state)
}

/// What a provider vouches for: an account of the user's address, verified.
fn account(user: &User) -> Account {
    Account {
        subject: format!("https://provider.example.test {}", user.id),
        email: Some(user.email.clone()),
        email_verified: true,
        authenticated_at: None,
    }
}

fn link(account: &Account) -> Link {
    Link {
        kind: NAME.to_owned(),
        subject: account.subject.clone(),
        email: account.email.clone(),
        sign_up: None,
    }
}

/// A sign-in's flow answered for a user: its code's hash.
async fn answered<S: OidcStore>(store: &S, user: &User, now: DateTime<Utc>) -> Secret<String> {
    let ((_, state), code) = (sent(store, now).await, hash());
    let account = account(user);
    let issued = store.issue_code(&state, &code, &account, now, entry());
    assert!(issued.await.unwrap());
    code
}

/// A link's flow answered for a user and its session: its code's hash.
async fn link_answered<S: OidcStore>(store: &S, user: &User, session_id: Uuid) -> Secret<String> {
    let new = NewLink {
        id: Uuid::new_v4(),
        start_hash: hash(),
        user_id: user.id,
        session_id,
        provider: "provider".to_owned(),
        code_challenge: hash(),
        redirect_to: "https://app.example.test/landing".to_owned(),
    };
    store.save_link(&new, at(0)).await.unwrap();
    let (state, browser, code) = (hash(), hash(), hash());
    let started = store.start_link(&new.start_hash, "provider", &state, &browser, long_ago(0));
    assert_eq!(started.await.unwrap(), Some(user.id));
    let account = account(user);
    let issued = store.issue_code(&state, &code, &account, at(1), entry());
    assert!(issued.await.unwrap());
    code
}

/// Signing in with a provider's part of the suite.
pub async fn suite<S: Store + OidcStore + 'static>(store: Arc<S>) {
    state_used_once(&store).await;
    code_traded_once(&store).await;
    code_signs_up_once(&store).await;
    start_used_once(&store).await;
    account_added_once(&store).await;
    entries(&*store).await;
    kinds_apart(&*store).await;
    again_kept(&*store).await;
    expiry(&*store).await;
}

async fn state_used_once<S: Store + OidcStore + 'static>(store: &Arc<S>) {
    let user = user(&**store).await;
    let (new, state) = sent(&**store, at(0)).await;
    let flow = store.flow(&state).await.unwrap().expect("a flow kept");
    assert_eq!(
        (flow.provider, flow.redirect_to, flow.created_at),
        (new.provider.clone(), new.redirect_to, at(0))
    );
    assert_eq!(
        (flow.browser_hash, flow.link, flow.again),
        (new.browser_hash, None, false)
    );
    // Of the answers that come with one state at once, one has its code issued.
    let issued = at_once(|_| {
        let (store, state, code, account) = (store.clone(), state.clone(), hash(), account(&user));
        async move {
            let issued = store.issue_code(&state, &code, &account, at(1), entry()).await;
            (code, issued.unwrap())
        }
    })
    .await;
    let times = issued.iter().filter(|(_, issued)| *issued).count();
    assert_eq!(times, 1, "a state was used {times} times at once");
    assert!(
        store.flow(&state).await.unwrap().is_none(),
        "a state used is still there"
    );
    for (code, issued) in issued {
        let found = store.answered(&code).await.unwrap();
        assert_eq!(found.is_some(), issued, "a code without its state");
        if let Some(found) = found {
            assert_eq!((found.account, found.used), (account(&user), false));
            assert_eq!(
                (found.provider, found.code_challenge),
                (new.provider.clone(), new.code_challenge.clone())
            );
            assert_eq!(found.code_issued_at, at(1));
        }
    }
}

async fn code_traded_once<S: Store + OidcStore + 'static>(store: &Arc<S>) {
    let user = user(&**store).await;
    let code = answered(&**store, &user, at(0)).await;
    // The link found nothing: nothing is made, and the code is not used up.
    let nobody = Link {
        email: Some("nobody@example.test".to_owned()),
        ..link(&account(&user))
    };
    let new = new_session(user.id);
    let traded = store
        .redeem(&code, nobody, Grant::Session(new.clone()), at(1))
        .await
        .unwrap();
    assert!(traded.is_none() && !alive(&**store, new.id).await);
    let kept = store.answered(&code).await.unwrap().expect("the code");
    assert!(!kept.used, "a code that made nothing was used up");
    assert_eq!(store.end_reused(&code, at(3)).await.unwrap(), 0);

    // Of the requests that trade one code at once, one gets the session.
    let trades = at_once(|_| {
        let (store, code, link, new) = (store.clone(), code.clone(), link(&account(&user)), new_session(user.id));
        async move {
            let traded = store.redeem(&code, link, Grant::Session(new.clone()), at(2));
            (new.id, traded.await.unwrap())
        }
    })
    .await;
    let traded = trades.iter().filter(|(_, traded)| traded.is_some()).count();
    assert_eq!(traded, 1, "a provider's code was traded {traded} times at once");
    let mut made = None;
    for (session, traded) in trades {
        assert_eq!(
            alive(&**store, session).await,
            traded.is_some(),
            "a session without its code"
        );
        if let Some(linked) = traded {
            assert!(
                linked
                    .added
                    .is_some_and(|way| way.kind == NAME && way.user_id == user.id)
            );
            made = Some(session);
        }
    }
    // The code is remembered as used, and the account forgotten.
    let kept = store.answered(&code).await.unwrap().expect("the code");
    assert!(kept.used);
    assert_eq!((kept.account.email, kept.account.email_verified), (None, false));
    // Used again, it ends the session it made (RFC 6749 section 4.1.2).
    assert_eq!(store.end_reused(&code, at(3)).await.unwrap(), 1);
    assert!(
        !alive(&**store, made.unwrap()).await,
        "a code used again left its session"
    );
    assert_eq!(store.end_reused(&code, at(3)).await.unwrap(), 0);
}

/// A code whose account and address no user has: traded at once by requests that each sign a user up,
/// it is used up in the step that makes one user, and the others make nothing.
async fn code_signs_up_once<S: Store + OidcStore + 'static>(store: &Arc<S>) {
    let account = Account {
        subject: format!("https://provider.example.test {}", Uuid::new_v4()),
        email: Some(address()),
        email_verified: true,
        authenticated_at: None,
    };
    let ((_, state), code) = (sent(&**store, at(0)).await, hash());
    let issued = store.issue_code(&state, &code, &account, at(0), entry());
    assert!(issued.await.unwrap());
    let email = account.email.clone().unwrap_or_default();
    let trades = at_once(|_| {
        let new = new_user(&email, true, true);
        let session = new_session(new.id);
        let link = Link {
            sign_up: Some(new),
            ..link(&account)
        };
        let (store, code) = (store.clone(), code.clone());
        async move {
            let traded = store.redeem(&code, link, Grant::Session(session.clone()), at(1));
            (session, traded.await.unwrap())
        }
    })
    .await;
    let traded = trades.iter().filter(|(_, traded)| traded.is_some()).count();
    assert_eq!(traded, 1, "a provider's code signed up {traded} users at once");
    for (session, traded) in &trades {
        assert_eq!(alive(&**store, session.id).await, traded.is_some());
        let made = store.user_by_id(session.user_id).await.unwrap();
        assert_eq!(made.is_some(), traded.is_some(), "a user without its code");
        assert!(traded.as_ref().is_none_or(|linked| linked.signed_up));
    }
    let kept = store.answered(&code).await.unwrap().expect("the code");
    assert!(kept.used, "a code that signed a user up was not used up");
}

async fn start_used_once<S: Store + OidcStore + 'static>(store: &Arc<S>) {
    let user = user(&**store).await;
    let session = signed_in(&**store, &user, at(0)).await.id;
    let new = NewLink {
        id: Uuid::new_v4(),
        start_hash: hash(),
        user_id: user.id,
        session_id: session,
        provider: "provider".to_owned(),
        code_challenge: hash(),
        redirect_to: "https://app.example.test/landing".to_owned(),
    };
    store.save_link(&new, at(10)).await.unwrap();
    // Only for its provider, and only while it is new.
    let start = |provider: &'static str, made_after| {
        let (store, start) = (store.clone(), new.start_hash.clone());
        async move {
            let (state, browser) = (hash(), hash());
            let started = store.start_link(&start, provider, &state, &browser, at(made_after));
            let started = started.await.unwrap();
            (state, browser, started)
        }
    };
    assert!(
        start("another", 0).await.2.is_none(),
        "a link started at another provider"
    );
    assert!(start("provider", 10).await.2.is_none(), "a link started after its time");
    // Of the browsers sent with one start at once, one is bound to the flow.
    let started = at_once(|_| start("provider", 9)).await;
    let times = started.iter().filter(|(.., user)| user.is_some()).count();
    assert_eq!(times, 1, "a link's start was used {times} times at once");
    for (state, browser, started) in started {
        let flow = store.flow(&state).await.unwrap();
        assert_eq!(flow.is_some(), started.is_some(), "a state without its start");
        if let Some(flow) = flow {
            assert_eq!(
                (started, flow.link, flow.browser_hash),
                (Some(user.id), Some(user.id), browser)
            );
        }
    }
}

async fn account_added_once<S: Store + OidcStore + 'static>(store: &Arc<S>) {
    let (user, stranger) = (user(&**store).await, user(&**store).await);
    let session = signed_in(&**store, &user, at(0)).await.id;
    let theirs = signed_in(&**store, &stranger, at(0)).await.id;
    let code = link_answered(&**store, &user, session).await;
    let found = store.answered_link(&code).await.unwrap().expect("a link's code");
    assert_eq!(
        (found.user_id, found.session_id, found.answered.used),
        (user.id, session, false)
    );
    // Only by the user and the session that started it.
    let subject = account(&user).subject;
    for (who, with) in [(stranger.id, theirs), (user.id, theirs), (stranger.id, session)] {
        let added = store.add_linked(&code, who, with, &subject, at(2), entry()).await;
        assert!(added.unwrap().is_none(), "a link's code was used by another");
    }
    // Of the requests that finish one link at once, one adds the account.
    let added = at_once(|_| {
        let (store, code, subject) = (store.clone(), code.clone(), subject.clone());
        async move {
            let added = store.add_linked(&code, user.id, session, &subject, at(2), entry());
            added.await.unwrap()
        }
    })
    .await;
    assert_eq!(
        added.iter().flatten().count(),
        1,
        "a link's code was used twice at once"
    );
    let way = added.into_iter().flatten().next().unwrap();
    assert_eq!(
        (way.user_id, way.kind.as_str(), way.subject.as_str()),
        (user.id, NAME, subject.as_str())
    );
    assert!(
        store
            .answered_link(&code)
            .await
            .unwrap()
            .is_some_and(|found| found.answered.used)
    );
    let owner = store.user_by_identity(NAME, &subject).await.unwrap();
    assert_eq!(owner.map(|owner| owner.id), Some(user.id));

    // An account that is a user's already adds nothing, and the code stays as it was.
    let code = link_answered(&**store, &stranger, theirs).await;
    let added = store
        .add_linked(&code, stranger.id, theirs, &subject, at(3), entry())
        .await
        .unwrap();
    assert!(added.is_none(), "one account was added to two users");
    let kept = store.answered_link(&code).await.unwrap().expect("the code");
    assert!(!kept.answered.used, "a link's code that added nothing was used up");
}

/// A provider's answer, the code it left traded or used again, and an account linked each writes its
/// audit entry in the step that does it, and a step that did nothing writes none.
async fn entries<S: Store + OidcStore>(store: &S) {
    let user = user(store).await;
    let (_, state) = sent(store, at(0)).await;
    forget_entries(store).await;
    let (code, account) = (hash(), account(&user));
    let issue = || store.issue_code(&state, &code, &account, at(1), entry());
    assert!(issue().await.unwrap());
    wrote(store, 1, "a provider's answer").await;
    assert!(!issue().await.unwrap());
    wrote(store, 0, "a state used again").await;
    let trade = || store.redeem(&code, link(&account), Grant::Session(new_session(user.id)), at(2));
    assert!(trade().await.unwrap().is_some());
    wrote(store, 2, "a sign-in that added its account").await;
    assert!(trade().await.unwrap().is_none());
    wrote(store, 0, "a code used again").await;
    for ended in [1, 0] {
        assert_eq!(store.end_reused(&code, at(3)).await.unwrap(), ended);
        wrote(store, ended, "the session of a code used again").await;
    }

    let session = signed_in(store, &user, at(4)).await.id;
    let code = link_answered(store, &user, session).await;
    forget_entries(store).await;
    let subject = format!("{} again", account.subject);
    let add = || store.add_linked(&code, user.id, session, &subject, at(5), entry());
    assert!(add().await.unwrap().is_some());
    wrote(store, 1, "an account linked").await;
    assert!(add().await.unwrap().is_none());
    wrote(store, 0, "a link's code used again").await;
}

async fn kinds_apart<S: Store + OidcStore>(store: &S) {
    // A code made for a sign-in is never taken for a link's, nor a link's for a sign-in's.
    let user = user(store).await;
    let session = signed_in(store, &user, at(0)).await.id;
    let sign_in = answered(store, &user, at(0)).await;
    let linking = link_answered(store, &user, session).await;
    assert!(
        store.answered_link(&sign_in).await.unwrap().is_none(),
        "a sign-in's code was a link's"
    );
    assert!(
        store.answered(&linking).await.unwrap().is_none(),
        "a link's code was a sign-in's"
    );
    let subject = account(&user).subject;
    let added = store
        .add_linked(&sign_in, user.id, session, &subject, at(2), entry())
        .await
        .unwrap();
    assert!(added.is_none(), "a sign-in's code added an account");
    let new = new_session(user.id);
    let traded = store.redeem(&linking, link(&account(&user)), Grant::Session(new.clone()), at(2));
    assert!(traded.await.unwrap().is_none(), "a link's code signed in");
    assert!(!alive(store, new.id).await);
    assert!(
        store
            .answered_link(&linking)
            .await
            .unwrap()
            .is_some_and(|found| !found.answered.used)
    );
    assert!(store.answered(&sign_in).await.unwrap().is_some_and(|found| !found.used));
    // Neither was started to prove a user again.
    assert!(
        store
            .answered(&sign_in)
            .await
            .unwrap()
            .is_some_and(|found| !found.again)
    );
    let found = store.answered_link(&linking).await.unwrap();
    assert!(found.is_some_and(|found| !found.answered.again));
}

async fn again_kept<S: Store + OidcStore>(store: &S) {
    // What a flow was started for stays with it, from its state to its code.
    let account = account(&user(store).await);
    for again in [true, false] {
        let ((_, state), code) = (sent_for(store, at(0), again).await, hash());
        let flow = store.flow(&state).await.unwrap().expect("a flow kept");
        assert_eq!(flow.again, again);
        let issued = store.issue_code(&state, &code, &account, at(1), entry());
        assert!(issued.await.unwrap());
        let found = store.answered(&code).await.unwrap().expect("the code");
        assert_eq!(found.again, again);
    }
}

async fn expiry<S: Store + OidcStore>(store: &S) {
    let user = user(store).await;
    let (_, unanswered) = sent(store, long_ago(0)).await;
    let (_, state) = sent(store, long_ago(0)).await;
    let code = hash();
    assert!(
        store
            .issue_code(&state, &code, &account(&user), long_ago(100), entry())
            .await
            .unwrap()
    );
    // A flow never answered, by when it was made; one answered, by when its code was issued.
    let deleted = |made, issued| async move {
        let deleted = store.delete_expired_flows(long_ago(made), long_ago(issued), 10);
        deleted.await.unwrap()
    };
    assert_eq!(deleted(0, 100).await, 0, "a flow was deleted before its time");
    assert_eq!(deleted(1, 100).await, 1);
    assert!(store.flow(&unanswered).await.unwrap().is_none());
    assert!(store.answered(&code).await.unwrap().is_some());
    assert_eq!(deleted(1, 101).await, 1);
    assert!(store.answered(&code).await.unwrap().is_none());
}
