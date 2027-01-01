//! Magic links' part of the suite every store must pass ([`crate::store::testing`]): a link's token
//! used once, its code traded once and good for one guess, a new link beside the ones before.

// A suite of tests: it fails as a test does.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use uuid::Uuid;

use super::{AfterLink, CodeOutcome, MagicLinkStore, NewFlow, Redeemed};
use crate::core::model::{EMAIL, User};
use crate::core::secret::Secret;
use crate::methods::NotUsed;
use crate::store::testing::{
    alive, at, at_once, entry, forget_entries, hash, long_ago, new_session, signed_in, step, unconfirmed, user, wrote,
};
use crate::store::{Grant, Store};

fn session(user: &User) -> AfterLink {
    AfterLink::Session(Grant::Session(new_session(user.id)))
}

/// A PKCE link saved and opened: its flow's challenge and its code, issued at `now`.
async fn opened<S: MagicLinkStore>(store: &S, user: &User, now: i64) -> (Secret<String>, Secret<String>) {
    let (token, challenge, code) = (hash(), hash(), hash());
    let flow = NewFlow {
        id: Uuid::new_v4(),
        code_challenge: challenge.clone(),
    };
    let saved = store.save_link_token(user, false, &token, Some(flow), None, at(now), None);
    saved.await.unwrap();
    let then = AfterLink::AuthCode(code.clone(), entry());
    let issued = store.redeem_link_token(false, &token, false, then, at(now));
    assert!(
        matches!(issued.await.unwrap(), Some(Redeemed::AuthCode)),
        "a link gave no code"
    );
    (challenge, code)
}

/// A try at a link's code: what it found.
async fn tried<S: MagicLinkStore>(store: &S, code: &Secret<String>, verifies: bool, now: i64) -> CodeOutcome {
    let tried = store.try_auth_code(code, &|_| verifies, at(now)).await.unwrap();
    tried.expect("a flow has the code").outcome
}

/// Magic links' part of the suite.
pub async fn suite<S: Store + MagicLinkStore + 'static>(store: Arc<S>) {
    token_used_once(&store).await;
    code_traded_once(&store).await;
    entries(&*store).await;
    one_guess(&*store).await;
    side_by_side(&*store).await;
    not_used(&*store).await;
    expiry(&*store).await;
}

async fn token_used_once<S: Store + MagicLinkStore + 'static>(store: &Arc<S>) {
    // Of the requests that come with one link at once, one gets the session.
    let user = user(&**store).await;
    let (sign_in, same_kind, confirmation) = (hash(), hash(), hash());
    for (kind, token) in [(false, &sign_in), (false, &same_kind), (true, &confirmation)] {
        let saved = store.save_link_token(&user, kind, token, None, None, at(0), None);
        saved.await.unwrap();
    }
    let uses = at_once(|_| {
        let (store, token, new) = (store.clone(), sign_in.clone(), new_session(user.id));
        async move {
            let then = AfterLink::Session(Grant::Session(new.clone()));
            let used = store.redeem_link_token(false, &token, false, then, at(1));
            (new.id, used.await.unwrap())
        }
    })
    .await;
    let used = uses.iter().filter(|(_, used)| used.is_some()).count();
    assert_eq!(used, 1, "a link was used {used} times at once");
    for (session, used) in uses {
        assert_eq!(
            alive(&**store, session).await,
            used.is_some(),
            "a session without its link"
        );
        assert!(matches!(used, None | Some(Redeemed::Session(_))));
    }
    let again = store.redeem_link_token(false, &sign_in, false, session(&user), at(2));
    assert!(again.await.unwrap().is_none(), "a link was used twice");
    // The user's other links went with it, of its kind and of the other.
    for (kind, token) in [(false, &same_kind), (true, &confirmation)] {
        let other = store.link_token(kind, token).await.unwrap();
        assert!(other.is_none(), "a link outlived the user's sign-in");
    }
}

async fn code_traded_once<S: Store + MagicLinkStore + 'static>(store: &Arc<S>) {
    let user = user(&**store).await;
    let (challenge, code) = opened(&**store, &user, 10).await;
    // The challenge kept is what the verifier is held to, and a verifier that fits uses nothing up.
    let fits = |kept: Secret<String>| kept == challenge;
    for _ in 0..2 {
        let found = store.try_auth_code(&code, &fits, at(11)).await.unwrap().unwrap();
        assert_eq!((found.user.id, found.outcome), (user.id, CodeOutcome::Verified));
        assert_eq!((found.code_issued_at, found.asked_by), (Some(at(10)), None));
    }
    // Of the requests that trade one code at once, one gets the session; and a code used again ends the
    // session it made (RFC 6749 section 4.1.2).
    let trades = at_once(|_| {
        let (store, code, new) = (store.clone(), code.clone(), new_session(user.id));
        async move {
            let traded = store.redeem_auth_code(&code, Grant::Session(new.clone()), at(12));
            (new.id, traded.await.unwrap())
        }
    })
    .await;
    let traded = trades.iter().filter(|(_, traded)| traded.is_ok()).count();
    assert_eq!(traded, 1, "a link's code was traded {traded} times at once");
    for (session, traded) in trades {
        assert!(matches!(traded, Ok(_) | Err(NotUsed::Gone)));
        assert!(!alive(&**store, session).await, "a code used again left its session");
    }
    assert_eq!(tried(&**store, &code, true, 13).await, CodeOutcome::UsedBefore);
}

/// A link saved by an admin, one opened, and its code traded or used again each writes its audit entry in
/// the step that does it, and a step that did nothing writes none.
async fn entries<S: Store + MagicLinkStore>(store: &S) {
    let (user, token) = (user(store).await, hash());
    forget_entries(store).await;
    // One e-mailed is said once it is sent, by whoever sends it.
    for (token, given, entries) in [(&hash(), None, 0), (&token, Some(entry()), 1)] {
        let saved = store.save_link_token(&user, false, token, None, None, at(0), given);
        saved.await.unwrap();
        wrote(store, entries, "a link saved").await;
    }
    let then = AfterLink::AuthCode(hash(), entry());
    let opened_alone = store.redeem_link_token(false, &token, false, then, at(1));
    assert!(matches!(opened_alone.await.unwrap(), Some(Redeemed::NoFlow)));
    wrote(store, 0, "a link that gave no code").await;
    let used = store.redeem_link_token(false, &token, false, session(&user), at(1));
    assert!(used.await.unwrap().is_some());
    wrote(store, 1, "a link used").await;

    // Its code used again ends the session it made, once, whichever step finds it out.
    for by_the_try in [false, true] {
        let (_, code) = opened(store, &user, 10).await;
        wrote(store, 1, "a link opened").await;
        let trade = || store.redeem_auth_code(&code, Grant::Session(new_session(user.id)), at(11));
        assert!(trade().await.unwrap().is_ok());
        wrote(store, 1, "a code traded").await;
        for ended in [1, 0] {
            if by_the_try {
                assert_eq!(tried(store, &code, true, 12).await, CodeOutcome::UsedBefore);
            } else {
                assert!(trade().await.unwrap().is_err());
            }
            wrote(store, ended, "a code used again").await;
        }
    }
}

async fn one_guess<S: Store + MagicLinkStore>(store: &S) {
    // A code tried with a wrong verifier is used up by the try.
    let user = user(store).await;
    let (_, code) = opened(store, &user, 10).await;
    assert_eq!(tried(store, &code, false, 11).await, CodeOutcome::WrongVerifier);
    assert_eq!(
        tried(store, &code, true, 12).await,
        CodeOutcome::UsedBefore,
        "a code allowed a second guess"
    );
    let new = new_session(user.id);
    let traded = store.redeem_auth_code(&code, Grant::Session(new.clone()), at(13));
    assert!(matches!(traded.await.unwrap(), Err(NotUsed::Gone)));
    assert!(!alive(store, new.id).await);
    assert!(store.try_auth_code(&hash(), &|_| true, at(14)).await.unwrap().is_none());
}

async fn side_by_side<S: Store + MagicLinkStore>(store: &S) {
    let user = user(store).await;
    let (first, second, again) = (hash(), hash(), hash());
    let owner = &user;
    let save = |token: Secret<String>, asked_by, now| async move {
        let flow = NewFlow {
            id: Uuid::new_v4(),
            code_challenge: hash(),
        };
        let saved = store.save_link_token(owner, false, &token, Some(flow), asked_by, at(now), None);
        saved.await.unwrap();
    };
    let found = |token: Secret<String>| async move { store.link_token(false, &token).await.unwrap() };
    save(first.clone(), None, 0).await;
    // A link e-mailed stamps the address's last e-mail.
    let stamped = store.user_by_id(user.id).await.unwrap().unwrap().email_sent_at;
    assert_eq!(stamped, Some(at(0)));
    let link = found(first.clone()).await.expect("a link saved");
    assert_eq!((link.user.id, link.saved_at), (user.id, at(0)));
    // A sign-in's link is no confirmation's.
    assert!(store.link_token(true, &first).await.unwrap().is_none());
    // A new link leaves the one before as it was, whoever asked for it: at the same time, and later.
    save(hash(), None, 0).await;
    save(second.clone(), None, 60).await;
    let link = found(first.clone()).await.expect("a new link ended the one before");
    assert_eq!((link.user.id, link.saved_at), (user.id, at(0)));
    // A link to prove the user again leaves the user's last e-mail as it was; its code names the session
    // that asked.
    let asked_by = signed_in(store, &user, at(60)).await.id;
    save(again.clone(), Some(asked_by), 70).await;
    let stamped = store.user_by_id(user.id).await.unwrap().unwrap().email_sent_at;
    assert_eq!(stamped, Some(at(60)));
    assert_eq!(found(second.clone()).await.map(|link| link.saved_at), Some(at(60)));
    let code = hash();
    let then = AfterLink::AuthCode(code.clone(), entry());
    let issued = store.redeem_link_token(false, &again, false, then, at(71));
    assert!(matches!(issued.await.unwrap(), Some(Redeemed::AuthCode)));
    let tried = store.try_auth_code(&code, &|_| true, at(72)).await.unwrap();
    assert_eq!(tried.and_then(|tried| tried.asked_by), Some(asked_by));
    // One opened ended the rest.
    for token in [first, second] {
        assert!(found(token).await.is_none(), "a link outlived one used");
    }

    // A confirmation's link confirms the address in the step that uses it.
    let user = unconfirmed(store).await;
    let token = hash();
    let saved = store.save_link_token(&user, true, &token, None, None, at(0), None);
    saved.await.unwrap();
    let used = store.redeem_link_token(true, &token, true, session(&user), at(5));
    let Some(Redeemed::Session(confirmed)) = used.await.unwrap() else {
        panic!("a confirmation's link made no session")
    };
    assert_eq!(confirmed.confirmed_at, Some(at(5)));
    // Signed in with, it ends the address's interval; one only opened does not, until its code is traded.
    assert_eq!(confirmed.email_sent_at, None, "an e-mail used held the next one back");
    let (_, code) = opened(store, &user, 10).await;
    let stamped = store.user_by_id(user.id).await.unwrap().unwrap().email_sent_at;
    assert!(stamped.is_some(), "a link only opened ended the interval");
    let traded = store.redeem_auth_code(&code, Grant::Session(new_session(user.id)), at(12));
    let traded = traded.await.unwrap().expect("the code was good");
    assert_eq!(traded.email_sent_at, None, "an e-mail used held the next one back");
}

async fn not_used<S: Store + MagicLinkStore>(store: &S) {
    let user = user(store).await;
    let token = hash();
    let saved = store.save_link_token(&user, false, &token, None, None, at(0), None);
    saved.await.unwrap();
    let kept = || async { store.link_token(false, &token).await.unwrap().is_some() };
    // Asked for a code, and no flow waits for one: nothing is used up.
    let then = AfterLink::AuthCode(hash(), entry());
    let used = store.redeem_link_token(false, &token, false, then, at(1));
    assert!(matches!(used.await.unwrap(), Some(Redeemed::NoFlow)));
    assert!(kept().await, "a link that gave no code was used up");
    // The session it was to be added to has ended: nothing is made, and the link is not used up.
    let then = AfterLink::Session(Grant::Steps {
        user_id: user.id,
        session_id: Uuid::new_v4(),
        steps: vec![step("magic_link", 1)],
        entry: entry(),
    });
    let used = store.redeem_link_token(false, &token, false, then, at(1));
    assert!(used.await.unwrap().is_none());
    assert!(kept().await, "a link that made nothing was used up");

    // The address is no longer a way in: no link e-mailed to it works, nor its code.
    let (_, code) = opened(store, &user, 2).await;
    let saved = store.save_link_token(&user, false, &token, None, None, at(3), None);
    saved.await.unwrap();
    signed_in(store, &user, at(3)).await;
    let ways = store.identities(user.id).await.unwrap();
    let address = ways.iter().find(|way| way.kind == EMAIL).unwrap();
    store.remove_identity(user.id, address.id, entry()).await.unwrap();
    let used = store.redeem_link_token(false, &token, false, session(&user), at(4));
    assert!(
        matches!(used.await.unwrap(), Some(Redeemed::WayInRemoved)),
        "a link outlived its way in"
    );
    let traded = store.redeem_auth_code(&code, Grant::Session(new_session(user.id)), at(4));
    assert!(
        matches!(traded.await.unwrap(), Err(NotUsed::WayInRemoved)),
        "a code outlived its way in"
    );
}

async fn expiry<S: Store + MagicLinkStore>(store: &S) {
    let (unopened, opened) = (user(store).await, user(store).await);
    let (token, code) = (hash(), hash());
    for (user, token) in [(&unopened, token.clone()), (&opened, hash())] {
        let flow = NewFlow {
            id: Uuid::new_v4(),
            code_challenge: hash(),
        };
        let saved = store.save_link_token(user, false, &token, Some(flow), None, long_ago(0), None);
        saved.await.unwrap();
        if user.id == opened.id {
            let then = AfterLink::AuthCode(code.clone(), entry());
            let issued = store.redeem_link_token(false, &token, false, then, long_ago(100));
            assert!(matches!(issued.await.unwrap(), Some(Redeemed::AuthCode)));
        }
    }
    // A flow never opened, by when it was made; one opened, by when its code was issued.
    let flows = |made, issued| async move {
        let deleted = store.delete_expired_flows(long_ago(made), long_ago(issued), 10);
        deleted.await.unwrap()
    };
    assert_eq!(flows(0, 100).await, 0, "a flow was deleted before its time");
    assert_eq!(flows(1, 100).await, 1);
    assert!(
        store
            .try_auth_code(&code, &|_| true, long_ago(100))
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(flows(1, 101).await, 1);
    assert!(
        store
            .try_auth_code(&code, &|_| true, long_ago(101))
            .await
            .unwrap()
            .is_none()
    );

    let links = |saved| async move { store.delete_expired_links(long_ago(saved), 10).await.unwrap() };
    assert_eq!(links(0).await, 0, "a link was deleted before its time");
    assert!(store.link_token(false, &token).await.unwrap().is_some());
    assert_eq!(links(1).await, 1);
    assert!(store.link_token(false, &token).await.unwrap().is_none());
}
