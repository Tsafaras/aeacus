#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use super::*;

/// A request that asks for the lock now, and says what it found kept and whether it may fetch.
fn waiter(slot: &Arc<Slot<u8>>) -> tokio::task::JoinHandle<(Option<u8>, Result<(), &'static str>)> {
    let slot = slot.clone();
    tokio::spawn(async move {
        let (kept, may_fetch) = slot.lock().await;
        (*kept, may_fetch)
    })
}

#[tokio::test]
async fn a_request_that_waited_through_a_failed_fetch_makes_none_of_its_own() {
    let slot: Arc<Slot<u8>> = Arc::default();
    let (mut fetching, may_fetch) = slot.lock().await;
    assert_eq!(may_fetch, Ok(()));
    *fetching = Some(7);
    let waiting = waiter(&slot);
    // The waiter runs until it waits on the lock.
    tokio::task::yield_now().await;
    assert_eq!(slot.tried::<()>(Err("keys_failed")), Err("keys_failed"));
    drop(fetching);
    // It may not fetch, and is told why the fetch it waited on failed; what was kept is still its to use.
    assert_eq!(waiting.await.unwrap(), (Some(7), Err("keys_failed")));
    // The next request may try again, and so may one that waited through a fetch that worked.
    let (fetching, may_fetch) = slot.lock().await;
    assert_eq!(may_fetch, Ok(()));
    let waiting = waiter(&slot);
    tokio::task::yield_now().await;
    assert_eq!(slot.tried(Ok(())), Ok(()));
    drop(fetching);
    assert_eq!(waiting.await.unwrap(), (Some(7), Ok(())));
}
