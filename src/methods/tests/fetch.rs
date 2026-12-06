#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use super::*;

#[tokio::test]
async fn a_request_that_waited_through_a_failed_fetch_makes_none_of_its_own() {
    let slot: Arc<Slot<u8>> = Arc::default();
    let fetching = slot.lock().await.unwrap();
    let waiting = tokio::spawn({
        let slot = slot.clone();
        async move { slot.lock().await.map(|kept| *kept) }
    });
    // The waiter runs until it waits on the lock.
    tokio::task::yield_now().await;
    assert_eq!(slot.tried::<()>(Err("keys_failed")), Err("keys_failed"));
    drop(fetching);
    assert_eq!(waiting.await.unwrap(), Err("keys_failed"));
    // The next request tries again, and one that waited through a fetch that worked has what it kept.
    let mut fetching = slot.lock().await.unwrap();
    let waiting = tokio::spawn({
        let slot = slot.clone();
        async move { slot.lock().await.map(|kept| *kept) }
    });
    tokio::task::yield_now().await;
    *fetching = slot.tried(Ok(Some(7))).unwrap();
    drop(fetching);
    assert_eq!(waiting.await.unwrap(), Ok(Some(7)));
}
