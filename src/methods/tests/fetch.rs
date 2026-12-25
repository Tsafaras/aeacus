#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use serde_json::json;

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

#[test]
fn an_ed25519_key_is_of_32_octets_whatever_its_curve_is_called() {
    let key = |crv: &str, octets: usize| {
        let x = URL_SAFE_NO_PAD.encode(vec![7; octets]);
        right_length(&json!({"kty": "OKP", "crv": crv, "x": x}))
    };
    assert!(key("Ed25519", 32));
    for crv in ["Ed25519", "P-256"] {
        for octets in [0, 31, 33, 64] {
            assert!(!key(crv, octets), "{crv}, {octets}");
        }
    }
    // No `x`, or one that is not base64url.
    assert!(!right_length(&json!({"kty": "OKP", "crv": "Ed25519"})));
    assert!(!right_length(&json!({"kty": "OKP", "crv": "Ed25519", "x": "!"})));
    // Of another kind: not this function's to refuse.
    assert!(right_length(&json!({"kty": "EC", "crv": "P-256", "x": "", "y": ""})));
}

#[test]
fn an_rsa_key_is_of_2048_bits_or_more_its_leading_zeros_not_counted() {
    let key = |first: &[u8], more: usize| {
        let n = [first, &vec![0xff; more]].concat();
        right_length(&json!({"kty": "RSA", "e": "AQAB", "n": URL_SAFE_NO_PAD.encode(n)}))
    };
    // 2048 bits, with and without a zero octet before them, and more.
    assert!(key(&[0x80], 255));
    assert!(key(&[0, 0x80], 255));
    assert!(key(&[0x01], 256));
    // 2047 bits: in as many octets as 2048, and in one more.
    assert!(!key(&[0x7f], 255));
    assert!(!key(&[0, 0x7f], 255));
    assert!(!key(&[0xff], 127));
    assert!(!key(&[0; 256], 0));
    assert!(!key(&[], 0));
    assert!(!right_length(&json!({"kty": "RSA", "e": "AQAB"})));
}
