use super::super::tests::{holds, unhex};
use super::*;

/// Whether the bytes are one item and nothing else.
fn one(bytes: &[u8]) -> bool {
    let mut reader = Reader(bytes);
    reader.item().is_some_and(|item| item == bytes) && reader.end().is_some()
}

/// Many of these are of RFC 8949 appendix A.
#[test]
fn an_item_in_the_canonical_form_is_read_whole() {
    for good in [
        "00 17 1818 18ff 190100 1a00010000 1b0000000100000000 1bffffffffffffffff",
        "20 37 3818 38ff 390100 3a00010000 3b0000000100000000 3bffffffffffffffff",
        "f4 f5 f6 f7 f90000 f97e00 fa47c35000 fb3ff199999999999a",
        "40 4401020304 60 6449455446 62c3bc",
        "80 83010203 8301820203820405 a0 a26161016162820203",
        // Keys in order: a lower type first (256, then "a"), then a shorter one, then a lower byte.
        "a2190100006161f6 a3000017001818f6 a2616200626161f6 a2616100616200",
        // Four levels.
        "8181818100 a100a100a100a10000 81a1008140",
    ] {
        for good in good.split(' ') {
            holds(&unhex(good), one);
        }
    }
}

#[test]
fn an_item_in_any_other_form_is_refused() {
    for (what, refused) in [
        (
            "an integer larger than it needs to be",
            "1800 1817 3817 1900ff 1a0000ffff 1b00000000ffffffff 3900ff",
        ),
        ("a length larger than it needs to be", "580100 780161 980100 b8010000"),
        ("a length left open", "5fff 5f4100ff 7fff 9fff bfff ff"),
        ("a head that means nothing", "1c 1d 1e 1f 3c 5c 7c 9c bc fc fd fe"),
        ("a simple value with no meaning", "e0 f3 f818 f820 f8ff"),
        ("a tag", "c000 c11a514b67b0 d81800"),
        ("text that is none", "61ff 62c328"),
        (
            "keys out of order",
            "a201000000 a26161f619010000 a21818000100 a2626161006162f6 a2616200616100",
        ),
        ("a key given twice", "a201000100 a2616100616100 a3000001000100"),
        ("five levels", "8181818180 81818181a0 a100a100a100a100a0"),
        (
            "more than there is",
            "5affffffff 5bffffffffffffffff 7bffffffffffffffff 9bffffffffffffffff bbffffffffffffffff",
        ),
    ] {
        for refused in refused.split(' ') {
            assert!(!one(&unhex(refused)), "{what}: {refused}");
        }
    }
}

#[test]
fn what_is_asked_for_is_read_and_nothing_in_its_place() {
    let bytes = unhex("a161613903e74301020300");
    let mut reader = Reader(&bytes);
    assert_eq!(reader.map(), Some(1));
    assert!(reader.end().is_none());
    assert_eq!(reader.says("a"), Some(()));
    assert_eq!(reader.integer(), Some(-1000));
    assert_eq!(reader.bytes(), Some(&[1, 2, 3][..]));
    assert_eq!(reader.is(0), Some(()));
    assert!(reader.end().is_some());

    let reads = |hex: &str| {
        let bytes = unhex(hex);
        [
            Reader(&bytes).integer().is_some(),
            Reader(&bytes).bytes().is_some(),
            Reader(&bytes).text().is_some(),
            Reader(&bytes).map().is_some(),
        ]
    };
    for (integer, value) in [("1b7fffffffffffffff", i64::MAX), ("3b7fffffffffffffff", i64::MIN)] {
        assert_eq!(Reader(&unhex(integer)).integer(), Some(value));
        assert_eq!(reads(integer), [true, false, false, false]);
    }
    assert_eq!(reads("4161"), [false, true, false, false]);
    assert_eq!(reads("6161"), [false, false, true, false]);
    assert_eq!(reads("a0"), [false, false, false, true]);
    // An array, a boolean, nothing, text that is none, and an integer that no `i64` is.
    for none in ["80", "f5", "", "61ff", "1b8000000000000000", "3b8000000000000000"] {
        assert_eq!(reads(none), [false; 4], "{none}");
    }
    assert!(Reader(&unhex("01")).is(2).is_none());
    assert!(Reader(&unhex("6161")).says("b").is_none());
}
