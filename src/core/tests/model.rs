use super::*;

#[test]
fn times_are_written_as_go_writes_them() {
    let at = Timestamp::new(1_794_425_595, 0).unwrap();
    assert_eq!(at.to_string(), "2026-11-11T19:33:15Z");
    let micros = Timestamp::new(1_794_425_595, 387_620_000).unwrap();
    assert_eq!(micros.to_string(), "2026-11-11T19:33:15.38762Z");
}
