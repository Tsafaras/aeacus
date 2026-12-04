use chrono::TimeZone;

use super::*;

#[test]
fn times_are_written_as_go_writes_them() {
    let at = Utc.with_ymd_and_hms(2026, 11, 11, 19, 33, 15).single();
    let Some(at) = at else { return };
    assert_eq!(format_time(&at), "2026-11-11T19:33:15Z");
    let micros = at + chrono::Duration::microseconds(387_620);
    assert_eq!(format_time(&micros), "2026-11-11T19:33:15.38762Z");
}
