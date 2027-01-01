use super::*;

#[test]
fn a_ban_s_length_is_a_duration() {
    assert_eq!(parse_duration("1h"), Some(Duration::from_hours(1)));
    assert_eq!(parse_duration("1h30m"), Some(Duration::from_mins(90)));
    assert_eq!(parse_duration("2.5s"), Some(Duration::from_millis(2500)));
    assert_eq!(parse_duration("0s"), Some(Duration::ZERO));
    for bad in ["", "1", "h", "1d", "forever", "1h-"] {
        assert_eq!(parse_duration(bad), None, "{bad:?}");
    }
    // Parsed, but past the calendar's end from now: the ban refuses it.
    assert!(parse_duration("100000000000h").is_some());
}
