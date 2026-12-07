use super::*;

#[test]
fn a_ban_s_length_is_a_duration() {
    assert_eq!(parse_duration("1h"), Some(Duration::hours(1)));
    assert_eq!(parse_duration("1h30m"), Some(Duration::minutes(90)));
    assert_eq!(parse_duration("2.5s"), Some(Duration::milliseconds(2500)));
    assert_eq!(parse_duration("0s"), Some(Duration::zero()));
    for bad in ["", "1", "h", "1d", "forever", "1h-"] {
        assert_eq!(parse_duration(bad), None, "{bad:?}");
    }
    // Parsed, but past the calendar's end from now: the ban refuses it.
    assert!(parse_duration("100000000000h").is_some());
}
