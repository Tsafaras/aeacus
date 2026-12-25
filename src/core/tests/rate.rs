use super::*;

#[test]
fn at_most_the_setting_in_any_hour() {
    let limiter = EmailLimiter::new(3);
    let start = Timestamp::now();
    let at = |minutes| start + Duration::from_mins(minutes);
    assert!(limiter.allow(at(0)));
    assert!(limiter.allow(at(0)));
    assert!(limiter.allow(at(30)));
    assert!(!limiter.allow(at(59)));
    // An hour after the first two, both come back; the third, an hour after its own.
    assert!(limiter.allow(at(60)));
    assert!(limiter.allow(at(60)));
    assert!(!limiter.allow(at(61)));
    assert!(limiter.allow(at(90)));
    assert!(!limiter.allow(at(90)));
    // Idle for hours: the whole setting again, never more.
    for _ in 0..3 {
        assert!(limiter.allow(at(600)));
    }
    assert!(!limiter.allow(at(600)));
    assert!(!EmailLimiter::new(0).allow(start));
}

#[test]
fn an_e_mail_given_back_can_be_taken_again() {
    let limiter = EmailLimiter::new(1);
    let start = Timestamp::now();
    assert!(limiter.allow(start));
    limiter.give_back(start);
    assert!(limiter.allow(start));
    assert!(!limiter.allow(start));
    // What was never taken is not given back.
    limiter.give_back(start + Duration::from_mins(1));
    assert!(!limiter.allow(start));
}

#[test]
fn a_refusal_says_when_the_window_has_room() {
    let limiter = EmailLimiter::new(2);
    let start = Timestamp::now();
    let at = |minutes| start + Duration::from_mins(minutes);
    assert_eq!(limiter.take(at(0)), Ok(()));
    assert_eq!(limiter.take(at(20)), Ok(()));
    assert_eq!(limiter.take(at(45)), Err(Duration::from_mins(15)));
    assert_eq!(limiter.take(at(60)), Ok(()));
    assert_eq!(limiter.take(at(61)), Err(Duration::from_mins(19)));
    assert_eq!(EmailLimiter::new(0).take(start), Err(Duration::from_hours(1)));
}
