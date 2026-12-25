use std::convert::Infallible;

use super::*;

#[test]
fn a_code_is_six_digits_and_only_its_hash_is_kept() {
    let code = new_code().unwrap();
    assert_eq!(code.expose().len(), 6);
    assert!(code.expose().chars().all(|c| c.is_ascii_digit()));
    // SHA-256 of the request and "123456", as `sha256sum` gives it.
    let request = Secret::new("0123456789abcdef".repeat(4));
    let hashed = stored(&request, &Secret::new("123456".to_owned()));
    assert_eq!(
        hashed.expose(),
        "ca2363119e365fd12ea9a640aafd3711f4141eef01ae4603902cfdb4d16ac3f6"
    );
}

#[test]
fn a_number_that_would_favour_the_low_codes_is_thrown_away() {
    let from = |numbers: &[u32]| {
        let mut numbers = numbers.iter().copied();
        let code = code_from(|| Ok::<_, Infallible>(numbers.next().unwrap())).unwrap();
        (code.expose().clone(), numbers.count())
    };
    assert_eq!(from(&[0]), ("000000".to_owned(), 0));
    assert_eq!(from(&[123, 9]), ("000123".to_owned(), 1));
    assert_eq!(from(&[1_000_000]), ("000000".to_owned(), 0));
    // 4_294_000_000 is the largest multiple of a million a u32 holds: the 967_296 numbers from it up
    // are thrown away, or the codes 000000 to 967295 would each be likelier than the rest.
    assert_eq!(from(&[4_293_999_999]), ("999999".to_owned(), 0));
    assert_eq!(from(&[4_294_000_000, u32::MAX, 42]), ("000042".to_owned(), 0));
    // The generator failing is an error, never a code.
    assert_eq!(code_from(|| Err::<u32, _>("no entropy")).err(), Some("no entropy"));
}

#[test]
fn unsafe_settings_are_refused() {
    let good = EmailCodeSettings::default();
    assert_eq!(good.validate(), Ok(()));
    let long = EmailCodeSettings {
        lifetime: Duration::from_hours(24),
        ..good
    };
    assert!(long.validate().unwrap_err().contains("e-mailed code"));
    let lifetime = |seconds| EmailCodeSettings {
        lifetime: Duration::from_secs(seconds),
        ..good
    };
    assert_eq!(lifetime(600).validate(), Ok(()));
    assert!(lifetime(601).validate().is_err());
    for attempts in [0, 1000] {
        let settings = EmailCodeSettings { attempts, ..good };
        assert!(settings.validate().unwrap_err().contains("tries"));
    }
    let quiet = |seconds| EmailCodeSettings {
        again_quiet: Duration::from_secs(seconds),
        ..good
    };
    assert_eq!(quiet(60).validate(), Ok(()));
    assert_eq!(quiet(3600).validate(), Ok(()));
    for seconds in [59, 3601] {
        assert!(quiet(seconds).validate().unwrap_err().contains("quiet spell"));
    }
    // A template made for another e-mail.
    let template = EmailTemplate::new("Your code", "{{ link }}", &["link"]).unwrap();
    assert!(
        fits(&template, VARIABLES, &["code"])
            .unwrap_err()
            .contains("{{ link }}")
    );
    // One that sends no code.
    let template = EmailTemplate::new("Your code", "{{ email }}", VARIABLES).unwrap();
    assert!(
        fits(&template, VARIABLES, &["code"])
            .unwrap_err()
            .contains("{{ code }}")
    );
}

/// Codes from the operating system's generator: every digit in every place about a tenth of the time.
#[test]
fn codes_are_spread_evenly_over_their_digits() {
    const CODES: usize = 60_000;
    let mut seen = [[0usize; 10]; 6];
    let mut distinct = std::collections::HashSet::new();
    for _ in 0..CODES {
        let code = new_code().unwrap();
        for (place, digit) in code.expose().bytes().enumerate() {
            seen[place][usize::from(digit - b'0')] += 1;
        }
        distinct.insert(code.expose().clone());
    }
    // Expected 6000 each, with a standard deviation of 73: 600 off is not chance.
    for (place, digits) in seen.iter().enumerate() {
        for (digit, count) in digits.iter().enumerate() {
            assert!((5400..=6600).contains(count), "digit {digit} in place {place}: {count}");
        }
    }
    // 60 000 draws from a million codes repeat about 1 750 times; a generator stuck on few codes would
    // repeat far more.
    assert!(distinct.len() > 57_000, "{}", distinct.len());
}
