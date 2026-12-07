use super::*;

#[test]
fn addresses_are_checked_and_lowered() {
    assert_eq!(email("Maria@Example.TEST").unwrap(), "maria@example.test");
    for bad in [
        "",
        "no-at",
        "@example.test",
        "a@",
        "a b@example.test",
        "a@b@c",
        "a@example.test\r\nBcc: x@y.z",
    ] {
        assert!(email(bad).is_err(), "{bad:?}");
    }
    assert!(email(&format!("{}@example.test", "a".repeat(250))).is_err());
}

#[test]
fn pkce_is_a_challenge_with_s256_always() {
    let challenge = || Some(Secret::new("c".repeat(43)));
    assert!(pkce(challenge(), Some("S256".to_owned())).is_ok());
    assert!(pkce(None, None).is_err());
    assert!(pkce(challenge(), None).is_err());
    assert!(pkce(None, Some("S256".to_owned())).is_err());
    assert!(pkce(challenge(), Some("plain".to_owned())).is_err());
    // RFC 7636 section 4.3's value exactly: no other case.
    for other in ["s256", "S256 ", "sha256"] {
        assert!(pkce(challenge(), Some(other.to_owned())).is_err(), "{other}");
    }
    assert!(pkce(Some(Secret::new("short".to_owned())), Some("S256".to_owned())).is_err());
    assert!(pkce(Some(Secret::new("!".repeat(43))), Some("S256".to_owned())).is_err());
}

#[test]
fn a_role_is_a_plain_word_or_none() {
    assert_eq!(role(None).unwrap(), None);
    assert_eq!(role(Some(String::new())).unwrap(), None);
    assert_eq!(
        role(Some("student_2".to_owned())).unwrap().as_deref(),
        Some("student_2")
    );
    for bad in ["Teacher!", "a b", &"a".repeat(65)] {
        assert!(role(Some(bad.to_owned())).is_err(), "{bad}");
    }
}

#[test]
fn roles_are_a_few_plain_words_each_once_in_order() {
    let given = ["editor", "admin", "editor"].map(str::to_owned).to_vec();
    assert_eq!(roles(given).unwrap(), ["admin", "editor"]);
    assert_eq!(roles(Vec::new()).unwrap(), Vec::<String>::new());
    for bad in [vec![String::new()], vec!["Admin".to_owned()], vec!["a".to_owned(); 17]] {
        assert!(roles(bad).is_err());
    }
}
