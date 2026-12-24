use super::*;

fn database(code: &str) -> DatabaseError {
    DatabaseError {
        code: code.to_owned(),
        message: "m".to_owned(),
        detail: None,
        hint: None,
    }
}

#[test]
fn only_errors_raised_on_purpose_are_shown() {
    for code in ["P0001", "PT403"] {
        assert!(database(code).is_public(), "{code}");
    }
    // A constraint's error says whose row it met: a foreign key's detail names the user's id.
    for code in [
        "23514", "23503", "23001", "23505", "42P01", "57014", "08006", "PTabc", "PT4031",
    ] {
        assert!(!database(code).is_public(), "{code}");
    }
    let hidden = AuthError::from_store(StoreError::Database(database("23503")), "Error updating user");
    assert_eq!((hidden.status, hidden.database), (500, None));
    let shown = AuthError::from_store(StoreError::Database(database("P0001")), "Error updating user");
    assert_eq!(shown.database, Some(Box::new(database("P0001"))));
}

#[test]
fn a_store_that_cannot_be_asked_now_is_told_apart_from_one_that_failed() {
    let answered = |error| {
        let told = AuthError::from_store(error, "Error updating user");
        (told.status, told.code, told.retry_after)
    };
    let away = answered(StoreError::Unavailable("no connection".to_owned()));
    assert_eq!(away, (503, Some("temporarily_unavailable"), Some(5)));
    for failed in [
        StoreError::Database(database("23503")),
        StoreError::Other("no such row".to_owned()),
    ] {
        assert_eq!(answered(failed), (500, Some("server_error"), None));
    }
}

#[test]
fn a_hook_s_refusal_is_never_under_one_of_the_crate_s_codes() {
    let answered = |code| AuthError::forbidden(code, "No").refused_by_hook();
    assert_eq!(answered("account_closed"), AuthError::forbidden("account_closed", "No"));
    for code in OWN_CODES.into_iter().filter(|code| !FAILURES.contains(code)) {
        assert_eq!(answered(code), AuthError::forbidden("hook_refused", "No"), "{code}");
    }
    // One with no code is told as any other of a hook's.
    let mut uncoded = AuthError::forbidden("account_closed", "No");
    uncoded.code = None;
    assert_eq!(uncoded.refused_by_hook(), AuthError::forbidden("hook_refused", "No"));
    // A hook that failed says so.
    for failed in [AuthError::internal("It failed"), AuthError::unavailable("It is away")] {
        assert_eq!(failed.clone().refused_by_hook(), failed);
    }
}

/// The book's list is what a client reads: the crate's own codes, and the one a hook's refusal has
/// for want of its own.
#[test]
fn the_crate_s_own_codes_are_the_book_s() {
    let book = include_str!("../../../docs/src/api.md");
    let list = book.split("`code` is what a client switches on:").nth(1).unwrap();
    let list = list.split(". ").next().unwrap();
    let mut listed: Vec<&str> = list.split('`').skip(1).step_by(2).collect();
    let mut own = [&OWN_CODES[..], &[HOOK_REFUSED]].concat();
    listed.sort_unstable();
    own.sort_unstable();
    assert_eq!(listed, own, "the book (left) and OWN_CODES (right) disagree");
}
