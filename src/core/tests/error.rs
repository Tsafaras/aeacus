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
