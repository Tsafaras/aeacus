use super::*;

#[test]
fn only_a_plain_name_is_written_into_the_statement() {
    for good in ["public.aeacus_access_token_hook", "app._hook2"] {
        assert!(is_identifier(good.split_once('.').unwrap().0) && is_identifier(good.split_once('.').unwrap().1));
    }
    for bad in [
        "hook",
        "public.hook; DROP TABLE users",
        "public.\"x\"",
        "Public.Hook",
        "a.b.c",
        ".x",
        "x.",
        "1a.b",
    ] {
        let valid = bad
            .split_once('.')
            .is_some_and(|(schema, name)| is_identifier(schema) && is_identifier(name));
        assert!(!valid, "{bad}");
    }
}

fn refused(error: Value) -> (u16, Option<&'static str>, String) {
    let refused = refusal(&json!({ "error": error })).unwrap();
    (refused.status, refused.code, refused.message)
}

#[test]
fn a_refusal_has_the_code_its_hook_named() {
    let named = refused(json!({"status": 403, "message": "Suspended", "code": "account_suspended"}));
    assert_eq!(named, (403, Some("account_suspended"), "Suspended".to_owned()));
    // The same again: kept once.
    let again = refused(json!({"message": "Suspended", "code": "account_suspended"}));
    assert_eq!((again.0, again.1.map(str::as_ptr)), (500, named.1.map(str::as_ptr)));
    assert!(refusal(&json!({"claims": {}})).is_none());
}

#[test]
fn a_refusal_with_no_code_it_may_have_is_hook_refused() {
    let unnamed = refused(json!({"status": 403, "message": "No"}));
    assert_eq!(unnamed.1, Some("hook_refused"));
    let long = "a".repeat(MAX_CODE_LENGTH + 1);
    // Not a plain name, or one of the crate's own.
    for code in [
        json!(null),
        json!(7),
        json!(""),
        json!("Not a code"),
        json!(long),
        json!("hook_refused"),
        json!("invalid_request"),
        json!("refresh_token_invalid"),
    ] {
        let refused = refused(json!({"status": 403, "message": "No", "code": code}));
        assert_eq!(refused.1, Some("hook_refused"), "{code}");
    }
}

/// The book's list is what a client reads: a code added to it is the crate's own here too.
#[test]
fn the_crate_s_own_codes_are_the_book_s() {
    let book = include_str!("../../../../docs/src/api.md");
    let list = book.split("`code` is what a client switches on:").nth(1).unwrap();
    let list = list.split(". ").next().unwrap();
    let codes: Vec<&str> = list.split('`').skip(1).step_by(2).collect();
    assert!(codes.len() > 30);
    for code in codes.into_iter().filter(|code| *code != REFUSED) {
        assert!(OWN.contains(&code), "{code}");
    }
}
