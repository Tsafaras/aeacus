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
