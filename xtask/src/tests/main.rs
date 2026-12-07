use super::merged;

#[test]
fn init_keeps_old_values_and_moves_what_is_extra_to_the_end() {
    let example = "# Services.\nDATABASE_URL=example\n\n# Optional.\nGITHUB_CLIENT_ID=\n";
    let old = "# mine\nEXTRA=1\nDATABASE_URL=kept=with=equals\nGITHUB_CLIENT_ID=\n";
    assert_eq!(
        merged(example, old),
        "# Services.\nDATABASE_URL=kept=with=equals\n\n# Optional.\nGITHUB_CLIENT_ID=\n\n# Not in .env.example.\nEXTRA=1\n"
    );
    // Nothing held yet: the example as it is. Run again, nothing changes.
    assert_eq!(merged(example, ""), example);
    let once = merged(example, old);
    assert_eq!(merged(example, &once), once);
}
