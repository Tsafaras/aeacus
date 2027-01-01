use super::*;

#[test]
fn a_next_run_past_the_last_time_there_is_is_held_to_it() {
    let config = AuthConfig::new(
        "https://example.com/auth/v1",
        "https://example.com",
        "https://api.example.com",
    );
    let written_before = Timestamp::MAX - config.audit_retention;
    let rules = rules(&config, Timestamp::now(), Duration::MAX);
    assert!(rules.contains(&Expired::AuditEntries { written_before }));
}
