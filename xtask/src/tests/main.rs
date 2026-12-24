use super::{address, at_lowest, merged};

#[test]
fn doctor_asks_the_server_the_url_names_and_never_shows_its_password() {
    for (url, at) in [
        ("postgresql://aeacus:aeacus@127.0.0.1:26739/postgres", "127.0.0.1:26739"),
        (
            "postgres://me:p%40ss@db.example.test/postgres?sslmode=require",
            "db.example.test:5432",
        ),
        ("postgresql://localhost", "localhost:5432"),
        ("postgresql://me@[::1]:6000/postgres", "[::1]:6000"),
        ("postgresql://me@[::1]/postgres", "[::1]:5432"),
    ] {
        assert_eq!(address(url).as_deref(), Some(at), "{url}");
    }
    // No host named: a socket's, or no URL.
    for url in ["postgresql:///postgres?host=/tmp", "127.0.0.1:5432", ""] {
        assert_eq!(address(url), None, "{url}");
    }
}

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

#[test]
fn floors_asks_for_exactly_the_lowest_version_a_requirement_allows() {
    let lowest = |dependencies: &str| {
        let mut manifest = format!("[dependencies]\n{dependencies}").parse().unwrap();
        at_lowest(&mut manifest).map(|()| manifest)
    };
    let floors = lowest("a = \"0.9.1\"\nb = { version = \">=0.39.0, <1\", optional = true }").unwrap();
    assert_eq!(floors["dependencies"]["a"].as_str(), Some("=0.9.1"));
    assert_eq!(floors["dependencies"]["b"]["version"].as_str(), Some("=0.39.0"));
    assert_eq!(floors["dependencies"]["b"]["optional"].as_bool(), Some(true));
    // A short one is any version of its line, which is seldom true, and none to ask for.
    assert!(lowest("serde = \"1\"").is_err());
}
