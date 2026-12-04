use super::*;

fn patterns(list: &[&str]) -> Vec<Pattern> {
    list.iter().map(|pattern| Pattern::new(pattern).unwrap()).collect()
}

#[test]
fn patterns_match_as_globs_with_parts() {
    let any_port = Pattern::new("http://localhost:*/**").unwrap();
    assert!(any_port.matches("http://localhost:8080/auth/callback"));
    assert!(any_port.matches("http://localhost:3000/"));
    assert!(!any_port.matches("http://localhost.evil.example:80/x"));
    assert!(!any_port.matches("https://localhost:8080/x"));
    let one_part = Pattern::new("https://*.example.com/app").unwrap();
    assert!(one_part.matches("https://a.example.com/app"));
    assert!(!one_part.matches("https://a.b.example.com/app"));
    assert!(!one_part.matches("https://evil.com/.example.com/app"));
    assert!(Pattern::new("app://call?ack").unwrap().matches("app://callback"));
    assert!(Pattern::new("https://[a-z].example").is_err());
}

#[test]
fn a_link_lands_on_the_site_or_an_allowed_page_only() {
    let site = "http://localhost:8080";
    let list = patterns(&["https://app.example.com/**", "myapp://callback"]);
    for allowed in [
        "http://localhost:8080/auth/callback",
        "http://localhost:51234/auth/callback", // the site on loopback, any port
        "https://app.example.com/auth/callback",
        "https://app.example.com/auth/callback#fragment",
        "http://127.0.0.1:9000/x",
        "http://[::1]:9000/x",
        "myapp://callback",
    ] {
        assert!(is_allowed(site, &list, allowed), "{allowed}");
    }
    for refused in [
        "",
        "https://elsewhere.example/auth/callback",
        "https://app.example.com.evil.example/auth/callback",
        "http://2130706433/x",
        "http://0x7f.1/x",
        "http://user@2130706433:80/x",
        "http://10.0.0.1/x",
        "javascript:alert(1)",
        "//elsewhere.example",
        "/relative",
    ] {
        assert!(!is_allowed(site, &list, refused), "{refused}");
    }
    assert!(!is_allowed(
        "https://app.example.com",
        &[],
        "https://app.example.com:8443/x"
    ));
}

#[test]
fn links_and_landings_are_written_as_clients_expect() {
    assert_eq!(
        action_link(
            "https://a.example/auth/v1",
            "pkce_abc",
            false,
            "http://localhost:8080/auth/callback"
        ),
        "https://a.example/auth/v1/magic-link/open?token=pkce_abc&redirect_to=http://localhost:8080/auth/callback"
    );
    assert_eq!(
        action_link("i", "t", true, "http://x/?a=b"),
        "i/magic-link/open?token=t&confirmation=true&redirect_to=http%3A%2F%2Fx%2F%3Fa%3Db"
    );
    let error = [
        ("error", "access_denied"),
        ("error_description", "Email link is invalid or has expired"),
    ];
    assert_eq!(
        landing("http://localhost:8080", &error),
        "http://localhost:8080?error=access_denied&error_description=Email+link+is+invalid+or+has+expired"
    );
    assert_eq!(
        landing("http://x/cb?state=1&code=old#gone", &[("code", "new")]),
        "http://x/cb?code=new&state=1"
    );
    assert_eq!(landing("http://x/cb", &[("code", "c")]), "http://x/cb?code=c");
}
