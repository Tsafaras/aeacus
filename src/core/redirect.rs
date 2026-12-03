//! Where a link may land, and the URLs links and their redirects are made of.

use std::net::IpAddr;

use url::Url;
use url::form_urlencoded::{Serializer, byte_serialize};

/// A pattern of the redirect allow list (a glob with `.` and `/` as separators):
/// `*` is any run of characters within a part, `**` any run at all, `?` one character of a part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern(String);

impl Pattern {
    /// Refuses what this matcher doesn't implement (classes, alternatives, escapes) rather than match it wrongly.
    pub fn new(pattern: &str) -> Result<Self, String> {
        if pattern.is_empty() || pattern.contains(['[', ']', '{', '}', '\\']) {
            return Err(format!("redirect pattern {pattern:?}: only *, ** and ? are supported"));
        }
        Ok(Self(pattern.to_owned()))
    }

    pub fn matches(&self, text: &str) -> bool {
        let (pattern, text): (Vec<char>, Vec<char>) = (self.0.chars().collect(), text.chars().collect());
        matches(&pattern, &text)
    }
}

fn is_separator(c: char) -> bool {
    c == '.' || c == '/'
}

fn matches(pattern: &[char], text: &[char]) -> bool {
    match pattern {
        [] => text.is_empty(),
        ['*', '*', rest @ ..] => (0..=text.len()).any(|taken| matches(rest, &text[taken..])),
        ['*', rest @ ..] => {
            let within = text.iter().position(|c| is_separator(*c)).unwrap_or(text.len());
            (0..=within).any(|taken| matches(rest, &text[taken..]))
        }
        ['?', rest @ ..] => text.first().is_some_and(|c| !is_separator(*c)) && matches(rest, &text[1..]),
        [c, rest @ ..] => text.first() == Some(c) && matches(rest, &text[1..]),
    }
}

fn is_localhost(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    matches!(
        host.as_str(),
        "localhost" | "127.0.0.1" | "::1" | "[::1]" | "0.0.0.0" | "::" | "[::]"
    ) || host.ends_with(".localhost")
}

/// Whether a link may land at `redirect`: on the site itself, or on a page the allow list names.
pub fn is_allowed(site_url: &str, allow_list: &[Pattern], redirect: &str) -> bool {
    let (Ok(site), Ok(target)) = (Url::parse(site_url), Url::parse(redirect)) else {
        return false;
    };
    let (Some(site_host), Some(host)) = (site.host_str(), target.host_str()) else {
        return false;
    };
    // The site: the same scheme and host, and the same port unless on loopback (RFC 8252, 7.3).
    if site_host == host
        && site.scheme() == target.scheme()
        && (site.port_or_known_default() == target.port_or_known_default() || is_localhost(host))
    {
        return true;
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(address) = bare.parse::<IpAddr>() {
        // An address as it is written, on loopback: not one spelled as a single number, in hex or octal,
        // which a URL parser reads as an address too.
        return address.is_loopback() && written_host(redirect).eq_ignore_ascii_case(host);
    }
    let without_fragment = redirect.split('#').next().unwrap_or_default();
    allow_list.iter().any(|pattern| pattern.matches(without_fragment))
}

/// The host of a URL as its text has it, before any parser's reading of it.
fn written_host(url: &str) -> &str {
    let authority = url
        .split_once("://")
        .map_or("", |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    match host.rfind(':') {
        Some(colon) if !host.ends_with(']') => &host[..colon],
        _ => host,
    }
}

/// Go's `url.QueryEscape`, near enough: a space is `+`.
pub fn query_escape(value: &str) -> String {
    byte_serialize(value.as_bytes()).collect()
}

fn encode(pairs: &[(&str, &str)]) -> String {
    let mut sorted = pairs.to_vec();
    sorted.sort();
    Serializer::new(String::new()).extend_pairs(sorted).finish()
}

/// A magic link, as written into an e-mail: where it is opened, its token, whether it confirms an
/// address, and where it lands.
pub fn action_link(issuer: &str, token: &str, confirmation: bool, redirect_to: &str) -> String {
    // A redirect already encoded by its caller is taken as it is; one with `&`, `=` or `#` is not.
    let redirect = if redirect_to.contains(['&', '=', '#']) {
        query_escape(redirect_to)
    } else {
        redirect_to.to_owned()
    };
    let confirmation = if confirmation { "&confirmation=true" } else { "" };
    format!(
        "{issuer}/magic-link/open?token={}{confirmation}&redirect_to={redirect}",
        query_escape(token)
    )
}

/// `redirect` with these parameters as its fragment and, if `in_query`, added to its query too: where a
/// link lands. Keys are sorted, as Go's `url.Values` encodes them.
pub fn landing(redirect: &str, query: &[(&str, &str)], fragment: &[(&str, &str)]) -> String {
    let (before_fragment, _) = redirect.split_once('#').unwrap_or((redirect, ""));
    let (base, held) = before_fragment.split_once('?').unwrap_or((before_fragment, ""));
    let mut landing = base.to_owned();
    if !query.is_empty() || !held.is_empty() {
        let held: Vec<(String, String)> = url::form_urlencoded::parse(held.as_bytes()).into_owned().collect();
        let mut pairs: Vec<(&str, &str)> = held
            .iter()
            .filter(|(key, _)| query.iter().all(|(set, _)| set != key))
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        pairs.extend_from_slice(query);
        landing.push('?');
        landing.push_str(&encode(&pairs));
    }
    if !fragment.is_empty() {
        landing.push('#');
        landing.push_str(&encode(fragment));
    }
    landing
}

#[cfg(test)]
mod tests {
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
            landing("http://localhost:8080", &[], &[error[0], error[1]]),
            "http://localhost:8080#error=access_denied&error_description=Email+link+is+invalid+or+has+expired"
        );
        assert_eq!(
            landing("http://x/cb?state=1&code=old#gone", &[("code", "new")], &[]),
            "http://x/cb?code=new&state=1"
        );
        assert_eq!(landing("http://x/cb", &[("code", "c")], &[]), "http://x/cb?code=c");
    }
}
