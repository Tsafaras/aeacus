//! Tokens made by hand, each good but for one thing in its form: what no library's `encode` makes, and
//! what whoever checks a token refuses.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey};
use serde_json::{Value, json};

pub fn encoded(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// What is signed (RFC 7515 section 5.1, step 5), as it stands, with its signature.
pub fn compact(input: &str, key: &EncodingKey, algorithm: Algorithm) -> String {
    let signature = jsonwebtoken::crypto::sign(input.as_bytes(), key, algorithm).unwrap();
    format!("{input}.{signature}")
}

/// A token that is taken, and those that are not: each what the first is but for the thing it is named by,
/// with why, `malformed`, `wrong_algorithm` or `bad_signature`, and signed over just what it says but for the
/// last.
///
/// The header has an `alg` of `ES256`, a `kid` and a `typ`; the claims have a `sub`, `iss`, `aud`, `exp`
/// and `nbf`.
pub fn tokens(header: &Value, claims: &Value, key: &EncodingKey) -> (String, Vec<(String, &'static str, String)>) {
    let token = |header: &[u8], claims: &[u8]| {
        let input = format!("{}.{}", encoded(header), encoded(claims));
        compact(&input, key, Algorithm::ES256)
    };
    // Every other parameter of RFC 7515 section 4.1 but `crit`, once: none has a say in a token's key.
    let stranger = &serde_json::from_str::<Value>(super::STRANGER_JWKS).unwrap()[0];
    let mut header = header.clone();
    for (name, value) in [
        ("cty", json!("json")),
        ("jku", json!("https://keys.example.test/jwks")),
        (
            "jwk",
            json!({"kty": "EC", "crv": "P-256", "x": stranger["x"], "y": stranger["y"]}),
        ),
        ("x5u", json!("https://keys.example.test/x5u")),
        ("x5c", json!(["AA=="])),
        ("x5t", json!("AA")),
        ("x5t#S256", json!("AA")),
    ] {
        header[name] = value;
    }
    let (head, said) = (roomy(&header), roomy(claims));
    let good = token(head.as_bytes(), said.as_bytes());
    let mut malformed: Vec<(String, String)> = Vec::new();

    let mut headers = vec![
        ("a header that is a list".to_owned(), "[]".to_owned()),
        ("two headers".to_owned(), format!("{header}{{}}")),
        ("no `alg`".to_owned(), without(&header, "alg").to_string()),
    ];
    // Section 4.1.11: a `crit` names what its reader has to understand, and is neither empty nor of what
    // the header does not have. With `b64` false (RFC 7797 section 3) the claims are not in base64url.
    for more in [
        r#""crit":["exp"]"#,
        r#""crit":[]"#,
        r#""crit":1"#,
        r#""crit":["b64"]"#,
        r#""crit":["b64"],"b64":false"#,
    ] {
        headers.push((more.to_owned(), and(&header, more)));
    }
    // Section 4: a parameter's name is there once.
    for (name, value) in header.as_object().unwrap() {
        let again = and(&header, &format!("{}:{value}", json!(name)));
        headers.push((format!("`{name}` twice"), again));
    }
    // Sections 4.1.1, 4.1.4 and 4.1.9: a text each. The others are not read, and ignored (section 4).
    for name in ["alg", "kid", "typ"] {
        headers.push((format!("`{name}` a number"), with(&header, name, json!(1)).to_string()));
    }
    let of_headers = headers
        .into_iter()
        .map(|(case, header)| (case, token(header.as_bytes(), said.as_bytes())));
    malformed.extend(of_headers);
    // RFC 8725 section 3.1: any `alg` but the key's, which is a name in its own case (RFC 7515 section 4.1.1).
    let wrong_algorithm = ["none", "None", "es256", "ES512"].map(|alg| {
        let header = with(&header, "alg", json!(alg)).to_string();
        let token = token(header.as_bytes(), said.as_bytes());
        (format!("`alg` {alg}"), "wrong_algorithm", token)
    });

    // RFC 7519 section 7.2, step 10: the claims are one JSON object, in UTF-8.
    let mut latin = and(claims, r#""name":"?""#).into_bytes();
    let at = latin.iter().rposition(|byte| *byte == b'?').unwrap();
    latin[at] = 0xe9;
    let mut all = vec![
        ("claims that are a list".to_owned(), b"[]".to_vec()),
        ("claims that are a text".to_owned(), br#""claims""#.to_vec()),
        ("claims twice".to_owned(), format!("{claims}{claims}").into_bytes()),
        ("claims in Latin-1".to_owned(), latin),
    ];
    // Section 4: a claim's name is there once.
    for name in ["sub", "iss", "aud", "exp", "nbf"] {
        let again = and(claims, &format!("{}:{}", json!(name), claims[name]));
        all.push((format!("`{name}` twice"), again.into_bytes()));
    }
    for name in ["sub", "exp", "nbf"] {
        let list = with(claims, name, json!([claims[name]])).to_string();
        all.push((format!("`{name}` a list"), list.into_bytes()));
    }
    let of_claims = all
        .into_iter()
        .map(|(case, claims)| (case, token(head.as_bytes(), &claims)));
    malformed.extend(of_claims);

    // Section 7.1 of RFC 7515: three parts, and each (section 5.2, steps 2 and 7) base64url with nothing
    // else in it: no padding, no space, and no bit that says nothing (RFC 4648 section 3.5).
    let parts = [encoded(&head), encoded(&said)];
    malformed.push(("two parts".to_owned(), parts.join(".")));
    malformed.push(("four parts".to_owned(), format!("{good}.AA")));
    type Change = fn(&str) -> String;
    let changes: [(&str, Change); 3] = [
        ("padding", |part| format!("{part}==")),
        ("a space", |part| format!("{part} ")),
        ("spare bits", |part| {
            let (rest, last) = part.split_at(part.len() - 1);
            let next = match last {
                "A" => "B",
                "Q" => "R",
                "g" => "h",
                "w" => "x",
                _ => panic!("{part} has no spare bits"),
            };
            format!("{rest}{next}")
        }),
    ];
    for (what, change) in changes {
        let head = format!("{}.{}", change(&parts[0]), parts[1]);
        let said = format!("{}.{}", parts[0], change(&parts[1]));
        malformed.push((format!("{what} in the header"), compact(&head, key, Algorithm::ES256)));
        malformed.push((format!("{what} in the claims"), compact(&said, key, Algorithm::ES256)));
        malformed.push((format!("{what} in the signature"), change(&good)));
    }

    // RFC 7518 section 3.4: the signature is R and S, of 32 octets each. RFC 6090 section 5.4.3: neither
    // is zero.
    let input = parts.join(".");
    let signature = URL_SAFE_NO_PAD.decode(&good[input.len() + 1..]).unwrap();
    let (r, s) = signature.split_at(32);
    let zero = [0; 32];
    let bad_signature = [
        ("no signature", Vec::new()),
        ("63 octets", signature[..63].to_vec()),
        ("65 octets", [&signature, &[0][..]].concat()),
        ("a zero R", [&zero, s].concat()),
        ("a zero S", [r, &zero].concat()),
        ("nothing but zeros", [zero, zero].concat()),
    ];
    let bad_signature = bad_signature.map(|(case, signature)| (case, format!("{input}.{}", encoded(signature))));
    // The signature is checked before the claims are read: these are malformed too, and that is not said.
    let twice = and(claims, &format!("\"sub\":{}", claims["sub"]));
    let unread = format!("{}.{}.{}", parts[0], encoded(twice), encoded(&signature));
    let unread = ("`sub` twice, that nobody signed", unread);

    let malformed = malformed.into_iter().map(|(case, token)| (case, "malformed", token));
    let bad_signature = bad_signature.into_iter().chain([unread]);
    let bad_signature = bad_signature.map(|(case, token)| (case.to_owned(), "bad_signature", token));
    (good, malformed.chain(wrong_algorithm).chain(bad_signature).collect())
}

/// An object's text with spaces after it, of a length whose base64url has spare bits.
fn roomy(object: &Value) -> String {
    let mut text = object.to_string();
    while text.len() % 3 != 1 {
        text.push(' ');
    }
    text
}

/// An object's text with one more member at its end.
fn and(object: &Value, member: &str) -> String {
    let text = object.to_string();
    format!("{},{member}}}", text.strip_suffix('}').unwrap())
}

fn with(object: &Value, name: &str, value: Value) -> Value {
    let mut object = object.clone();
    object[name] = value;
    object
}

fn without(object: &Value, name: &str) -> Value {
    let mut object = object.clone();
    object.as_object_mut().unwrap().remove(name);
    object
}
