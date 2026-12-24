//! `openapi.json` describes the API: the router and the description agree on every method and path, and
//! the crate and the description on the crate's own codes.
//! No database is needed: the service is made on a pool that never connects, and the routes are told
//! apart by the router alone (a method a path doesn't have is a 405).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::common::*;
use aeacus::core::ports::Mailer;
use aeacus::core::service::Required;
use aeacus::core::template::EmailTemplate;
use aeacus::methods::totp::{Totp, TotpKeys, TotpSettings};
use aeacus::methods::{email_code, magic_link};
use aeacus::{
    AuthConfig, AuthService, ClientSettings, Clients, EmailCode, EmailCodeSettings, JwkKeys, MagicLink,
    MagicLinkSettings, Oidc, OidcSettings, PasskeySettings, Passkeys, Provider, Secret, SignInMethod,
};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::Value;
use tower::ServiceExt;

const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

/// A code the description leaves out is the claims hook's to a client's generated types. The crate's list
/// is no public item, so it is read from its source.
#[test]
fn the_description_lists_the_crate_s_own_codes() {
    let spec: Value = serde_json::from_str(include_str!("../../openapi.json")).unwrap();
    let described = &spec["components"]["schemas"]["Problem"]["properties"]["code"]["anyOf"][0]["enum"];
    let mut described: Vec<&str> = described
        .as_array()
        .unwrap()
        .iter()
        .map(|code| code.as_str().unwrap())
        .collect();
    let source = include_str!("../../src/core/error.rs");
    let list = source.split("const OWN_CODES: ").nth(1).unwrap();
    let list = list.split("];").next().unwrap();
    let mut own: Vec<&str> = list.split('"').skip(1).step_by(2).collect();
    // The crate's word for a hook's refusal with no code of its own: described, and not on the list, since
    // a hook may say it.
    own.push("hook_refused");
    described.sort_unstable();
    own.sort_unstable();
    assert_eq!(described, own, "openapi.json (left) and OWN_CODES (right) disagree");
}

#[tokio::test]
async fn the_description_and_the_router_have_the_same_routes() {
    let spec: Value = serde_json::from_str(include_str!("../../openapi.json")).unwrap();
    assert_eq!(spec["openapi"], "3.1.0");
    // A name defined twice is one schema lost: a JSON parser keeps the last.
    for name in spec["components"]["schemas"].as_object().unwrap().keys() {
        let defined = format!("\n      \"{name}\": {{");
        let schemas = include_str!("../../openapi.json")
            .split("\n    \"schemas\": {")
            .nth(1)
            .unwrap();
        let times = schemas.split("\n    }").next().unwrap().matches(&defined).count();
        assert_eq!(times, 1, "the schema {name} is defined {times} times");
    }
    let described: BTreeSet<(String, String)> = spec["paths"]
        .as_object()
        .unwrap()
        .iter()
        .flat_map(|(path, operations)| {
            let operations = operations.as_object().unwrap();
            METHODS
                .into_iter()
                .filter(|method| operations.contains_key(&method.to_lowercase()))
                .map(|method| (method.to_owned(), path.clone()))
                .collect::<Vec<_>>()
        })
        .collect();

    // Every method of the crate on, and the second step, on a store that is never reached.
    let store = Arc::new(unreached_store());
    let mailer: Arc<dyn Mailer> = Arc::new(Outbox::default());
    let template = |body, variables| EmailTemplate::new("E-mail", body, variables).unwrap();
    let code = EmailCode::new(
        store.clone(),
        mailer.clone(),
        template("{{ code }}", email_code::VARIABLES),
        EmailCodeSettings::default(),
    )
    .unwrap();
    let link = MagicLink::new(
        store.clone(),
        mailer.clone(),
        template("{{ link }}", magic_link::VARIABLES),
        template("{{ link }}", magic_link::VARIABLES),
        MagicLinkSettings::default(),
    )
    .unwrap();
    let passkeys = Passkeys::new(store.clone(), PasskeySettings::new("localhost", &[SITE])).unwrap();
    let oidc = Oidc::new(
        store.clone(),
        OidcSettings::new(vec![Provider::google("id", Secret::new("s".to_owned()))]),
    );
    let methods: Vec<Arc<dyn SignInMethod>> = vec![
        Arc::new(code),
        Arc::new(link),
        Arc::new(passkeys),
        // With a host's answer to a landing, for the two routes that hold the verifier for a browser.
        Arc::new(oidc.unwrap().landing(Arc::new(crate::common::provider::Host))),
        Arc::new(Clients::new(store.clone(), ClientSettings::new(&["read"])).unwrap()),
    ];
    let keys = JwkKeys::from_json(&Secret::new(JWKS.to_owned()), None).unwrap();
    let totp_keys = TotpKeys::new(vec![("test".to_owned(), Secret::new([0; 32]))]).unwrap();
    let totp = Totp::new(store.clone(), totp_keys, TotpSettings::new("Test")).unwrap();
    let required = Required {
        store,
        keys: Arc::new(keys),
        background: Arc::new(Later::default()),
        notice: notice(mailer),
    };
    let service = AuthService::builder(AuthConfig::new(ISSUER, SITE, AUDIENCE), required)
        .second_step(Arc::new(totp))
        .methods(methods)
        .build()
        .unwrap();
    let service = Arc::new(service);
    let router = aeacus::http::router(service.clone());

    // Each path the router has, with each method it answers there.
    let mut routed = BTreeSet::new();
    for (path, _) in aeacus::http::routes(service) {
        let concrete = path
            .replace("{id}", "00000000-0000-4000-8000-000000000001")
            .replace("{identity}", "00000000-0000-4000-8000-000000000002")
            .replace("{client}", "00000000-0000-4000-8000-000000000003")
            .replace("{provider}", "google");
        for method in METHODS {
            let request = Request::builder()
                .method(method)
                .uri(&concrete)
                .body(Body::from("{}"))
                .unwrap();
            let status = router.clone().oneshot(request).await.unwrap().status();
            assert_ne!(
                status,
                StatusCode::NOT_FOUND,
                "{method} {path}: a path of the router is a 404"
            );
            if status != StatusCode::METHOD_NOT_ALLOWED {
                routed.insert((method.to_owned(), path.to_owned()));
            }
        }
    }
    assert_eq!(routed, described, "the router (left) and openapi.json (right) disagree");
}
