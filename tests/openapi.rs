//! `openapi.json` describes the API: the router and the description agree on every method and path.
//! No database is needed: the service is made on a pool that never connects, and the routes are told
//! apart by the router alone (a method a path doesn't have is a 405).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use aeacus::core::ports::Mailer;
use aeacus::core::template::EmailTemplate;
use aeacus::methods::totp::{Totp, TotpKeys, TotpSettings};
use aeacus::methods::{email_code, magic_link};
use aeacus::store::postgres::PgStore;
use aeacus::{
    AuthConfig, AuthService, EmailCode, EmailCodeSettings, JwkKeys, MagicLink, MagicLinkSettings, Oidc, OidcSettings,
    PasskeySettings, Passkeys, Provider, Secret, SignInMethod,
};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::*;
use serde_json::Value;
use tower::ServiceExt;

const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

#[tokio::test]
async fn the_description_and_the_router_have_the_same_routes() {
    let spec: Value = serde_json::from_str(include_str!("../openapi.json")).unwrap();
    assert_eq!(spec["openapi"], "3.1.0");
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
    let options = sqlx::postgres::PgPoolOptions::new().acquire_timeout(Duration::from_millis(200));
    let pool = options.connect_lazy("postgresql://nobody@127.0.0.1:1/none").unwrap();
    let store = Arc::new(PgStore::new(pool));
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
        Arc::new(oidc.unwrap()),
    ];
    let keys = JwkKeys::from_json(&Secret::new(JWKS.to_owned()), None).unwrap();
    let totp_keys = TotpKeys::new(vec![("test".to_owned(), Secret::new([0; 32]))]).unwrap();
    let totp = Totp::new(store.clone(), totp_keys, TotpSettings::new("Test")).unwrap();
    let service = AuthService::builder(AuthConfig::new(ISSUER, SITE, AUDIENCE))
        .second_step(Arc::new(totp))
        .store(store)
        .methods(methods)
        .keys(Arc::new(keys))
        .background(Arc::new(Later::default()))
        .notice(notice(mailer))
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
