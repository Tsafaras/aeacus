//! No route tells whoever has not proved who they are whether an address has a user: every route of
//! the crate's methods, and the core's, held to the rules by the harness (`crate::common::leaks`); and the
//! harness shown to catch a method that breaks them.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use crate::common::leaks::{EmailCodePart, MagicLinkPart, Part, Probe, Recording, Rule, SITUATIONS, check};
use aeacus::core::ports::Mailer;
use aeacus::core::service::Core;
use aeacus::http::{parse, respond};
use aeacus::{AuthConfig, AuthError, SignInMethod};
use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use axum::routing::{MethodRouter, post};
use serde::Deserialize;
use serde_json::{Value, json};

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: crate::common::Backend = crate::common::Backend::of(module_path!());

#[tokio::test]
async fn no_route_of_the_crate_s_methods_tells_who_has_an_account() {
    if let Some(Err(failures)) = check(BACKEND, &[&EmailCodePart, &MagicLinkPart]).await {
        panic!("{failures}");
    }
}

// --- methods that leak, which the harness must fail -------------------------------------------------------

/// Answers whether the address has a user (`/leaky/body`), or looks before answering the same to
/// everyone (`/leaky/early`).
struct Leaky {
    route: &'static str,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Asked {
    email: String,
}

async fn leaky(State(core): State<Arc<Core>>, body: Bytes) -> Response {
    let answer = async {
        let asked: Asked = parse(&body)?;
        let found = core.store.user_by_email(&asked.email).await;
        let found = found.map_err(|error| AuthError::from_store(error, "Database error finding user"))?;
        Ok(json!({"sent": true, "known": found.is_some()}))
    };
    respond(answer.await)
}

async fn early(State(core): State<Arc<Core>>, body: Bytes) -> Response {
    let answer = async {
        let asked: Asked = parse(&body)?;
        let _ = core.store.user_by_email(&asked.email).await;
        Ok(json!({"sent": true}))
    };
    respond(answer.await)
}

impl SignInMethod for Leaky {
    fn name(&self) -> &'static str {
        "leaky"
    }

    fn amr(&self) -> &'static str {
        "user"
    }

    fn settings(&self, _: &AuthConfig) -> Value {
        json!({})
    }

    fn routes(self: Arc<Self>, core: Arc<Core>) -> Vec<(&'static str, MethodRouter)> {
        let route = if self.route == "/leaky/body" {
            post(leaky)
        } else {
            post(early)
        };
        vec![(self.route, route.with_state(core))]
    }
}

/// A leaky method's part: its route declared under `rule`, or under none (`declared` false).
struct LeakyPart {
    route: &'static str,
    rule: Rule,
    declared: bool,
}

impl Part for LeakyPart {
    fn method(&self, _: &Arc<Recording>, _: Arc<dyn Mailer>) -> Arc<dyn SignInMethod> {
        Arc::new(Leaky { route: self.route })
    }

    fn probes(&self, email: &str) -> Vec<Probe> {
        let probe = Probe::new(self.rule, "POST", self.route, Some(json!({"email": email})));
        if self.declared { vec![probe] } else { Vec::new() }
    }
}

/// What the harness found; None when the run has no database of the backend.
async fn failures(route: &'static str, rule: Rule, declared: bool) -> Option<String> {
    let checked = check(BACKEND, &[&LeakyPart { route, rule, declared }]).await;
    checked.map(Result::unwrap_err)
}

#[tokio::test]
async fn the_harness_fails_a_method_that_answers_differently_for_an_unknown_address() {
    // Even held to the rule of a proof, which allows the store to be asked first.
    let Some(failed) = failures("/leaky/body", Rule::Proof, true).await else {
        return;
    };
    assert!(
        failed.starts_with("POST /leaky/body (sign-up Public): answered (200"),
        "{failed}"
    );
    assert!(
        failed.contains(r#"\"known\":true"#) && failed.contains(r#"\"known\":false"#),
        "{failed}"
    );
    assert!(
        failed
            .lines()
            .all(|line| line.starts_with("POST /leaky/body (sign-up ") && line.contains("): answered")),
        "{failed}"
    );
}

#[tokio::test]
async fn the_harness_fails_a_method_that_asks_the_store_before_answering() {
    let Some(failed) = failures("/leaky/early", Rule::Shape, true).await else {
        return;
    };
    // Answered the same, and the same calls in each situation, but made before the answer: with
    // each kind of sign-up.
    assert_eq!(failed.lines().count(), 3 * SITUATIONS.len(), "{failed}");
    for sign_up in ["Public", "Invitation", "Off"] {
        let said =
            format!(r#"POST /leaky/early (sign-up {sign_up}): the store was asked ["user_by_email"] before answering"#);
        assert_eq!(
            failed.lines().filter(|line| line.starts_with(&said)).count(),
            SITUATIONS.len(),
            "{failed}"
        );
    }
}

#[tokio::test]
async fn the_harness_fails_a_route_no_probe_declares() {
    let Some(failed) = failures("/leaky/early", Rule::Shape, false).await else {
        return;
    };
    assert_eq!(failed, "/leaky/early: no probe declared, so it is not checked");
}
