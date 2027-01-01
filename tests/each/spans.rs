//! What a host application that traces its requests sees of this crate: an operation as a span, each
//! statement it runs as a span under it, and nothing in either that a statement was given. In the
//! binary of `logs.rs`, by the subscriber it sets for the whole process: one of a test's own thread
//! is not that of the thread a statement runs on, and a process takes one for all.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::harness;

use crate::common::*;
use aeacus::Secret;
use aeacus::core::secret::sha256_hex;
use aeacus::store::Users;
use aeacus::store::sqlite::{self, SqliteStore};
use serde_json::json;
use tracing::Instrument;
use uuid::Uuid;

/// The backend this copy of the tests runs on: its module's name.
const BACKEND: Backend = Backend::of(module_path!());

/// A sign-in by a code and a request with its token, traced: each operation is a span, each statement
/// a span under one with the conventions' fields, a statement the database refused is marked failed by
/// its code, and no span holds what a statement was given: the address, the code, a token, its hash;
/// nor a statement's an id.
#[tokio::test]
async fn a_request_is_a_span_and_its_statements_are_spans_under_it() {
    let h = harness!(|_| {}, None, Methods::CODE);
    let user = h.user(json!({})).await;
    h.finish_work().await;

    // The process's subscriber sees every test's spans: this run's are those in a span of its own.
    let all = captured_spans();
    let run = tracing::info_span!("a traced run", of = module_path!());
    let mine = || {
        let all = all.0.lock().unwrap();
        let is_run = |span: &Seen| span.name == "a traced run" && span.fields["of"] == module_path!();
        let root = all.iter().position(is_run).unwrap();
        let in_run = all.iter().skip(root + 1).filter(|span| span.root == root);
        in_run.cloned().collect::<Vec<Seen>>()
    };
    let traced = async {
        h.ask_code(&user.email).await.ok();
        h.finish_work().await;
        let code = h.code_to(&user.email);
        let session = h.verify_code(&user.email, &code).await.ok().clone();
        let token = session["access_token"].as_str().unwrap().to_owned();
        let seen_before = mine().len();
        h.as_user(&token, "GET", "/session", json!(null)).await.ok();
        let seen_after = mine().len();
        // The host application's trigger refuses a name this long: a statement that fails.
        let long = json!({"user_metadata": {"first_name": "x".repeat(201)}});
        h.as_user(&token, "PATCH", "/me", long).await;
        h.finish_work().await;
        (code, session, token, seen_before..seen_after)
    };
    let (code, session, token, request) = traced.instrument(run).await;
    let (token, spans) = (token.as_str(), mine());

    // The request with a token: the operations, and each statement under one of them.
    let request = &spans[request];
    let names: Vec<&str> = request.iter().map(|span| span.name).collect();
    assert!(
        names.contains(&"authenticate") && names.contains(&"sessions"),
        "{names:?}"
    );
    let under = |parent: &str| {
        let of_parent = |span: &&Seen| span.name == "db.query" && span.parent == Some(parent);
        request.iter().filter(of_parent).count()
    };
    assert!(under("authenticate") >= 1 && under("sessions") >= 1, "{request:#?}");

    // Every statement of the run: under an operation, and with the conventions' fields.
    let statements: Vec<&Seen> = spans.iter().filter(|span| span.name == "db.query").collect();
    assert!(statements.len() > 10, "{statements:#?}");
    let system = if BACKEND.is_postgres() { "postgresql" } else { "sqlite" };
    for statement in &statements {
        let field = |name: &str| statement.fields.get(name).map(String::as_str);
        assert!(
            statement.parent.is_some_and(|parent| parent != "a traced run"),
            "{statement:#?}"
        );
        assert_eq!(field("otel.kind"), Some("client"));
        assert_eq!(field("db.system.name"), Some(system));
        let text = field("db.query.text").unwrap();
        match (field("db.operation.name"), field("db.query.summary")) {
            (Some(verb), None) => {
                let verbs = ["SELECT", "INSERT", "UPDATE", "DELETE", "BEGIN", "COMMIT"];
                assert!(verbs.contains(&verb), "{verb}");
                assert!(text.starts_with(verb), "{text}");
                assert_eq!(field("otel.name"), Some(verb));
            }
            // A statement of several verbs is named by its summary: what it does, and to which tables.
            (None, Some(summary)) => {
                assert!(text.starts_with("WITH"), "{text}");
                assert!(summary.starts_with("INSERT email_codes "), "{summary}");
                assert_eq!(field("otel.name"), Some(summary));
            }
            named => panic!("{named:?} names {text}"),
        }
    }
    // A step of several statements begins and commits in spans too. The step the database refused
    // began and never committed: sqlx rolls it back as its connection goes back, in no span.
    let of = |verb: &str| {
        let is = |statement: &&&Seen| statement.fields.get("db.operation.name").map(String::as_str) == Some(verb);
        statements.iter().filter(is).count()
    };
    assert!(of("COMMIT") >= 1 && of("BEGIN") > of("COMMIT"), "{statements:#?}");
    // PostgreSQL counts a try of the code in one statement of several verbs.
    let summarised = statements
        .iter()
        .filter(|statement| statement.fields.contains_key("db.query.summary"));
    assert_eq!(summarised.count(), usize::from(BACKEND.is_postgres()));
    // A connection taken to run several statements on is a span of its own, under an operation.
    for wait in spans.iter().filter(|span| span.name == "db.pool.acquire") {
        assert!(wait.parent.is_some_and(|parent| parent != "a traced run"), "{wait:#?}");
        assert_eq!(wait.fields["db.system.name"], system);
    }
    assert!(
        statements
            .iter()
            .any(|statement| statement.fields["db.query.text"].contains("$1"))
    );

    // The statement that failed says so, by the database's code and never its message.
    let failed: Vec<&&Seen> = statements
        .iter()
        .filter(|statement| statement.fields.contains_key("otel.status_code"))
        .collect();
    assert_eq!(failed.len(), 1, "{failed:#?}");
    let code_of_error = if BACKEND.is_postgres() { "P0001" } else { "1811" };
    assert_eq!(failed[0].fields["otel.status_code"], "ERROR");
    assert_eq!(failed[0].fields["error.type"], code_of_error);
    assert_eq!(failed[0].fields["db.response.status_code"], code_of_error);

    // What the statements were given is in no span.
    let hash = |token: &str| sha256_hex(&Secret::new(token.to_owned())).expose().clone();
    let refresh_token = session["refresh_token"].as_str().unwrap();
    let session_id = claims_of(token)["sid"].as_str().unwrap().to_owned();
    // An id is what an operation's span may name its user by, and is in no statement's.
    let ids = [user.id.clone(), session_id];
    let given = [
        user.email.clone(),
        token.to_owned(),
        refresh_token.to_owned(),
        hash(refresh_token),
        "x".repeat(201),
        "200 characters".to_owned(),
    ];
    for span in &spans {
        for (name, value) in &span.fields {
            let of_statement = ids.iter().filter(|_| span.name == "db.query");
            for given in given.iter().chain(of_statement) {
                assert!(
                    !value.contains(given.as_str()),
                    "{given:?} is in {name} of {}",
                    span.name
                );
            }
            // The code: six digits, which are in no statement's text nor anywhere else in a span.
            assert!(!value.contains(&code), "the code is in {name} of {}", span.name);
        }
    }
}

/// The statements run under the span `name` whose field `of` is this, in their order.
fn statements_of(name: &str, of: &str) -> Vec<String> {
    let all = captured_spans().0.lock().unwrap();
    let is_run = |span: &Seen| span.name == name && span.fields["of"] == of;
    let root = all.iter().position(is_run).unwrap();
    let of_run = all.iter().filter(|span| span.root == root && span.name == "db.query");
    of_run.map(|span| span.fields["db.query.text"].clone()).collect()
}

/// A passkey is looked up by the same statements whether its credential is someone's or nobody's: one more
/// for a user's would tell, by the time it takes, that there is one (WebAuthn Level 3 section 14.6.2).
#[cfg(feature = "passkeys")]
#[tokio::test]
async fn a_credential_is_looked_up_by_the_same_statements_whoever_has_it() {
    use aeacus::methods::passkeys::store::{NewPasskey, PasskeyStore, Record};

    let h = harness!(|_| {}, None, Methods::CODE);
    let user = h.user(json!({})).await;
    let store = h.store();
    let new = NewPasskey {
        credential_id: Uuid::new_v4().to_string(),
        record: Record {
            public_key: Vec::new(),
            sign_count: 0,
            backup_eligible: false,
            backup_state: false,
        },
        name: "Phone".to_owned(),
    };
    let added = store.add_passkey(
        user.id.parse().unwrap(),
        &new,
        jiff::Timestamp::now(),
        entry("identity_added"),
    );
    assert!(added.await.unwrap().is_some());

    captured_spans();
    let nobody_s = Uuid::new_v4().to_string();
    let mut statements = Vec::new();
    for (id, someone_s) in [(&new.credential_id, true), (&nobody_s, false)] {
        let run = tracing::info_span!("a traced look-up", of = id.as_str());
        let found = store.passkey(id).instrument(run).await.unwrap();
        assert_eq!(found.is_some(), someone_s);
        statements.push(statements_of("a traced look-up", id));
    }
    assert_eq!(statements[0].len(), 2, "{statements:#?}");
    assert_eq!(statements[0], statements[1]);
}

/// A client is looked up by the same statements whether its id is someone's or nobody's, before it has
/// proved itself: one more for a client there is would tell, by the time it takes, that there is one.
#[cfg(feature = "clients")]
#[tokio::test]
async fn a_client_is_looked_up_by_the_same_statements_whoever_has_it() {
    use aeacus::methods::clients::store::{ClientStore, Credential, NewClient};

    let h = harness!(|_| {}, None, Methods::CODE);
    let user = h.user(json!({})).await;
    let store = h.store();
    let new = NewClient {
        id: Uuid::new_v4(),
        name: "deploys".to_owned(),
        scope: Vec::new(),
        credential: Credential::Key(json!({})),
        expires_at: None,
    };
    let added = store.add_client(
        user.id.parse().unwrap(),
        &new,
        1,
        jiff::Timestamp::now(),
        entry("client_added"),
    );
    assert!(added.await.unwrap().client().is_some());

    captured_spans();
    let mut statements = Vec::new();
    for (id, someone_s) in [(new.id, true), (Uuid::new_v4(), false)] {
        let of = id.to_string();
        let run = tracing::info_span!("a traced client", of = of.as_str());
        let found = store.client(id).instrument(run).await.unwrap();
        assert_eq!(found.is_some(), someone_s);
        statements.push(statements_of("a traced client", &of));
    }
    assert_eq!(statements[0].len(), 2, "{statements:#?}");
    assert_eq!(statements[0], statements[1]);
}

/// A wrong code is refused by the same statements whether its request has a code or none, committed alike: one
/// commit more would tell, by the time it takes, that a code was sent, and so that the address has a user.
#[tokio::test]
async fn a_wrong_code_is_refused_by_the_same_statements_whether_its_request_has_a_code() {
    let h = harness!(|_| {}, None, Methods::CODE);
    let user = h.user(json!({})).await;
    let nobody = format!("nobody-{}@example.test", Uuid::new_v4().simple());
    for email in [&user.email, &nobody] {
        h.ask_code(email).await.ok();
    }
    let code = h.code_to(&user.email);
    let wrong = if code == "000000" { "000001" } else { "000000" };
    captured_spans();
    // The first try at each, and the next.
    for n in 0..2 {
        let mut statements = Vec::new();
        for email in [&user.email, &nobody] {
            let of = format!("{email} {n}");
            let run = tracing::info_span!("a traced try", of = of.as_str());
            let refused = h.verify_code(email, wrong).instrument(run).await;
            refused.refused(401, "code_invalid");
            statements.push(statements_of("a traced try", &of));
        }
        assert!(statements[0].len() >= 3, "{statements:#?}");
        assert_eq!(statements[0], statements[1]);
    }
}

/// Two of a SQLite store's writers at once: the second's wait for its turn is a span, and the first, which
/// waits for none, has no such span.
#[tokio::test]
async fn a_wait_for_the_turn_to_write_is_a_span() {
    // PostgreSQL's writers take none.
    if BACKEND.is_postgres() {
        return;
    }
    let pool = sqlite_pool(&sqlite_file(), 3).await;
    sqlite::migrate(&pool, &[]).await.unwrap();
    let store = SqliteStore::new(pool.clone());
    let all = captured_spans();
    let run = tracing::info_span!("a traced wait");
    let held = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let nobody = || store.delete_user(Uuid::new_v4(), entry("user_deleted"));
    // The first has its turn at once and waits in its statement for the host's transaction to end.
    let (one, two, end) = tokio::join!(
        nobody().instrument(run.clone()),
        nobody().instrument(run.clone()),
        held.rollback()
    );
    assert!(!one.unwrap() && !two.unwrap());
    end.unwrap();
    let all = all.0.lock().unwrap();
    let waits: Vec<&Seen> = all
        .iter()
        .filter(|span| span.name == "db.write.turn" && span.parent == Some("a traced wait"))
        .collect();
    assert_eq!(waits.len(), 1, "{waits:#?}");
    assert_eq!(waits[0].fields["db.system.name"], "sqlite");
    assert!(!waits[0].fields.contains_key("otel.status_code"), "{waits:#?}");
}

/// A migration of an empty database, traced: `migrate` is a span, and every statement of it a span
/// under it. On PostgreSQL its connection and lock come first, then each step in a transaction of its
/// own; on SQLite one transaction holds every step. A step's script has its text and no single
/// operation, and is named by the database.
#[tokio::test]
async fn a_migration_is_a_span_and_its_statements_are_spans_under_it() {
    let all = captured_spans();
    let run = tracing::info_span!("a traced migration", of = module_path!());
    let Some(applied) = Db::migrate_new(BACKEND).instrument(run).await else {
        return;
    };
    assert!(applied >= 3, "{applied}");
    let spans: Vec<Seen> = {
        let all = all.0.lock().unwrap();
        let is_run = |span: &Seen| span.name == "a traced migration" && span.fields["of"] == module_path!();
        let root = all.iter().position(is_run).unwrap();
        all.iter()
            .skip(root + 1)
            .filter(|span| span.root == root)
            .cloned()
            .collect()
    };
    let migrate: Vec<&Seen> = spans.iter().filter(|span| span.name == "migrate").collect();
    assert_eq!(migrate.len(), 1, "{spans:#?}");
    assert_eq!(migrate[0].parent, Some("a traced migration"));

    // Each statement and wait, as one word: its operation, `script` or `acquire`.
    let system = if BACKEND.is_postgres() { "postgresql" } else { "sqlite" };
    let mut words = Vec::new();
    for span in spans.iter().filter(|span| span.name.starts_with("db.")) {
        assert_eq!(span.parent, Some("migrate"), "{span:#?}");
        assert_eq!(span.fields["db.system.name"], system);
        let word = match (span.name, span.fields.get("db.operation.name")) {
            ("db.pool.acquire", _) => "acquire",
            ("db.query", Some(verb)) => verb.as_str(),
            ("db.query", None) => {
                assert!(!span.fields.contains_key("db.query.summary"), "{span:#?}");
                assert!(!span.fields["db.query.text"].is_empty());
                assert_eq!(span.fields["otel.name"], system);
                "script"
            }
            other => panic!("{other:?}"),
        };
        words.push(word);
    }
    let steps = if BACKEND.is_postgres() {
        assert_eq!(words[..2], ["acquire", "SELECT"], "{words:?}");
        let lock = spans.iter().find(|span| span.name == "db.query").unwrap();
        assert!(lock.fields["db.query.text"].contains("pg_advisory_lock"), "{lock:#?}");
        [&["BEGIN", "script", "INSERT", "COMMIT"][..]].repeat(applied).concat()
    } else {
        assert_eq!(words[0], "BEGIN", "{words:?}");
        let mut steps = [&["script", "INSERT"][..]].repeat(applied).concat();
        steps.push("COMMIT");
        steps
    };
    assert!(words.ends_with(&steps), "{words:?}");
}
