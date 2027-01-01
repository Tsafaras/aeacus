use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::spans::{Seen, Spans};

/// What a request carries that no span may hold: the URL's credentials, query and fragment, a header
/// and the body.
const SECRETS: [&str; 5] = ["hunter2", "the-code", "fragment", "the-token", "the-body"];

/// A request with each of [`SECRETS`] to this port of this machine, and its one span.
async fn call(port: u16) -> (Result<Response, reqwest::Error>, Seen) {
    let (spans, _listening) = Spans::listen();
    let client = Client::builder().timeout(Duration::from_millis(300)).build().unwrap();
    let url = format!("http://maria:hunter2@127.0.0.1:{port}/token?code=the-code#fragment");
    let request = client
        .post(url)
        .bearer_auth("the-token")
        .body("the-body")
        .build()
        .unwrap();
    let answer = execute(&client, request).await;
    let seen = spans.named("http.request");
    assert_eq!(seen.len(), 1, "{seen:#?}");
    let span = seen[0].clone();
    // Where it went, and nothing of what it carried.
    assert_eq!(span.field("otel.kind"), Some("client"));
    assert_eq!(span.field("otel.name"), Some("POST"));
    assert_eq!(span.field("http.request.method"), Some("POST"));
    assert_eq!(span.field("server.address"), Some("127.0.0.1"));
    assert_eq!(span.field("server.port"), Some(port.to_string().as_str()));
    assert_eq!(
        span.field("url.full"),
        Some(format!("http://127.0.0.1:{port}/token").as_str())
    );
    for secret in SECRETS {
        assert!(!span.holds(secret), "{secret} is in {span:#?}");
    }
    (answer, span)
}

/// A server on a port of this machine, which answers each connection with this, or with nothing.
async fn server(answer: Option<&'static str>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            match answer {
                Some(answer) => {
                    let _ = stream.read(&mut [0; 4096]).await;
                    let _ = stream.write_all(answer.as_bytes()).await;
                }
                // Kept open and never answered.
                None => held.push(stream),
            }
        }
    });
    port
}

#[tokio::test]
async fn a_call_that_is_answered_well_is_a_span_with_its_status_and_no_error() {
    let port = server(Some(
        "HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
    ))
    .await;
    let (answer, span) = call(port).await;
    assert!(answer.is_ok());
    assert_eq!(span.field("http.response.status_code"), Some("200"));
    assert_eq!(span.field("otel.status_code"), None);
    assert_eq!(span.field("error.type"), None);
}

#[tokio::test]
async fn a_status_from_400_on_is_an_error_by_the_status() {
    for (status, line) in [("404", "404 Not Found"), ("503", "503 Service Unavailable")] {
        let answer = format!("HTTP/1.1 {line}\r\ncontent-length: 8\r\nconnection: close\r\n\r\nthe-body");
        let port = server(Some(answer.leak())).await;
        let (answer, span) = call(port).await;
        assert!(answer.is_ok());
        assert_eq!(span.field("http.response.status_code"), Some(status));
        assert_eq!(span.field("otel.status_code"), Some("ERROR"));
        assert_eq!(span.field("error.type"), Some(status));
    }
}

#[tokio::test]
async fn no_answer_is_an_error_by_what_kept_it_away() {
    // A port nothing listens on: one that was just given back.
    let nobody = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (answer, span) = call(nobody).await;
    assert!(answer.is_err());
    assert_eq!(span.field("http.response.status_code"), None);
    assert_eq!(span.field("otel.status_code"), Some("ERROR"));
    assert_eq!(span.field("error.type"), Some("connect"));

    let silent = server(None).await;
    let (answer, span) = call(silent).await;
    assert!(answer.is_err());
    assert_eq!(span.field("http.response.status_code"), None);
    assert_eq!(span.field("otel.status_code"), Some("ERROR"));
    assert_eq!(span.field("error.type"), Some("timeout"));
}

#[cfg(any(feature = "clients", feature = "oidc"))]
#[tokio::test]
async fn an_answer_is_read_up_to_a_mebibyte() {
    for (length, taken) in [(1 << 20, true), ((1 << 20) + 1, false)] {
        // With no length said, so that only what comes tells.
        let answer = format!("HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n{}", "a".repeat(length));
        let port = server(Some(answer.leak())).await;
        let answer = Client::new().get(format!("http://127.0.0.1:{port}/")).send().await;
        assert_eq!(
            body(answer.unwrap()).await.map(|body| body.len()).ok(),
            taken.then_some(length)
        );
    }
}
