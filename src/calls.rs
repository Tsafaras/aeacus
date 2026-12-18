//! A call out of the process over HTTP, as a span: to a provider, an issuer's keys, a back end of the
//! host's that is told of a sign-out. The fields are those of OpenTelemetry's semantic conventions for
//! an HTTP client ("HTTP client span"), and the `otel.` ones are those the `tracing-opentelemetry`
//! crate reads ("Special Fields").
//!
//! `url.full` is the URL without its credentials, query and fragment: the conventions have what is
//! sensitive in a URL scrubbed where it can be told, and a query of a host's may hold a secret this
//! crate cannot tell from the rest. Nothing of a request's or an answer's headers or body is recorded.

use std::fmt;

use reqwest::{Client, Request, Response, Url};
use tracing::Instrument;
use tracing::field::Empty;
use url::Position;

/// A URL as a span has it: `scheme://host:port/path`.
struct Scrubbed<'a>(&'a Url);

impl fmt::Display for Scrubbed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self(url) = self;
        write!(
            f,
            "{}://{}",
            url.scheme(),
            &url[Position::BeforeHost..Position::AfterPath]
        )
    }
}

/// Sends a request, in a span of its own that lasts until the answer's status and headers are there.
pub(crate) async fn execute(client: &Client, request: Request) -> Result<Response, reqwest::Error> {
    let url = request.url();
    // Nothing here is computed when no subscriber wants the span.
    let span = tracing::info_span!(
        "http.request",
        otel.kind = "client",
        // "HTTP client span", Name: the method alone, a path being of too many kinds for a name.
        otel.name = request.method().as_str(),
        http.request.method = request.method().as_str(),
        server.address = url.host_str(),
        // Signed, here and for the status: `tracing-opentelemetry` exports an unsigned number as text.
        server.port = url.port_or_known_default().map(i64::from),
        url.full = %Scrubbed(url),
        http.response.status_code = Empty,
        otel.status_code = Empty,
        error.r#type = Empty,
    );
    let answer = client.execute(request).instrument(span.clone()).await;
    // "HTTP client span", Status: an error is a status from 400 on, or no answer; its type is the
    // status, or a name for what kept the answer away.
    match &answer {
        Ok(response) => {
            let status = response.status();
            span.record("http.response.status_code", i64::from(status.as_u16()));
            if status.is_client_error() || status.is_server_error() {
                span.record("otel.status_code", "ERROR");
                span.record("error.type", status.as_str());
            }
        }
        Err(error) => {
            let kind = if error.is_timeout() {
                "timeout"
            } else if error.is_connect() {
                "connect"
            } else {
                "_OTHER"
            };
            span.record("otel.status_code", "ERROR");
            span.record("error.type", kind);
        }
    }
    answer
}

/// [`execute`], for a request still being built.
#[cfg(any(feature = "clients", feature = "logout"))]
pub(crate) async fn send(request: reqwest::RequestBuilder) -> Result<Response, reqwest::Error> {
    let (client, request) = request.build_split();
    execute(&client, request?).await
}

#[cfg(test)]
#[path = "tests/calls.rs"]
mod tests;
