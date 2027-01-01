//! A call out of the process over HTTP: to a provider, an issuer's keys, a back end of the host's that is
//! told of a sign-out. Each is made by a client with the same limits, and is a span. The span's fields are
//! those of OpenTelemetry's semantic conventions for an HTTP client ("HTTP client span"), and the `otel.`
//! ones are those the `tracing-opentelemetry` crate reads ("Special Fields").
//!
//! `url.full` is the URL without its credentials, query and fragment: the conventions have what is
//! sensitive in a URL scrubbed where it can be told, and a query of a host's may hold a secret this
//! crate cannot tell from the rest. Nothing of a request's or an answer's headers or body is recorded.

use std::fmt;
use std::time::Duration;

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

/// The HTTP client for the servers named `whose` (`providers'`): HTTPS only; no redirect (openidconnect's
/// documentation: following one "opens the client up to SSRF"); the timeout; and `roots`, the root certificates
/// (PEM) to trust in place of the system's, if given.
pub(crate) fn client(timeout: Duration, roots: Option<&str>, whose: &str) -> Result<Client, String> {
    let builder = Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .connect_timeout(timeout);
    let builder = match roots {
        Some(pem) => {
            let roots = reqwest::Certificate::from_pem_bundle(pem.as_bytes())
                .map_err(|_| format!("the {whose} root certificates are not PEM"))?;
            if roots.is_empty() {
                return Err(format!("the {whose} root certificates are none"));
            }
            builder.tls_certs_only(roots)
        }
        None => builder,
    };
    builder
        .build()
        .map_err(|error| format!("the {whose} HTTP client: {error}"))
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

/// An answer's body, or why it is not taken. What is asked for is some kilobytes: an answer with no end would
/// fill the memory before the timeout.
#[cfg(any(feature = "clients", feature = "oidc"))]
pub(crate) async fn body(mut answer: Response) -> Result<Vec<u8>, String> {
    const LONGEST: usize = 1 << 20;
    let mut body = Vec::new();
    while let Some(part) = answer.chunk().await.map_err(|error| error.to_string())? {
        if body.len() + part.len() > LONGEST {
            return Err(format!("an answer of more than {LONGEST} bytes"));
        }
        body.extend_from_slice(&part);
    }
    Ok(body)
}

#[cfg(test)]
#[path = "tests/calls.rs"]
mod tests;
