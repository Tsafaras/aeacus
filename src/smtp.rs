//! E-mail over SMTP: each e-mail as its method rendered it, sent as HTML.

use std::time::Duration;

use async_trait::async_trait;
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use tracing::Instrument;
use tracing::field::{Empty, display};

use crate::core::ports::{Email, Mailer};

/// A [`Mailer`] that sends over SMTP.
pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    /// The server's name and port, for the span of a sending: nothing else of the URL is kept.
    server: Option<(String, Option<u16>)>,
}

impl SmtpMailer {
    /// `smtp_url` as lettre reads one (`smtp://host:1025`, `smtps://user:pass@host`,
    /// `smtp://host:587?tls=required`); `from` as `Name <address>`. The errors hold nothing of the URL,
    /// which may carry a password.
    pub fn new(smtp_url: &str, from: &str) -> Result<Self, String> {
        let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(smtp_url)
            .map_err(|_| "the SMTP URL is not one (smtp://host:port, smtps://user:password@host)")?
            .timeout(Some(Duration::from_secs(10)))
            .build();
        let from = from
            .parse()
            .map_err(|_| "the sender is not a mailbox (Name <address>)")?;
        let server = url::Url::parse(smtp_url)
            .ok()
            .and_then(|url| Some((url.host_str()?.to_owned(), url.port())));
        Ok(Self {
            transport,
            from,
            server,
        })
    }
}

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send(&self, email: Email) -> Result<(), String> {
        let to: Mailbox = email.to.parse().map_err(|_| "the recipient is not an address")?;
        let message = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(email.subject)
            .header(ContentType::TEXT_HTML)
            .body(email.html.into_inner())
            .map_err(|_| "the e-mail could not be composed")?;
        // A call out of the process, as a span. OpenTelemetry's semantic conventions have none for
        // SMTP: these are its general attributes of a client's call ("Server attributes", "Network
        // attributes", "Recording errors"), and never the recipient, the subject or the body.
        let (address, port) = self
            .server
            .as_ref()
            .map(|(address, port)| (address.as_str(), *port))
            .unzip();
        let span = tracing::info_span!(
            "smtp.send",
            otel.kind = "client",
            network.protocol.name = "smtp",
            server.address = address,
            // Signed: `tracing-opentelemetry` exports an unsigned number as text.
            server.port = port.flatten().map(i64::from),
            otel.status_code = Empty,
            error.r#type = Empty,
        );
        let sent = self.transport.send(message).instrument(span.clone()).await;
        if let Err(error) = &sent {
            span.record("otel.status_code", "ERROR");
            // The server's reply code, or a name for what kept a reply away.
            match error.status() {
                Some(code) => span.record("error.type", display(code)),
                None if error.is_timeout() => span.record("error.type", "timeout"),
                None => span.record("error.type", "_OTHER"),
            };
        }
        sent.map(|_| ()).map_err(|error| format!("SMTP: {error}"))
    }
}

#[cfg(test)]
#[path = "tests/smtp.rs"]
mod tests;
