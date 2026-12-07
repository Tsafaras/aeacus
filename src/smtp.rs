//! E-mail over SMTP: each e-mail as its method rendered it, sent as HTML.

use std::time::Duration;

use async_trait::async_trait;
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::core::ports::{Email, Mailer};

/// A [`Mailer`] that sends over SMTP.
pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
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
        Ok(Self { transport, from })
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
        self.transport
            .send(message)
            .await
            .map(|_| ())
            .map_err(|error| format!("SMTP: {error}"))
    }
}

#[cfg(test)]
#[path = "tests/smtp.rs"]
mod tests;
