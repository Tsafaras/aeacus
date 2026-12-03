//! E-mail over SMTP: each e-mail as its method rendered it, sent as HTML.

use std::time::Duration;

use async_trait::async_trait;
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::core::ports::{Email, Mailer};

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
mod tests {
    use super::*;
    use crate::core::secret::Secret;

    #[test]
    fn a_mailer_s_settings_are_checked_without_being_quoted() {
        assert!(SmtpMailer::new("smtp://mail:1025", "Admin <admin@example.test>").is_ok());
        let secret_url = "nonsense://user:hunter2@mail";
        let refused = SmtpMailer::new(secret_url, "Admin <admin@example.test>").err().unwrap();
        assert!(!refused.contains("hunter2"));
        assert!(SmtpMailer::new("smtp://mail:1025", "not a mailbox").is_err());
    }

    #[tokio::test]
    async fn an_e_mail_to_what_is_not_an_address_is_not_sent() {
        let mailer = SmtpMailer::new("smtp://127.0.0.1:1", "Admin <admin@example.test>").unwrap();
        let email = |to: &str| Email {
            to: to.to_owned(),
            subject: "Your code".to_owned(),
            html: Secret::new("123456".to_owned()),
        };
        assert!(
            mailer
                .send(email("maria"))
                .await
                .unwrap_err()
                .contains("not an address")
        );
        // A server that is not there is an error, in words that hold nothing of the e-mail.
        let away = mailer.send(email("maria@example.test")).await.unwrap_err();
        assert!(away.starts_with("SMTP") && !away.contains("123456"), "{away}");
    }
}
