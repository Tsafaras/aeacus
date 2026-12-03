//! E-mail over SMTP: each e-mail its [`EmailTemplate`], rendered, sent as HTML.

use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use lettre::message::Mailbox;
use lettre::message::header::ContentType;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::core::ports::{EmailKind, Mailer, SignInEmail};
use crate::core::template::EmailTemplate;

pub struct SmtpMailer {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
    templates: HashMap<EmailKind, EmailTemplate>,
}

impl SmtpMailer {
    /// `smtp_url` as lettre reads one (`smtp://host:1025`, `smtps://user:pass@host`,
    /// `smtp://host:587?tls=required`); `from` as `Name <address>`; a template for each kind of e-mail
    /// the way to sign in that is on will send. The errors hold nothing of the URL, which may carry a
    /// password.
    pub fn new(smtp_url: &str, from: &str, templates: HashMap<EmailKind, EmailTemplate>) -> Result<Self, String> {
        let transport = AsyncSmtpTransport::<Tokio1Executor>::from_url(smtp_url)
            .map_err(|_| "the SMTP URL is not one (smtp://host:port, smtps://user:password@host)")?
            .timeout(Some(Duration::from_secs(10)))
            .build();
        let from = from
            .parse()
            .map_err(|_| "the sender is not a mailbox (Name <address>)")?;
        Ok(Self {
            transport,
            from,
            templates,
        })
    }
}

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send(&self, email: SignInEmail) -> Result<(), String> {
        let template = self
            .templates
            .get(&email.kind)
            .ok_or("there is no template for this kind of e-mail")?;
        let to: Mailbox = email.to.parse().map_err(|_| "the recipient is not an address")?;
        let message = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(template.subject())
            .header(ContentType::TEXT_HTML)
            .body(template.render(&email))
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

    fn templates() -> HashMap<EmailKind, EmailTemplate> {
        let template = EmailTemplate::new("Sign in", "{{ .ConfirmationURL }}").unwrap();
        HashMap::from([(EmailKind::MagicLink, template)])
    }

    #[test]
    fn a_mailer_s_settings_are_checked_without_being_quoted() {
        assert!(SmtpMailer::new("smtp://mail:1025", "Admin <admin@example.test>", templates()).is_ok());
        let secret_url = "nonsense://user:hunter2@mail";
        let refused = SmtpMailer::new(secret_url, "Admin <admin@example.test>", templates())
            .err()
            .unwrap();
        assert!(!refused.contains("hunter2"));
        assert!(SmtpMailer::new("smtp://mail:1025", "not a mailbox", templates()).is_err());
    }

    #[tokio::test]
    async fn an_e_mail_of_a_kind_without_a_template_is_not_sent() {
        let mailer = SmtpMailer::new("smtp://127.0.0.1:1", "Admin <admin@example.test>", templates()).unwrap();
        let email = SignInEmail {
            kind: EmailKind::Code,
            to: "maria@example.test".to_owned(),
            link: Secret::new(String::new()),
            otp: Secret::new("123456".to_owned()),
            token_hash: Secret::new(String::new()),
            site_url: String::new(),
            redirect_to: String::new(),
            lifetime: chrono::Duration::seconds(600),
        };
        assert!(mailer.send(email).await.unwrap_err().contains("no template"));
    }
}
