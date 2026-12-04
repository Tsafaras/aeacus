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
