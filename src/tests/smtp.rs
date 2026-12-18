use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use super::*;
use crate::core::secret::Secret;
use crate::spans::{Seen, Spans};

/// An SMTP server on a port of this machine, which takes every e-mail, but answers a recipient with
/// this when it is given one: its port, and every line it was sent.
async fn server(to_a_recipient: Option<&'static str>) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let heard = Arc::new(Mutex::new(Vec::new()));
    let hearing = heard.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut lines = BufReader::new(read).lines();
            write.write_all(b"220 mail ESMTP\r\n").await.unwrap();
            let mut in_body = false;
            while let Ok(Some(line)) = lines.next_line().await {
                hearing.lock().unwrap().push(line.clone());
                let answer = match line.split(':').next().unwrap_or_default() {
                    "." if in_body => {
                        in_body = false;
                        "250 taken"
                    }
                    _ if in_body => continue,
                    "DATA" => {
                        in_body = true;
                        "354 go on"
                    }
                    "RCPT TO" => to_a_recipient.unwrap_or("250 ok"),
                    "QUIT" => "221 bye",
                    command if command.starts_with("EHLO") => "250-mail\r\n250 AUTH PLAIN",
                    command if command.starts_with("AUTH") => "235 ok",
                    _ => "250 ok",
                };
                if write.write_all(format!("{answer}\r\n").as_bytes()).await.is_err() {
                    break;
                }
            }
        }
    });
    (port, heard)
}

/// Whether the server was given the URL's user and password: `AUTH PLAIN` of "\0mailer\0hunter2", so
/// that their absence from the span is not for want of their being sent.
fn authenticated(heard: &Mutex<Vec<String>>) -> bool {
    heard
        .lock()
        .unwrap()
        .iter()
        .any(|line| line == "AUTH PLAIN AG1haWxlcgBodW50ZXIy")
}

/// An e-mail sent to this port of this machine, and its one span: where it went, and nothing of the
/// e-mail nor of the URL's password.
async fn sent(port: u16) -> (Result<(), String>, Seen) {
    let (spans, _listening) = Spans::listen();
    let url = format!("smtp://mailer:hunter2@127.0.0.1:{port}");
    let mailer = SmtpMailer::new(&url, "Admin <admin@example.test>").unwrap();
    let email = Email {
        to: "maria@example.test".to_owned(),
        subject: "Your code".to_owned(),
        html: Secret::new("123456".to_owned()),
    };
    let answer = mailer.send(email).await;
    let seen = spans.named("smtp.send");
    assert_eq!(seen.len(), 1, "{seen:#?}");
    let span = seen[0].clone();
    assert_eq!(span.field("otel.kind"), Some("client"));
    assert_eq!(span.field("network.protocol.name"), Some("smtp"));
    assert_eq!(span.field("server.address"), Some("127.0.0.1"));
    assert_eq!(span.field("server.port"), Some(port.to_string().as_str()));
    for secret in ["maria", "example.test", "Your code", "123456", "hunter2", "mailer"] {
        assert!(!span.holds(secret), "{secret} is in {span:#?}");
    }
    (answer, span)
}

#[tokio::test]
async fn an_e_mail_sent_is_a_span_with_no_error() {
    let (port, heard) = server(None).await;
    let (answer, span) = sent(port).await;
    assert_eq!(answer, Ok(()));
    assert!(authenticated(&heard), "{heard:?}");
    assert_eq!(span.field("otel.status_code"), None);
    assert_eq!(span.field("error.type"), None);
}

#[tokio::test]
async fn an_e_mail_refused_is_an_error_by_the_server_s_code() {
    let (port, heard) = server(Some("550 nobody of that name here")).await;
    let (answer, span) = sent(port).await;
    assert!(answer.is_err());
    assert!(authenticated(&heard), "{heard:?}");
    assert_eq!(span.field("otel.status_code"), Some("ERROR"));
    assert_eq!(span.field("error.type"), Some("550"));
}

#[tokio::test]
async fn an_e_mail_to_no_server_is_an_error_of_no_code() {
    // A port nothing listens on: one that was just given back.
    let nobody = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let (answer, span) = sent(nobody).await;
    assert!(answer.is_err());
    assert_eq!(span.field("otel.status_code"), Some("ERROR"));
    assert_eq!(span.field("error.type"), Some("_OTHER"));
}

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
