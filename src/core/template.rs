//! An e-mail's subject and HTML body, the body a template in a small part of Go's template language
//! (`{{ .ConfirmationURL }}` and its like): checked once, when it is made, and filled in for
//! each e-mail. Any [`crate::core::ports::Mailer`] can render with it.

use crate::core::ports::SignInEmail;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Variable {
    ConfirmationUrl,
    Token,
    TokenHash,
    Email,
    SiteUrl,
    RedirectTo,
    LifetimeMinutes,
}

#[derive(Debug, Clone)]
enum Part {
    Text(String),
    Variable(Variable),
}

#[derive(Debug, Clone)]
pub struct EmailTemplate {
    subject: String,
    body: Vec<Part>,
}

impl EmailTemplate {
    /// `body` is the template's text. A blank subject, an action it doesn't know or an unclosed `{{` is
    /// an error here, not an e-mail sent with it.
    pub fn new(subject: &str, body: &str) -> Result<Self, String> {
        if subject.trim().is_empty() {
            return Err("an e-mail needs a subject".to_owned());
        }
        let mut parts = Vec::new();
        let mut rest = body;
        while let Some(start) = rest.find("{{") {
            parts.push(Part::Text(rest[..start].to_owned()));
            let end = rest[start..]
                .find("}}")
                .ok_or("the e-mail template has an unclosed {{")?;
            let variable = match rest[start + 2..start + end].trim() {
                ".ConfirmationURL" => Variable::ConfirmationUrl,
                ".Token" => Variable::Token,
                ".TokenHash" => Variable::TokenHash,
                ".Email" => Variable::Email,
                ".SiteURL" => Variable::SiteUrl,
                ".RedirectTo" => Variable::RedirectTo,
                ".LifetimeMinutes" => Variable::LifetimeMinutes,
                other => {
                    return Err(format!(
                        "the e-mail template uses {{{{ {other} }}}}, which is not supported"
                    ));
                }
            };
            parts.push(Part::Variable(variable));
            rest = &rest[start + end + 2..];
        }
        parts.push(Part::Text(rest.to_owned()));
        Ok(Self {
            subject: subject.to_owned(),
            body: parts,
        })
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    fn uses(&self, variable: Variable) -> bool {
        self.body
            .iter()
            .any(|part| matches!(part, Part::Variable(used) if *used == variable))
    }

    /// Whether the e-mail shows the code to type (`{{ .Token }}`).
    pub fn shows_code(&self) -> bool {
        self.uses(Variable::Token)
    }

    /// Whether the e-mail carries a link (`{{ .ConfirmationURL }}`) or what one is made of
    /// (`{{ .TokenHash }}`).
    pub fn carries_link(&self) -> bool {
        self.uses(Variable::ConfirmationUrl) || self.uses(Variable::TokenHash)
    }

    /// The body with the e-mail's values filled in, HTML-escaped.
    pub fn render(&self, email: &SignInEmail) -> String {
        let mut rendered = String::with_capacity(512);
        for part in &self.body {
            match part {
                Part::Text(text) => rendered.push_str(text),
                Part::Variable(variable) => {
                    let minutes;
                    rendered.push_str(&escape(match variable {
                        Variable::ConfirmationUrl => email.link.expose(),
                        Variable::Token => email.otp.expose(),
                        Variable::TokenHash => email.token_hash.expose(),
                        Variable::Email => &email.to,
                        Variable::SiteUrl => &email.site_url,
                        Variable::RedirectTo => &email.redirect_to,
                        // Whole minutes, rounded down: never longer than it is good for.
                        Variable::LifetimeMinutes => {
                            minutes = email.lifetime.num_minutes().to_string();
                            &minutes
                        }
                    }));
                }
            }
        }
        rendered
    }
}

fn escape(value: &str) -> String {
    // As Go's html/template escapes text.
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::ports::EmailKind;
    use crate::core::secret::Secret;

    fn email() -> SignInEmail {
        SignInEmail {
            kind: EmailKind::MagicLink,
            to: "maria@example.test".to_owned(),
            link: Secret::new(
                "https://a.example/verify?token=pkce_abc&type=magiclink&redirect_to=http://x/cb".to_owned(),
            ),
            otp: Secret::new("123456".to_owned()),
            token_hash: Secret::new("pkce_abc".to_owned()),
            site_url: "http://x".to_owned(),
            redirect_to: "http://x/cb".to_owned(),
            lifetime: chrono::Duration::seconds(659),
        }
    }

    fn render(body: &str, email: &SignInEmail) -> Result<String, String> {
        EmailTemplate::new("Sign in", body).map(|template| template.render(email))
    }

    #[test]
    fn a_template_s_variables_are_filled_in_escaped() {
        let rendered = render(
            "<a href=\"{{ .ConfirmationURL }}\">{{.Email}}</a> {{ .Token }}",
            &email(),
        )
        .unwrap();
        assert_eq!(
            rendered,
            "<a href=\"https://a.example/verify?token=pkce_abc&amp;type=magiclink&amp;redirect_to=http://x/cb\">\
             maria@example.test</a> 123456"
        );
        let mut hostile = email();
        hostile.redirect_to = "\"><script>".to_owned();
        assert_eq!(
            render("{{ .RedirectTo }}", &hostile).unwrap(),
            "&#34;&gt;&lt;script&gt;"
        );
        assert_eq!(
            render("{{ .TokenHash }} {{ .SiteURL }}", &email()).unwrap(),
            "pkce_abc http://x"
        );
        // 659 seconds are ten whole minutes.
        assert_eq!(render("{{ .LifetimeMinutes }} min", &email()).unwrap(), "10 min");
    }

    #[test]
    fn what_a_template_can_t_be_given_is_refused_when_it_is_made() {
        assert!(
            render("{{ if .Data }}x{{ end }}", &email())
                .unwrap_err()
                .contains("not supported")
        );
        assert!(
            render("{{ .ConfirmationURL", &email())
                .unwrap_err()
                .contains("unclosed")
        );
        assert!(EmailTemplate::new(" ", "x").unwrap_err().contains("subject"));
        assert_eq!(render("no variables", &email()).unwrap(), "no variables");
        assert_eq!(EmailTemplate::new("Sign in", "").unwrap().subject(), "Sign in");
        let link = EmailTemplate::new("Sign in", "<a href=\"{{ .ConfirmationURL }}\">in</a>").unwrap();
        let code = EmailTemplate::new("Sign in", "<b>{{ .Token }}</b> for {{ .Email }}").unwrap();
        assert_eq!((link.carries_link(), link.shows_code()), (true, false));
        assert_eq!((code.carries_link(), code.shows_code()), (false, true));
        assert!(
            EmailTemplate::new("Sign in", "{{ .TokenHash }}")
                .unwrap()
                .carries_link()
        );
    }
}
