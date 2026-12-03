//! An e-mail's subject and HTML body, the body a template with plain variables (`{{ link }}`,
//! `{{ code }}`): checked once, when it is made, against the variables its method's e-mail has, and
//! filled in for each e-mail.

#[derive(Debug, Clone)]
enum Part {
    Text(String),
    Variable(String),
}

#[derive(Debug, Clone)]
pub struct EmailTemplate {
    subject: String,
    body: Vec<Part>,
}

impl EmailTemplate {
    /// `body` is the template's text; `variables` are those its method's e-mail has (each method's
    /// `VARIABLES`). A blank subject, a variable not among them or an unclosed `{{` is an error here, not
    /// an e-mail sent with it.
    pub fn new(subject: &str, body: &str, variables: &[&str]) -> Result<Self, String> {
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
            let name = rest[start + 2..start + end].trim();
            if !variables.contains(&name) {
                return Err(format!(
                    "the e-mail template uses {{{{ {name} }}}}, which this e-mail does not have (it has {})",
                    variables.join(", ")
                ));
            }
            parts.push(Part::Variable(name.to_owned()));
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

    /// The variables the body uses.
    pub fn variables(&self) -> impl Iterator<Item = &str> {
        self.body.iter().filter_map(|part| match part {
            Part::Variable(name) => Some(name.as_str()),
            Part::Text(_) => None,
        })
    }

    /// The body with the e-mail's values filled in, HTML-escaped. A variable without a value is empty.
    pub fn render(&self, values: &[(&str, &str)]) -> String {
        let mut rendered = String::with_capacity(512);
        for part in &self.body {
            match part {
                Part::Text(text) => rendered.push_str(text),
                Part::Variable(name) => {
                    let value = values
                        .iter()
                        .find(|(given, _)| given == name)
                        .map_or("", |(_, value)| value);
                    rendered.push_str(&escape(value));
                }
            }
        }
        rendered
    }
}

fn escape(value: &str) -> String {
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

    const VARIABLES: &[&str] = &["link", "email", "redirect_to"];

    fn render(body: &str, values: &[(&str, &str)]) -> Result<String, String> {
        EmailTemplate::new("Sign in", body, VARIABLES).map(|template| template.render(values))
    }

    #[test]
    fn a_template_s_variables_are_filled_in_escaped() {
        let values = [
            (
                "link",
                "https://a.example/magic-link/open?token=pkce_abc&redirect_to=http://x/cb",
            ),
            ("email", "maria@example.test"),
        ];
        let rendered = render("<a href=\"{{ link }}\">{{email}}</a>", &values).unwrap();
        assert_eq!(
            rendered,
            "<a href=\"https://a.example/magic-link/open?token=pkce_abc&amp;redirect_to=http://x/cb\">\
             maria@example.test</a>"
        );
        assert_eq!(
            render("{{ redirect_to }}", &[("redirect_to", "\"><script>")]).unwrap(),
            "&#34;&gt;&lt;script&gt;"
        );
        // A variable the e-mail has but was given no value for is empty.
        assert_eq!(render("[{{ redirect_to }}]", &values).unwrap(), "[]");
    }

    #[test]
    fn what_a_template_can_t_be_given_is_refused_when_it_is_made() {
        let refused = render("{{ code }}", &[]).unwrap_err();
        assert!(
            refused.contains("{{ code }}") && refused.contains("link, email, redirect_to"),
            "{refused}"
        );
        assert!(
            render("{{ .ConfirmationURL }}", &[])
                .unwrap_err()
                .contains("does not have")
        );
        assert!(render("{{ if .Data }}x{{ end }}", &[]).is_err());
        assert!(render("{{ link", &[]).unwrap_err().contains("unclosed"));
        assert!(EmailTemplate::new(" ", "x", VARIABLES).unwrap_err().contains("subject"));
        assert_eq!(render("no variables", &[]).unwrap(), "no variables");
        let template = EmailTemplate::new("Sign in", "{{ link }} {{ email }}", VARIABLES).unwrap();
        assert_eq!(template.subject(), "Sign in");
        assert_eq!(template.variables().collect::<Vec<_>>(), ["link", "email"]);
    }
}
