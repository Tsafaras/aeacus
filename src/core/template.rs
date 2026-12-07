//! An e-mail's subject and HTML body, the body a template with plain variables (`{{ link }}`,
//! `{{ code }}`): checked once, when it is made, against the variables its method's e-mail has, and
//! filled in for each e-mail.

#[derive(Debug, Clone)]
enum Part {
    Text(String),
    Variable(String),
}

/// An e-mail's subject and its body's template, checked when it is made.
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

    /// The subject line, which holds no variables.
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
#[path = "tests/template.rs"]
mod tests;
