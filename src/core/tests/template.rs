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
