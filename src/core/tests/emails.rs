use super::*;

const SITE: &str = "https://app.example.test/home";

fn compiled(emails: &Emails) -> Result<Compiled, String> {
    emails.compile(SITE, &["passkeys", "badge"])
}

fn refused(emails: &Emails) -> String {
    compiled(emails).err().expect("it was taken")
}

fn with(section: &str, key: &str, text: &str) -> Emails {
    Emails::default().text("en", section, key, text)
}

fn sent(emails: &Emails, language: Language, kind: Kind, values: &[(&str, &str)]) -> (String, String) {
    let email = compiled(emails)
        .unwrap()
        .email(Some(language), kind, "ann@example.test", values);
    assert_eq!(email.to, "ann@example.test");
    (email.subject, email.html.expose().clone())
}

fn keys(sections: &Sections) -> Vec<(&String, Vec<&String>)> {
    let keys = sections
        .iter()
        .map(|(section, texts)| (section, texts.keys().collect()));
    keys.collect()
}

/// The crate's English texts, which have every key there is.
fn english() -> Sections {
    written(WRITTEN[0].1).unwrap()
}

#[test]
fn each_language_has_every_text_and_every_event_a_sentence() {
    let english = english();
    for (language, file) in WRITTEN {
        assert_eq!(keys(&written(file).unwrap()), keys(&english), "{language}");
    }
    let events: Vec<&str> = english["events"].keys().map(String::as_str).collect();
    let told = Kind::ALL.iter().filter_map(|kind| match kind {
        Kind::Attempt(event) => Some(event.name()),
        _ => None,
    });
    let mut told: Vec<&str> = told.collect();
    told.sort_unstable();
    assert_eq!(told, events);
}

/// The book lists each e-mail's sentences and variables, the shared sentences, the events and the words.
#[test]
fn the_book_has_every_key_and_variable() {
    let book = include_str!("../../../docs/src/emails.md");
    let english = english();
    for (section, texts) in &english {
        let row = book
            .lines()
            .find(|line| line.starts_with(&format!("| `{section}` |")))
            .unwrap_or_else(|| panic!("no row for {section}"));
        // An e-mail's sentences are its own and those it shares.
        let shared = english["shared"].keys();
        let shared = shared.filter(|key| users(key).contains(&section.as_str()));
        let keys = texts.keys().chain(shared).map(String::as_str);
        let keys = keys.filter(|key| !["subject", "body"].contains(key));
        for name in keys.chain(own_variables(section).iter().copied()) {
            assert!(row.contains(&format!("`{name}`")), "{section}: {name}");
        }
    }
}

#[test]
fn the_crate_s_own_e_mails_are_whole_in_each_language() {
    let made = compiled(&Emails::default()).unwrap();
    assert_eq!(made.languages.clone(), [Language::ENGLISH, Language::GREEK]);
    let values = [
        ("code", "123456"),
        ("link", "https://auth.example.test/open?a=1&b=2"),
        ("lifetime_minutes", "10"),
        ("way", "Google"),
        ("method", "Passkey"),
    ];
    for language in made.languages.clone() {
        for kind in Kind::ALL {
            let email = made.email(Some(language), kind, "ann@example.test", &values);
            let html = email.html.expose();
            assert!(!email.subject.is_empty() && !format!("{}{html}", email.subject).contains("{{"));
            assert!(html.contains(&format!("<html lang=\"{language}\">")));
            assert!(html.contains("ann@example.test") || kind == Kind::Code, "{kind:?}");
            // The site's host, for want of a name.
            assert!(html.contains("app.example.test"));
            // Nothing is fetched.
            assert!(!html.contains("src=") && !html.contains("url("));
        }
    }
    let html = |kind| made.email(None, kind, "ann@example.test", &values).html.into_inner();
    assert!(html(Kind::Code).contains(">123456<"));
    assert!(html(Kind::Link).contains("href=\"https://auth.example.test/open?a=1&amp;b=2\""));
    assert!(html(Kind::Change(Change::Removed)).contains("Removed from your account: Google."));
    assert!(html(Kind::Change(Change::Renewed)).contains("for your second step (Google). The old ones"));
    assert!(
        html(Kind::Attempt(Suspicion::AfterAway)).contains("first sign-in in a long time.</strong> Method: Passkey.")
    );
}

#[test]
fn a_word_a_sentence_and_the_whole_are_a_host_s_to_change() {
    let emails = Emails {
        app_name: Some("Acme & Sons".to_owned()),
        layout: Some(Layout {
            html: Some("[{{ language }} {{ app_name }} {{ site_url }}] {{ content }}".to_owned()),
            file: None,
        }),
        ..Emails::default()
    }
    .text("en", "words", "passkeys", "Security <key>")
    .text("en", "code", "subject", "Your {{ app_name }} code")
    .text("en", "code", "expiry", "Within <b>{{ lifetime_minutes }}</b> minutes.")
    .text("en", "change", "body", "{{ change }}|{{way}}")
    .text("en", "link", "body", "<a href='{{ link }}'>{{ button }}</a>");
    let values = [
        ("code", "1"),
        ("lifetime_minutes", "10"),
        ("link", "'x'"),
        ("way", "<i>\""),
    ];
    let around = "[en Acme &amp; Sons https://app.example.test/home]";

    // A subject is plain text, and is not escaped.
    let (subject, html) = sent(&emails, Language::ENGLISH, Kind::Code, &values);
    assert_eq!(subject, "Your Acme & Sons code");
    assert!(
        html.starts_with(around) && html.contains("<p>Within <b>10</b> minutes.</p>"),
        "{html}"
    );
    assert!(html.contains("ignore this e-mail"), "what is not changed is ours");
    // A value is escaped, in an attribute too; the host's own text is not.
    let (_, html) = sent(&emails, Language::ENGLISH, Kind::Link, &values);
    assert_eq!(html, format!("{around} <a href='&#39;x&#39;'>Sign in</a>"));
    let (_, html) = sent(&emails, Language::ENGLISH, Kind::Change(Change::Added), &values);
    let way = "&lt;i&gt;&#34;";
    assert_eq!(html, format!("{around} Added to your account: {way}.|{way}"));
    // Each language by itself.
    let (_, html) = sent(&emails, Language::GREEK, Kind::Link, &values);
    assert!(html.contains("Πατήστε το κουμπί"), "{html}");

    let made = compiled(&emails).unwrap();
    assert_eq!(made.word(None, "passkeys"), "Security <key>");
    assert_eq!(made.word(Some(Language::GREEK), "passkeys"), "Passkey");
    // A method of the host's own: its name, or the host's word for it.
    assert_eq!(made.word(None, "badge"), "badge");
    let named = compiled(&with("words", "badge", "Office badge")).unwrap();
    assert_eq!(named.word(Some(Language::GREEK), "badge"), "Office badge");
}

#[test]
fn a_shared_sentence_is_changed_in_every_e_mail_or_in_one() {
    let values = [
        ("code", "1"),
        ("link", "x"),
        ("lifetime_minutes", "10"),
        ("method", "Passkey"),
    ];
    let html = |emails: &Emails, kind| sent(emails, Language::ENGLISH, kind, &values).1;
    let device = Kind::Attempt(Suspicion::NewDevice);

    // One alone.
    let one = with("link", "expiry", "Links: {{ lifetime_minutes }}, {{ link }}.");
    assert!(html(&one, Kind::Link).contains("<p>Links: 10, x.</p>"));
    assert!(html(&one, Kind::Code).contains("<p>It can be used once, within 10 minutes.</p>"));

    // All at once, and one that says its own beside it.
    let all = one
        .text("en", "shared", "expiry", "All: {{ lifetime_minutes }}.")
        .text("en", "shared", "not_you", "Not you?")
        .text("en", "attempt", "not_you", "Not you, by {{ method }}?");
    for kind in [Kind::Code, Kind::Confirm] {
        assert!(html(&all, kind).contains("<p>All: 10.</p>"), "{kind:?}");
    }
    assert!(html(&all, Kind::Link).contains("<p>Links: 10, x.</p>"));
    assert!(html(&all, Kind::Change(Change::Added)).contains("<p>Not you?</p>"));
    assert!(html(&all, device).contains("nothing to do. Not you, by Passkey?</p>"));
    // Each language by itself.
    let (_, greek) = sent(&all, Language::GREEK, Kind::Code, &values);
    assert!(greek.contains("Ισχύει για 10 λεπτά"), "{greek}");

    // A language's shared sentence comes before what the default one says for the e-mail alone.
    let emails = with("link", "ignore", "Of a link.").text("pt-BR", "shared", "ignore", "Ignore este e-mail.");
    let (_, link) = sent(&emails, "pt-BR".parse().unwrap(), Kind::Link, &values);
    assert!(
        link.contains("<p>Ignore este e-mail.</p>") && link.contains("Press the button"),
        "{link}"
    );
}

#[test]
fn a_subject_stays_on_one_line() {
    let emails = Emails {
        app_name: Some("Acme\r\nBcc: eve@example.test".to_owned()),
        ..Emails::default()
    };
    let (subject, _) = sent(&emails, Language::ENGLISH, Kind::Code, &[]);
    assert_eq!(subject, "Your Acme  Bcc: eve@example.test code");
}

#[test]
fn a_language_of_the_host_s_own_falls_back_to_the_default_one_then_to_english() {
    let emails = Emails {
        language: Some(Language::GREEK),
        ..Emails::default()
    }
    .text("PT-br", "code", "intro", "O seu código:")
    .text("el", "code", "expiry", "Λίγα λεπτά.");
    let portuguese: Language = "pt-BR".parse().unwrap();
    let made = compiled(&emails).unwrap();
    assert_eq!(made.languages.clone(), [Language::GREEK, Language::ENGLISH, portuguese]);
    let (_, html) = sent(&emails, portuguese, Kind::Code, &[]);
    assert!(html.contains("lang=\"pt-BR\"") && html.contains("O seu código:") && html.contains("Λίγα λεπτά."));
    // A word only English has.
    let emails = emails.text("en", "words", "badge", "Office badge");
    assert_eq!(
        compiled(&emails).unwrap().word(Some(portuguese), "badge"),
        "Office badge"
    );
    // The default for a language there is none of.
    assert_eq!(made.word(Some("de".parse().unwrap()), "email"), "Διεύθυνση e-mail");
}

#[test]
fn a_language_left_out_is_off() {
    let only = |languages: &[Language], language| Emails {
        languages: Some(languages.to_vec()),
        language,
        ..Emails::default()
    };
    let (english, greek) = (Language::ENGLISH, Language::GREEK);
    let made = compiled(&only(&[english], None)).unwrap();
    assert_eq!(made.languages.clone(), [english]);
    // Who had it gets the default.
    assert_eq!(made.word(Some(greek), "email"), "E-mail");
    // The first is the default, unless another is named.
    assert_eq!(compiled(&only(&[greek], None)).unwrap().languages.clone(), [greek]);
    let both = only(&[greek, english], Some(english));
    assert_eq!(compiled(&both).unwrap().languages.clone(), [english, greek]);
    let french: Language = "fr".parse().unwrap();
    for (emails, said) in [
        (
            only(&[english], Some(greek)),
            "emails.language: el is not one of emails.languages",
        ),
        (only(&[], None), "emails.language: en is not one of emails.languages"),
        (
            only(&[english, french], None),
            "emails.languages: there are no texts in fr",
        ),
    ] {
        assert_eq!(refused(&emails), said);
    }
    let read: Emails = serde_json::from_str(r#"{"languages": ["en"]}"#).unwrap();
    assert_eq!(read.languages, Some(vec![english]));
}

#[test]
fn what_can_t_be_sent_is_refused_with_its_place() {
    for (emails, said) in [
        (with("cdoe", "subject", "x"), "emails.en.cdoe: there is no such section"),
        (
            with("code", "sbject", "x"),
            "emails.en.code.sbject: there is no such text",
        ),
        (
            with("events", "body_file", "x"),
            "emails.en.events.body_file: there is no such text",
        ),
        (
            with("words", "passkey", "x"),
            "emails.en.words.passkey: there is no such method",
        ),
        (
            with("words", "passkeys", "{{ app_name }}"),
            "emails.en.words.passkeys: it uses {{ app_name }}, and may use nothing",
        ),
        (with("code", "intro", " "), "emails.en.code.intro: it is blank"),
        (
            with("code", "intro", "{{ cod }}"),
            "emails.en.code.intro: it uses {{ cod }}, and may use app_name, site_url, email, code",
        ),
        (
            with("code", "intro", "{{ code"),
            "emails.en.code.intro: it has an unclosed {{",
        ),
        // A shared sentence is one of three, said only by its own e-mails, with what each of them has.
        (
            with("shared", "intro", "x"),
            "emails.en.shared.intro: there is no such text",
        ),
        (
            with("change", "expiry", "x"),
            "emails.en.change.expiry: there is no such text",
        ),
        (
            with("shared", "expiry", "{{ code }}"),
            "emails.en.shared.expiry: it uses {{ code }}, and may use app_name, site_url, email, lifetime_minutes",
        ),
        (
            with("shared", "not_you", "{{ way }}"),
            "emails.en.shared.not_you: it uses {{ way }}, and may use app_name, site_url, email",
        ),
        // A sentence uses no other, and a body those of its own e-mail.
        (
            with("code", "intro", "{{ expiry }}"),
            "emails.en.code.intro: it uses {{ expiry }}",
        ),
        (
            with("code", "body", "{{ code }} {{ button }}"),
            "emails.en.code.body: it uses {{ button }}",
        ),
        (
            with("change", "body", "{{ added }}"),
            "emails.en.change.body: it uses {{ added }}",
        ),
        (
            with("events", "new_device", "{{ way }}"),
            "emails.en.events.new_device: it uses {{ way }}",
        ),
        // No secret in a subject, which is logged.
        (
            with("code", "subject", "{{ code }}"),
            "emails.en.code.subject: it uses {{ code }}",
        ),
        (
            with("confirm", "subject", "{{ link }}"),
            "emails.en.confirm.subject: it uses {{ link }}",
        ),
        // An e-mail that signs nobody in.
        (
            with("code", "body", "{{ intro }}"),
            "emails.en.code.body: neither it nor a sentence it uses has {{ code }}",
        ),
        (
            with("confirm", "body", "x"),
            "emails.en.confirm.body: neither it nor a sentence it uses has {{ link }}",
        ),
        (
            Emails::default().text("el", "link", "body", "x"),
            "emails.el.link.body: neither",
        ),
        (
            Emails::default().text("fr", "link", "body", "x"),
            "emails.fr.link.body: neither",
        ),
        (
            Emails::default().text("e n", "link", "body", "x"),
            "emails.e n: \"e n\" is not a language tag",
        ),
        (
            with("code", "intro", "x").text("EN", "code", "intro", "x"),
            "emails.en: the language is named twice",
        ),
        (
            with("code", "body_file", "nowhere.html"),
            "emails.en.code.body_file: nowhere.html can't be read",
        ),
        (
            with("code", "body_file", "a").text("en", "code", "body", "b"),
            "emails.en.code.body_file: the body is given too",
        ),
    ] {
        let why = refused(&emails);
        assert!(why.starts_with(said), "{why:?} for {said:?}");
    }
    // The code is reached through a sentence.
    assert!(compiled(&with("code", "body", "{{ intro }}").text("en", "code", "intro", "{{ code }}")).is_ok());

    let layout = |html: Option<&str>, file: Option<&str>| Emails {
        layout: Some(Layout {
            html: html.map(str::to_owned),
            file: file.map(PathBuf::from),
        }),
        ..Emails::default()
    };
    for (emails, said) in [
        (layout(Some("x"), None), "emails.layout: it does not use {{ content }}"),
        (
            layout(Some("{{ content }}{{ email }}"), None),
            "emails.layout: it uses {{ email }}",
        ),
        (layout(None, None), "emails.layout: it needs one of html and file"),
        (
            layout(Some("{{ content }}"), Some("a")),
            "emails.layout: it needs one of html and file",
        ),
        (
            layout(None, Some("nowhere.html")),
            "emails.layout: nowhere.html can't be read",
        ),
        (
            Emails {
                app_name: Some(" ".to_owned()),
                ..Emails::default()
            },
            "emails.app_name: it is blank",
        ),
        (
            Emails {
                language: Some("fr".parse().unwrap()),
                ..Emails::default()
            },
            "emails.language: there are no texts in fr",
        ),
    ] {
        let why = refused(&emails);
        assert!(why.starts_with(said), "{why:?} for {said:?}");
    }
    let mut empty = Emails::default();
    empty.texts.insert("fr".to_owned(), Sections::default());
    assert_eq!(refused(&empty), "emails.fr: it has no texts");
}
