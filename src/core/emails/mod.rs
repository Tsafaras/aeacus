//! The e-mails: five of them, written in English and in Greek (`en.toml`, `el.toml`), and a host's own words
//! in place of any of it ([`Emails`]). All of it is checked when the service is built, so that an e-mail is
//! never sent with a hole in it.
//!
//! A text is a template with plain variables (`{{ app_name }}`). An e-mail's `body` may use its own sentences
//! too, by their keys; the sentences stand in the `layout`, which is around every e-mail. A sentence that
//! several e-mails say is written once, under `shared`, and each may say it its own way. A text is the host's,
//! and trusted HTML but for a subject and a word, which are plain; a variable's value is not, and is escaped.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use url::Url;

use crate::core::language::Language;
use crate::core::model::Json;
use crate::core::ports::Email;
use crate::core::secret::Secret;
use crate::core::service::{Change, Suspicion};

/// The languages the crate has texts in, each in a file with the shape of a host's `[emails.<tag>]`.
const WRITTEN: [(Language, &str); 2] = [
    (Language::ENGLISH, include_str!("en.toml")),
    (Language::GREEK, include_str!("el.toml")),
];

// The bodies, the same in each language, which has its own sentences in them.
const CODE: &str = "<p>{{ intro }}</p>\n\
    <p style=\"font-size:32px;font-weight:bold;letter-spacing:4px;margin:16px 0\">{{ code }}</p>\n\
    <p>{{ expiry }}</p>\n\
    <p>{{ ignore }}</p>";
const LINK: &str = "<p>{{ intro }}</p>\n\
    <p style=\"margin:24px 0\"><a href=\"{{ link }}\" style=\"background:#1d4ed8;border-radius:6px;color:#ffffff;\
    display:inline-block;font-weight:bold;padding:12px 24px;text-decoration:none\">{{ button }}</a></p>\n\
    <p>{{ expiry }}</p>\n\
    <p>{{ ignore }}</p>";
const CHANGE: &str = "<p>{{ intro }}</p>\n\
    <p><strong>{{ change }}</strong></p>\n\
    <p>{{ not_you }}</p>";
const ATTEMPT: &str = "<p>{{ intro }}</p>\n\
    <p><strong>{{ event }}</strong> {{ how }}</p>\n\
    <p>{{ was_you }} {{ not_you }}</p>";

/// Each e-mail's body.
const BODIES: [(&str, &str); 5] = [
    ("code", CODE),
    ("link", LINK),
    ("confirm", LINK),
    ("change", CHANGE),
    ("attempt", ATTEMPT),
];

/// What is around every e-mail: inline styles, and nothing fetched, which a mail program would block and
/// which would tell who opened it. The text's styles are on the card, since many a mail program drops `body`:
/// without its colour, a dark one would write light text on the white.
const LAYOUT: &str = "<!DOCTYPE html>\n\
    <html lang=\"{{ language }}\">\n\
    <head>\n\
    <meta charset=\"utf-8\">\n\
    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
    <title>{{ app_name }}</title>\n\
    </head>\n\
    <body style=\"background:#f4f4f5;margin:0;padding:24px\">\n\
    <div style=\"background:#ffffff;border-radius:8px;color:#18181b;font-family:Arial,Helvetica,sans-serif;\
    font-size:16px;line-height:1.5;margin:0 auto;max-width:480px;padding:24px\">\n\
    <p style=\"font-weight:bold;margin:0 0 16px\">{{ app_name }}</p>\n\
    {{ content }}\n\
    </div>\n\
    </body>\n\
    </html>\n";

/// The variables of every e-mail.
const OF_EVERY: [&str; 3] = ["app_name", "site_url", "email"];

/// The variables a section's texts may use, beside [`OF_EVERY`]. An event is a sentence of an attempt's e-mail;
/// a word has none, since it is a variable's value itself.
fn own_variables(section: &str) -> &'static [&'static str] {
    match section {
        "code" => &["code", "lifetime_minutes"],
        "link" | "confirm" => &["link", "redirect_to", "lifetime_minutes"],
        "change" => &["way"],
        "attempt" | "events" => &["method"],
        _ => &[],
    }
}

/// The e-mails that say a sentence of `shared`: none for a key it does not have.
fn users(key: &str) -> &'static [&'static str] {
    match key {
        "expiry" | "ignore" => &["code", "link", "confirm"],
        "not_you" => &["change", "attempt"],
        _ => &[],
    }
}

/// The e-mails as a host changes them: a word, a sentence, the whole of one or what is around them all. What
/// it does not name is the crate's own, in English and in Greek.
///
/// Read from a host's configuration as [`crate::AuthConfig`] is, each language's texts under its tag
/// (`[emails.el.code]`), or made in code:
///
/// ```
/// use aeacus::core::emails::Emails;
///
/// let emails = Emails {
///     app_name: Some("Acme".to_owned()),
///     ..Emails::default()
/// }
/// .text("en", "words", "passkeys", "Security key")
/// .text("en", "code", "subject", "{{ app_name }}: your code");
/// ```
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(try_from = "Read")]
pub struct Emails {
    /// What the application calls itself to its users. None: the site URL's host.
    pub app_name: Option<String>,
    /// The language of an e-mail to a user whose own is not known. None: the first of `languages`, or English.
    pub language: Option<Language>,
    /// The languages e-mails are sent in: one left out is off. None: every one there are texts in.
    pub languages: Option<Vec<Language>>,
    /// What is around every e-mail, in every language.
    pub layout: Option<Layout>,
    /// Each language's own texts: by its tag, a section (an e-mail, `shared`, `events`, `words`), then a key. An e-mail
    /// takes `body_file` in place of `body`. A language the crate has no texts in is added by naming it, and a
    /// text it does not name is in the default language, or in English.
    pub texts: BTreeMap<String, Sections>,
    /// Where a relative path of a file starts. Empty: where the process runs.
    pub folder: PathBuf,
}

/// A language's texts, by section and key.
pub type Sections = BTreeMap<String, BTreeMap<String, String>>;

/// The HTML around every e-mail, given here or in a file, not both. It must use `{{ content }}`, the
/// e-mail's body, and may use `{{ language }}`, `{{ app_name }}` and `{{ site_url }}`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layout {
    /// The HTML.
    pub html: Option<String>,
    /// The file it is in.
    pub file: Option<PathBuf>,
}

/// As a host's configuration has it: the languages beside the settings.
#[derive(Deserialize)]
struct Read {
    app_name: Option<String>,
    language: Option<Language>,
    languages: Option<Vec<Language>>,
    layout: Option<Layout>,
    #[serde(flatten)]
    texts: Json,
}

impl TryFrom<Read> for Emails {
    type Error = String;

    fn try_from(read: Read) -> Result<Self, String> {
        let texts = read.texts.into_iter().map(|(tag, sections)| {
            // A setting misspelt is read as a language too: its name is told.
            let sections = serde_json::from_value(sections).map_err(|error| format!("emails.{tag}: {error}"))?;
            Ok((tag, sections))
        });
        Ok(Self {
            app_name: read.app_name,
            language: read.language,
            languages: read.languages,
            layout: read.layout,
            texts: texts.collect::<Result<_, String>>()?,
            folder: PathBuf::new(),
        })
    }
}

impl Emails {
    /// The same with one text of a language changed: `section` is an e-mail (`code`, `link`, `confirm`,
    /// `change`, `attempt`), `shared`, `events` or `words`.
    pub fn text(mut self, language: &str, section: &str, key: &str, text: &str) -> Self {
        let sections = self.texts.entry(language.to_owned()).or_default();
        let texts = sections.entry(section.to_owned()).or_default();
        texts.insert(key.to_owned(), text.to_owned());
        self
    }

    fn file(&self, name: &Path) -> Result<String, String> {
        let path = self.folder.join(name);
        std::fs::read_to_string(&path).map_err(|error| format!("{} can't be read: {error}", path.display()))
    }

    /// Every text checked, and each e-mail of each language put together. `methods` are the names of the
    /// service's, which a word may be of.
    pub(crate) fn compile(&self, site_url: &str, methods: &[&str]) -> Result<Compiled, String> {
        let layout = self.layout_text().map_err(|why| format!("emails.layout: {why}"))?;
        let texts = self.all_texts(methods)?;
        let first = self.languages.as_ref().and_then(|on| on.first().copied());
        let default = self.language.or(first).unwrap_or(Language::ENGLISH);
        let around = fill(&layout, &around(default, vec![Part::Variable("content")]));
        if !around
            .map_err(|why| format!("emails.layout: {why}"))?
            .contains(&Part::Variable("content"))
        {
            return Err("emails.layout: it does not use {{ content }}".to_owned());
        }
        if !texts.contains_key(&default) {
            return Err(format!("emails.language: there are no texts in {default}"));
        }
        let on = |language: &Language| self.languages.as_ref().is_none_or(|on| on.contains(language));
        if !on(&default) {
            return Err(format!("emails.language: {default} is not one of emails.languages"));
        }
        let mut named = self.languages.iter().flatten();
        if let Some(missing) = named.find(|language| !texts.contains_key(language)) {
            return Err(format!("emails.languages: there are no texts in {missing}"));
        }
        let made = |language: &Language| Made::of([*language, default, Language::ENGLISH], &texts, &layout);
        let host = Url::parse(site_url)
            .ok()
            .and_then(|url| Some(url.host_str()?.to_owned()));
        let app_name = self.app_name.clone().or(host).unwrap_or_default();
        if app_name.trim().is_empty() {
            return Err("emails.app_name: it is blank".to_owned());
        }
        let others = texts.keys().filter(|language| **language != default && on(language));
        let others: Vec<Language> = others.copied().collect();
        Ok(Compiled {
            app_name,
            site_url: site_url.to_owned(),
            languages: std::iter::once(default).chain(others.iter().copied()).collect(),
            default: made(&default)?,
            others: others.iter().map(made).collect::<Result<_, _>>()?,
        })
    }

    fn layout_text(&self) -> Result<Cow<'_, str>, String> {
        match &self.layout {
            None => Ok(LAYOUT.into()),
            Some(Layout {
                html: Some(html),
                file: None,
            }) => Ok(html.into()),
            Some(Layout {
                html: None,
                file: Some(file),
            }) => Ok(self.file(file)?.into()),
            Some(_) => Err("it needs one of html and file".to_owned()),
        }
    }

    /// Each language's texts, the host's in place of the crate's, each of the host's checked by itself.
    fn all_texts(&self, methods: &[&str]) -> Result<BTreeMap<Language, Found<'_>>, String> {
        let mut all = BTreeMap::new();
        for (language, file) in WRITTEN {
            // Ours, and still refused like a host's: never a panic.
            let sections = written(file).map_err(|error| format!("emails: the crate's {language} texts: {error}"))?;
            let texts = sections.into_iter().flat_map(|(section, texts)| {
                let text = move |(key, text): (String, String)| ((section.clone(), key), Cow::from(text));
                texts.into_iter().map(text)
            });
            all.insert(language, texts.collect::<Found>());
        }
        // Taken before the host's own come in: English has every section and key there is.
        let english = all.get(&Language::ENGLISH).cloned().unwrap_or_default();
        let mut named = BTreeSet::new();
        for (tag, sections) in &self.texts {
            let language: Language = tag.parse().map_err(|why| format!("emails.{tag}: {why}"))?;
            if !named.insert(language) {
                return Err(format!("emails.{tag}: the language is named twice"));
            }
            if sections.values().all(BTreeMap::is_empty) {
                return Err(format!("emails.{tag}: it has no texts"));
            }
            let own = all.entry(language).or_default();
            for (section, texts) in sections {
                // An e-mail may say a shared sentence its own way.
                let known = |key: &str| {
                    english.contains_key(&(section.clone(), key.to_owned())) || users(key).contains(&section.as_str())
                };
                if !english.keys().any(|(name, _)| name == section) {
                    return Err(format!("emails.{tag}.{section}: there is no such section"));
                }
                for (key, text) in texts {
                    let refused = |why: String| format!("emails.{tag}.{section}.{key}: {why}");
                    let (key, text) = if key == "body_file" && known("body") {
                        if texts.contains_key("body") {
                            return Err(refused("the body is given too".to_owned()));
                        }
                        ("body", Cow::from(self.file(Path::new(text)).map_err(refused)?))
                    } else {
                        (key.as_str(), Cow::from(text))
                    };
                    if !known(key) && !(section == "words" && methods.contains(&key)) {
                        let what = if section == "words" { "method" } else { "text" };
                        return Err(refused(format!("there is no such {what}")));
                    }
                    if text.trim().is_empty() {
                        return Err(refused("it is blank".to_owned()));
                    }
                    // A body is checked with the sentences it uses, when it is put together.
                    if key != "body" {
                        fill(&text, &names(section, key)).map_err(refused)?;
                    }
                    own.insert((section.clone(), key.to_owned()), text);
                }
            }
        }
        Ok(all)
    }
}

/// A language's texts, by section and key.
type Found<'a> = BTreeMap<(String, String), Cow<'a, str>>;

/// What a text that is no body may use. A code or a link is refused in a subject: it is no
/// [`Secret`], and a mailer logs it.
fn names(section: &str, key: &str) -> Vec<(&'static str, Vec<Part>)> {
    let secret = |name: &str| key == "subject" && matches!(name, "code" | "link");
    let alone = [section];
    let said_by: &[&str] = if section == "shared" { users(key) } else { &alone };
    // A shared sentence has only what every e-mail that says it has.
    let in_all = |name: &str| said_by.iter().all(|email| own_variables(email).contains(&name));
    let every = OF_EVERY.iter().filter(|_| section != "words");
    let own = said_by.first().map_or(&[][..], |email| own_variables(email));
    every
        .chain(own.iter().filter(|name| !secret(name) && in_all(name)))
        .map(|name| (*name, vec![Part::Variable(name)]))
        .collect()
}

/// What the layout may use, for an e-mail's body in a language.
fn around(language: Language, content: Vec<Part>) -> [(&'static str, Vec<Part>); 4] {
    [
        ("content", content),
        ("language", vec![Part::Text(language.to_string())]),
        ("app_name", vec![Part::Variable("app_name")]),
        ("site_url", vec![Part::Variable("site_url")]),
    ]
}

/// A piece of a text: itself, or a variable, whose value each e-mail has its own.
#[derive(Debug, Clone, PartialEq)]
enum Part {
    Text(String),
    Variable(&'static str),
}

/// A text with each `{{ name }}` in it taken from `names`. A name not among them, and a `{{` left open, are
/// refused.
fn fill<'a>(text: &str, names: &[(&'a str, Vec<Part>)]) -> Result<Vec<Part>, String> {
    let mut parts = Vec::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once("{{") {
        let (name, after) = after.split_once("}}").ok_or("it has an unclosed {{")?;
        let name = name.trim();
        let Some((_, filled)) = names.iter().find(|(known, _)| *known == name) else {
            let known: Vec<&'a str> = names.iter().map(|(known, _)| *known).collect();
            let known = if known.is_empty() {
                "nothing".to_owned()
            } else {
                known.join(", ")
            };
            return Err(format!("it uses {{{{ {name} }}}}, and may use {known}"));
        };
        parts.push(Part::Text(before.to_owned()));
        parts.extend(filled.iter().cloned());
        rest = after;
    }
    parts.push(Part::Text(rest.to_owned()));
    Ok(parts)
}

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&#34;")
        .replace('\'', "&#39;")
}

/// Which e-mail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    Code,
    Link,
    Confirm,
    Change(Change),
    Attempt(Suspicion),
}

impl Kind {
    const ALL: [Self; 11] = [
        Self::Code,
        Self::Link,
        Self::Confirm,
        Self::Change(Change::Added),
        Self::Change(Change::Removed),
        Self::Change(Change::Renewed),
        Self::Attempt(Suspicion::AfterFailedTries),
        Self::Attempt(Suspicion::AfterAway),
        Self::Attempt(Suspicion::SecondStepFailed),
        Self::Attempt(Suspicion::NewDevice),
        Self::Attempt(Suspicion::NewAddress),
    ];

    fn section(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Link => "link",
            Self::Confirm => "confirm",
            Self::Change(_) => "change",
            Self::Attempt(_) => "attempt",
        }
    }

    /// The one sentence of several that says what happened: what a body calls it, and where it is.
    fn told(self) -> Option<(&'static str, &'static str, &'static str)> {
        match self {
            Self::Change(change) => Some(("change", "change", change.name())),
            Self::Attempt(event) => Some(("event", "events", event.name())),
            _ => None,
        }
    }

    /// The variable the e-mail is for: without it, it would sign nobody in.
    fn needed(self) -> Option<&'static str> {
        match self {
            Self::Code => Some("code"),
            Self::Link | Self::Confirm => Some("link"),
            _ => None,
        }
    }
}

/// An e-mail put together: its subject, and its layout, body and sentences in one.
struct Template {
    subject: Vec<Part>,
    html: Vec<Part>,
}

/// A language's e-mails and words.
struct Made {
    language: Language,
    /// One of each [`Kind::ALL`].
    templates: HashMap<Kind, Template>,
    words: HashMap<String, String>,
}

impl Made {
    /// `sources` are the languages a text is looked for in, this one first.
    fn of(sources: [Language; 3], texts: &BTreeMap<Language, Found<'_>>, layout: &str) -> Result<Self, String> {
        let find = |section: &str, key: &str| {
            let at = (section.to_owned(), key.to_owned());
            let shared = users(key).contains(&section);
            let shared = shared.then(|| ("shared".to_owned(), key.to_owned()));
            // The e-mail's own before the shared one, in one language before the next.
            let found = sources.iter().find_map(|source| {
                let texts = texts.get(source)?;
                let text = texts.get(&at).or_else(|| texts.get(shared.as_ref()?))?;
                Some((*source, text))
            });
            found.ok_or_else(|| format!("emails.{}.{section}.{key}: there is none", sources[0]))
        };
        let filled = |section: &str, key: &str, names: &[(&str, Vec<Part>)]| {
            let (source, text) = find(section, key)?;
            fill(text, names).map_err(|why| format!("emails.{source}.{section}.{key}: {why}"))
        };
        let sentence = |section: &str, key: &str| filled(section, key, &names(section, key));
        let mut templates = HashMap::new();
        for kind in Kind::ALL {
            let section = kind.section();
            let mut inside = names(section, "body");
            // English has every key there is, its own and the shared ones: one that the host says for this
            // e-mail alone is under both.
            let keys = texts.get(&Language::ENGLISH).into_iter().flat_map(BTreeMap::keys);
            let keys = keys.filter(|(name, key)| name == section || name == "shared" && users(key).contains(&section));
            for key in keys.map(|(_, key)| key).collect::<BTreeSet<_>>() {
                // Which of these three is so, `{{ change }}` says.
                if !matches!(key.as_str(), "subject" | "body" | "added" | "removed" | "renewed") {
                    inside.push((key.as_str(), sentence(section, key)?));
                }
            }
            if let Some((name, section, key)) = kind.told() {
                inside.push((name, sentence(section, key)?));
            }
            let content = filled(section, "body", &inside)?;
            if let Some(needed) = kind.needed()
                && !content.contains(&Part::Variable(needed))
            {
                let (source, _) = find(section, "body")?;
                return Err(format!(
                    "emails.{source}.{section}.body: neither it nor a sentence it uses has {{{{ {needed} }}}}"
                ));
            }
            let html = fill(layout, &around(sources[0], content))?;
            let subject = sentence(section, "subject")?;
            templates.insert(kind, Template { subject, html });
        }
        // The last source first, so that a nearer one's word takes the place of a farther one's.
        let words = sources.iter().rev().filter_map(|source| texts.get(source)).flatten();
        let words = words.filter(|((section, _), _)| section == "words");
        Ok(Self {
            language: sources[0],
            templates,
            words: words
                .map(|((_, name), word)| (name.clone(), word.clone().into_owned()))
                .collect(),
        })
    }
}

/// The crate's own texts of a language: its file's, and the bodies.
fn written(file: &str) -> Result<Sections, toml::de::Error> {
    let mut sections: Sections = toml::from_str(file)?;
    for (section, body) in BODIES {
        let texts = sections.entry(section.to_owned()).or_default();
        texts.insert("body".to_owned(), body.to_owned());
    }
    Ok(sections)
}

/// The e-mails of a service, checked and put together ([`Emails::compile`]).
pub(crate) struct Compiled {
    app_name: String,
    site_url: String,
    /// The languages e-mails are sent in, the default first and then by their tags.
    pub(crate) languages: Vec<Language>,
    /// In the default language.
    default: Made,
    others: Vec<Made>,
}

impl Compiled {
    /// What is written in a language, or in the default one.
    fn made(&self, language: Option<Language>) -> &Made {
        let other = self.others.iter().find(|made| Some(made.language) == language);
        other.unwrap_or(&self.default)
    }

    /// What people call a method or a kind of way in, by its name: that name, for one without a word.
    pub(crate) fn word<'a>(&'a self, language: Option<Language>, name: &'a str) -> &'a str {
        self.made(language).words.get(name).map_or(name, String::as_str)
    }

    /// An e-mail to an address, `values` its own variables'.
    pub(crate) fn email(&self, language: Option<Language>, kind: Kind, to: &str, values: &[(&str, &str)]) -> Email {
        let every = [
            ("app_name", self.app_name.as_str()),
            ("site_url", &self.site_url),
            ("email", to),
        ];
        let value = |name: &str| {
            let found = every.iter().chain(values).find(|(given, _)| *given == name);
            found.map_or("", |(_, value)| value)
        };
        let written = |parts: &[Part], escape: fn(&str) -> String| -> String {
            let written = parts.iter().map(|part| match part {
                Part::Text(text) => text.clone(),
                Part::Variable(name) => escape(value(name)),
            });
            written.collect()
        };
        let template = &self.made(language).templates[&kind];
        // A line's end in a subject would start a header of its own (RFC 5322 section 2.2).
        let subject = written(&template.subject, str::to_owned).replace(char::is_control, " ");
        Email {
            to: to.to_owned(),
            subject,
            html: Secret::new(written(&template.html, escape)),
        }
    }
}

#[cfg(test)]
#[path = "../tests/emails.rs"]
mod tests;
