# The e-mails

The crate writes every e-mail it sends, in English and in Greek. A host changes
as little of them as it likes: a word, a sentence, or the whole of one. What it
does not name stays the crate's own.

All of it is under `[emails]` in
[`aeacus.toml`](getting-started.md#settings-from-a-file), or in code, where
`Emails` is one of the pieces of `Required`. It is checked when the service is
made: a mistake stops the start, and never leaves a hole in an e-mail.

```toml
[emails]
app_name = "Acme"         # what users know you as; left out, the site URL's host
language = "en"           # for a user whose language is not known; left out, the first of `languages`, or English
languages = ["en", "el"]  # those e-mails are sent in; left out, every one there are texts in
```

## Three sizes of change

**A word**, changed everywhere it is used:

```toml
[emails.en.words]
passkeys = "Security key"
```

**A sentence**, with any of the e-mail's variables in it:

```toml
[emails.en.code]
subject = "Your {{ app_name }} code"

[emails.en.shared]
expiry = "Use it within {{ lifetime_minutes }} minutes."
```

Some sentences are said by several e-mails: `expiry` and `ignore` by those with
a code or a link, `not_you` by the two notices. Under `shared`, one is changed
in each of them; under an e-mail's own section (`[emails.en.link]`), in that one
alone. A sentence is looked for in each language in turn (the user's, the
default, English): first under the e-mail's section, then under `shared`.

**Your own HTML** for one e-mail, in the file (`body`) or in one of its own
(`body_file`), and around all of them (`html`, or `file`):

```toml
[emails.en.link]
body_file = "emails/link.html"

[emails.layout]
file = "emails/layout.html"
```

The three mix. A body of yours may use the e-mail's variables and its sentences
too, yours or the crate's:

```html
<h1>{{ intro }}</h1>
<a href="{{ link }}">{{ button }}</a>
<small>{{ expiry }}</small>
```

- **Each language is changed by itself.** What is under `[emails.en]` changes
  nothing in Greek. The layout is one, for all.
- **Your text is HTML, and is trusted**: write `&amp;` for `&`. A subject and a
  word are plain text.
- **A variable's value is never trusted.** It is escaped wherever it goes; in a
  subject, which is plain, a line's end in it becomes a space.
- **A relative path** starts at the file's folder; for an `Emails` made in code,
  at `Emails::folder`, or where the process runs. A file is read once, at the
  start.

In code:

```rust
use aeacus::core::emails::{Emails, Layout};

let emails = Emails {
    app_name: Some("Acme".to_owned()),
    layout: Some(Layout { file: Some("emails/layout.html".into()), ..Layout::default() }),
    ..Emails::default()
}
.text("en", "words", "passkeys", "Security key")
.text("en", "shared", "expiry", "Use it within {{ lifetime_minutes }} minutes.");
```

## Each e-mail

Each has a `subject`, a `body` and these sentences. Its variables go anywhere in
it, beside the three every e-mail has: `app_name`, `site_url` and `email`, the
user's address.

| Section | Sent | Sentences | Variables |
|---|---|---|---|
| `code` | to sign in, or to prove oneself again | `intro`, `expiry`, `ignore` | `code`, `lifetime_minutes` |
| `link` | the same, with a link | `intro`, `button`, `expiry`, `ignore` | `link`, `redirect_to` (where it lands), `lifetime_minutes` |
| `confirm` | when a confirmation's link is asked for again (`/magic-link/resend`) | `intro`, `button`, `expiry`, `ignore` | `link`, `redirect_to`, `lifetime_minutes` |
| `change` | when a way in, a second step or a client [is added or removed, or recovery codes are made again](holds/users.md#what-the-user-is-told) | `intro`, `added`, `removed`, `renewed`, `not_you` | `way`: what was |
| `attempt` | of [a sign-in attempt to look at](holds/users.md#what-the-user-is-told) | `intro`, `how`, `was_you`, `not_you` | `method`: what it was made with |
| `shared` | not by itself: what several of the above say | `expiry` and `ignore` (`code`, `link`, `confirm`), `not_you` (`change`, `attempt`) | `lifetime_minutes`, in `expiry` and `ignore` |

Two names are for a body alone. `{{ change }}` is `added`, `removed` or
`renewed`, whichever is so, and a body does not use those three themselves.
`{{ event }}` is what happened in an attempt, one of the events:

| Section | Keys | Variables |
|---|---|---|
| `events` | `after_failed_tries`, `after_away`, `second_step_failed`, `new_device`, `new_address` | `method` |
| `words` | `email` (the address as a way in), `email_code`, `magic_link`, `passkeys`, `oidc`, `totp`, `clients` | none |

- **A word is what `way` and `method` say.** Its key is the method's name, as
  the API and the logs have it. A method of the host's own has a word under its
  name, and is called by that name without one.
- **An account at a provider is called by the provider's `title`** (`Google`),
  the same in every language. The word `oidc` is for one whose provider the host
  no longer names.
- **The layout** must use `{{ content }}`, the body. It may use
  `{{ language }}`, for `<html lang>`, `{{ app_name }}` and `{{ site_url }}`.

The crate's own sentences are in [`src/core/emails/en.toml`][en] and
[`el.toml`][el], written as a host writes them: copy a line from there into your
own file, under its section (`[code]` there is `[emails.en.code]` in yours), and
change it. Its layout has its styles inline, and fetches nothing.

[en]: https://github.com/Tsafaras/aeacus/blob/main/src/core/emails/en.toml
[el]: https://github.com/Tsafaras/aeacus/blob/main/src/core/emails/el.toml

## Which language

A user has one `language` for its e-mails, one of those e-mails are sent in.
`GET /settings` lists them.

- **A language is turned off** by leaving it out of `languages`: with
  `languages = ["en"]`, every e-mail is in English. A user who had another gets
  the default, and has theirs again if it is turned back on.
- **It is learned at a sign-in**, when the user has none: from the request's
  `Accept-Language` (RFC 9110 section 12.5.4), in the step that makes the
  session. So whoever only types an address into a page sets nothing. A later
  sign-in changes nothing.
- **The user chooses it** with `PATCH /me`, `{"language": "el"}`. `null` forgets
  it, and the next sign-in says it again.
- **A tag is looked up** (RFC 4647 section 3.4): cut from its end until there is
  a language, so `el-CY` finds `el`. What is kept is the language found, never
  the text sent. Where none is found, a sign-in keeps nothing, and a `PATCH` is
  refused.

| The e-mail | Is in |
|---|---|
| a code, a link | the user's language; else the request's; else the default |
| `change`, `attempt` | the user's language; else the default. **Never the request's** |

The last is a rule of safety. Such an e-mail may tell of someone else's sign-in,
which would otherwise choose a language its reader does not know. So even a
language that the same sign-in leaves the user waits for the next e-mail.

Nothing about the language shows in an answer before a proof, and no token has a
claim of it.

## A language of your own

Name it by its tag (RFC 5646, at most 35 characters), and write what you have:

```toml
[emails.pt-BR.code]
subject = "Seu código do {{ app_name }}"
intro = "Seu código do {{ app_name }}:"
```

A text it does not have is taken from the default language, then from English.

To have it in the crate, for everyone,
[send us the translation](https://github.com/Tsafaras/aeacus#e-mail-templates).

## What is refused

The service is not made, and the message names the language, the e-mail and the
key (`emails.en.code.expiry: it uses {{ minutes }}, …`), for:

- a section or a key there is not, a word of no method there is, a variable the
  e-mail does not have (in `shared`, one that not every e-mail saying the
  sentence has), an unclosed `{{`, and a blank text;
- a code's e-mail in which `{{ code }}` is nowhere, in its body or in a sentence
  the body uses; the same for a link's and `{{ link }}`;
- `{{ code }}` or `{{ link }}` in a subject: mailers log it, and what signs
  someone in is kept from the logs;
- a language's tag that is not one, a language named twice, one in `languages`
  with no texts, and a default one with none or not among `languages`;
- a file that can't be read, and a text given twice, in the file and in one of
  its own.
