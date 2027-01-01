# Secrets, limits and settings

- **A link's token is 224 random bits; a refresh token and a code's `request` 256**, from the operating system's
  generator. Only their SHA-256 is stored. A link is good for `MagicLinkSettings::lifetime` (ten minutes, the most ASVS
  6.5.5 allows).
- **Links land only where allowed**: on the page asked for, else the page the request came from, each only if the
  allow list has it, else on the site.
- **A user's own metadata is 2,048 bytes at most**, or the host's number, so that its access token
  [stays small enough to send](users.md#metadata).
- **Nothing secret is logged.** Tokens, codes, links, hashes, e-mail bodies and keys are `Secret`s, which
  print as `[redacted]`. [Spans](../traces.md) hold ids and outcomes. `tests/logs.rs` listens to a whole run
  and looks for them.

## E-mail

Two limits. A request refused by one uses up neither.

- **One e-mail to an address in an interval** (`email_interval`), whichever method sends it. An admin's
  link takes the interval too. An e-mail that signs its user in ends the interval, in the step that uses it up: whoever
  signs out at once, or signs in on another device, is sent the next without a wait. One never used holds it still, and
  so does one only opened.
- **`emails_per_hour` in all**, over any sixty minutes. Each instance counts its own, in memory: *n*
  instances send up to *n* times as many, and a restart starts over. Size it to what the mail provider
  allows, divided by the instances, and to the busiest hour. The [odds](email-code.md#the-odds) of guessing
  a code grow with it.

Past either, nothing is sent and nothing is said; the audit log knows. Two exceptions:

- **a user proving itself again** is held by no interval, and past the hour's allowance gets a 429
  `too_many_emails` with `Retry-After` (RFC 6585 section 4);
- **[the notices](users.md#what-the-user-is-told)** are held by no interval either. That of a way in added or removed
  is always sent; that of a suspicious attempt takes one of the hour's allowance.

Whoever names enough users can spend the hour's allowance, and whoever asks for one address each interval can take
every turn it has, so that its user is sent nothing. Limiting each client is the host's, in front of the server.

## Settings

An unsafe configuration is refused when the service or the method is made: no ES256 signing key, an admin
key with its private part, a plain HTTP issuer that isn't local, a lifetime or a number of tries out of
range, sign-up by invitation with [nothing to ask](users.md#by-invitation) who is invited, no method, two methods of
one name or one named `email`, a template with a variable its e-mail does not have, or a method's template without its
`{{ code }}` or `{{ link }}`. Settings read [from a file](../getting-started.md#settings-from-a-file) go through the
same checks.
