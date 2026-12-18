# What it holds to: secrets, limits and settings

- **A link's token is 224 random bits**, from the same generator: nothing of it follows from the address.
  Only its hash (SHA-256) is stored, in `auth.magic_link_tokens`: whoever reads the table holds no link.
  It is good for `MagicLinkSettings::lifetime` (ten minutes, and no more, as a code: OWASP ASVS 5.0
  requirement 6.5.5).
- **A refresh token is 256 random bits**, from the same generator, and likewise only its hash is stored,
  in `auth.refresh_tokens`, with its parent's hash: whoever reads the table holds no session. A token is
  looked for by its hash.
- **E-mail is limited**: one e-mail to an address in an interval, whichever method sends it, and
  `emails_per_hour` in any hour in all. Past either, nothing is sent and nothing is said, but to a user
  signed in proving itself again, which no interval holds (above) and which the hour's allowance refuses
  with a 429 `too_many_emails` and `Retry-After`, the seconds until the hour has room for one (RFC 6585
  section 4: a 429 "MAY include a Retry-After header indicating how long to wait before making a new
  request"; RFC 9110 section 10.2.3's delay-seconds). That caller has proved who it is and learns of
  nobody else. The allowance is shared: whoever names enough users can spend it and keep the others' e-mails from going out until
  the hour is out (the audit log says `hourly_limit`). Limiting each client is the host's, in front of
  the server: the crate knows a client's address only from a header the host trusts.
  **`emails_per_hour` is each instance's**, counted in its memory from its start: a host running *n*
  instances behind a balancer allows up to *n* times it in all, and a restart starts the count over.
  It has no upper bound: a host sizes it to what its mail provider allows each hour, divided by the
  instances, and to its users' sign-ins and sign-ups in its busiest hour, since past it they get
  nothing (anonymously) or a 429 (proving themselves again). The anonymous odds above grow with it:
  at 30, 150 tries an hour across all addresses. The interval is claimed by one
  statement on the user's `email_sent_at` (`Users::claim_email`), before what is sent is saved: of
  requests for one address at once, one claims it and the others find it too soon. The hour's allowance
  is asked under that row's lock, and only once the interval is claimed: a request refused by one limit
  uses up neither. An admin's link, e-mailed to nobody, holds the address to its interval too.
- **Links land only where allowed**: on the site, or a page of the allow list.
- **Nothing secret is logged.** Tokens, codes, links, hashes, e-mails' bodies and keys are `Secret`s,
  which print as `[redacted]`; spans record ids and outcomes, a statement's its text and never what
  it was given, a call's where it went and never its query ("Traces"). `tests/logs.rs` listens to a
  whole run, the second step's and a provider's routes included, and looks for them.
- **An unsafe configuration is refused** (`AuthConfig::validate`, each method's settings when it is
  made, `JwkKeys::from_json`): no ES256 signing key, an admin key given with its private part, an issuer over plain HTTP
  that isn't local, lifetimes and tries out of range, no method named, two methods of one name, a
  method named `email`, a template with a variable its e-mail does not have, a method's template without
  its `{{ code }}` or `{{ link }}`.
  Settings read from the host's configuration ("Shape") are the same types, checked by the same code:
  reading them skips nothing.
