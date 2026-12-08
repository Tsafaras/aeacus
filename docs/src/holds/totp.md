# What it holds to: the second step

- **A second step is a code from an authenticator app** (`methods/totp/`, the `totp` feature), after any
  first step and never a way in by itself. The codes are RFC 6238's as the apps make them: HMAC-SHA-1
  (RFC 4226 section 5.3), six digits, a time step of thirty seconds. They are computed here, in a few
  lines over the `hmac` and `sha1` crates, and held to the test vectors of RFC 4226 Appendix D and RFC
  6238 Appendix B.
  - **Off, offered or required.** Off is a host that names none. Named, it is asked of every user who
    turned it on; with `TotpSettings::required`, of every user, and one without it is given a ticket
    that says `"enroll": true`, good for `/totp/enroll` and then `/totp/verify`: its secret is made and
    confirmed before it has any session.
  - **Turning it on** is for a user who has just proved itself again (above; OWASP ASVS 5.0 requirement
    7.5.1 names "MFA configuration"): `POST /totp/enroll` answers the secret once, as text and as the
    `otpauth://` URI of a QR code (the Key URI format the apps share, which no standard defines). It
    counts only once a code made from it is typed at `/totp/verify`; the answer then has ten recovery
    codes, once. A secret never confirmed is replaced by the next and deleted by `delete_expired`; one
    turned on is never made over (`second_step_on`).
  - **The secret** is 160 bits from the operating system's generator (RFC 4226 section 4, R6; the
    length of the HMAC's output, RFC 6238 section 5.1), a `Secret` in memory, and stored encrypted under
    a key the host gives (section 5.1: "storing the keys securely in the validation system"):
    XChaCha20-Poly1305 with a random nonce, bound to the user's id, so that a row copied to another
    user opens nothing. Whoever reads `auth.totp_secrets` makes no code.
  - **The key can change** (`TotpKeys`; OWASP ASVS 5.0 requirement 11.2.2: "possible to replace keys
    ... and re-encrypt data"). The host gives its keys, each with an id (letters, digits, `.`, `_`, `-`),
    oldest first; the last, the newest, seals new secrets. A secret is stored with its key's id and read
    with that key. When a code or a recovery code from it is accepted and its key is not the newest, it
    is sealed again under the newest, and the statement that uses the code up puts it in place of the
    one checked: one row, replaced in one step, never left readable by neither key.
    `Totp::secrets_by_key` counts the secrets under each key id: once an old key's count is zero, it is
    never needed again and the host drops it. A user who never signs in keeps its secret under its old
    key; an admin removes that second step to be done with the key. A secret whose key is not given
    opens under none, every code of it is refused as any wrong code is, and the server logs an error
    naming the user.
  - **A code is accepted once.** The store keeps the time step of the last code accepted and takes only
    a later one, in the statement that uses the code up: the same code sent again is refused, even
    inside its thirty seconds, and of two requests at once one wins (RFC 6238 section 5.2: the verifier
    "MUST NOT accept the second attempt"; OWASP ASVS 5.0 requirement 6.5.1).
  - **A code of the step before or after the server's is accepted, no more** (RFC 6238 section 5.2: "at
    most one time step is allowed as the network delay"; section 6, for a clock that runs ahead). So a
    code is good for up to ninety seconds, not the thirty OWASP ASVS 5.0 requirement 6.5.5 would allow
    a TOTP: phones' clocks drift, and the single use above is what bounds a code seen by someone else.
    The time is the server's (requirement 6.5.8).
  - **Tries are counted by the store before the code is compared**, in one statement, so tries made at
    once are each counted; and for the user, whatever ticket or session they come with, as RFC 4226
    section 7.3 asks ("across login sessions to prevent attacks based on multiple parallel guessing").
    After `TotpSettings::attempts` (five), every code is refused, the right one too, until no try was
    made for `second_step_lifetime`: longer than the ticket that made the last try has left, so that
    ticket is dead. Recovery codes are tried on the same count.
  - **Every refusal of the step is the same**, `second_step_invalid`, to the byte and after the same
    store calls and the same comparisons: a ticket unknown, used or run out, a code wrong, used or out
    of its steps, the tries spent, no second step. A banned user is told so only with the right code.
    That a user has a second step is told only to whoever passed the first: `tests/totp.rs` holds every
    route to it with the harness, the first step's included.
  - **A recovery code** is 120 random bits, shown as six groups of four letters and digits, and stored
    as its SHA-256 alone (OWASP ASVS 5.0 requirement 6.5.2 takes a plain hash to be enough from 112
    bits). It works once, in place of a code, and is used up by the statement that deletes its row.
  - **Knowing and keeping it.** `GET /totp` tells a user signed in whether it has a second step and how
    many recovery codes it has left, so a client knows whether to offer turning it on or off. It is the
    user's own: the bearer of a session, which has passed every step the user has, never a ticket, and
    without a token the route is refused before the store is asked. `POST /totp/recovery-codes` makes
    ten new recovery codes, shown once, with a code or a recovery code (OWASP ASVS 5.0 requirement
    7.5.1), not just a session: the code is used up, the old recovery codes deleted and the new stored in
    one step. Its refusals are the step's one. It is an audit entry (`recovery_codes_renewed`).
  - **Turning it off needs a code or a recovery code** (`POST /totp/disable`), not just a session, used
    up in the step that removes the secret and its recovery codes. An admin removes a user's second
    step (`DELETE /admin/users/{id}/totp`: a phone lost; OWASP ASVS 5.0 requirement 6.5.6). Either is
    an audit entry and an e-mail to the user (`Notice`, its `kind` `totp`).
  - **A wrong code after a first step passed is told to the user**, the first of a run, and so is the
    sign-in that follows wrong ones (`second_step_failed`, `after_failed_tries`: "A suspicious sign-in
    attempt is told to the user", under users).
  - **The token says so**: `amr` has the step's `otp` after the first step's (RFC 8176 section 2 names
    `otp` for RFC 4226 and RFC 6238; a recovery code, used once, is one too), and `acr` its one value
    (above).
  - **The odds**: three codes are right at any time, so a guess is right three times in a million, and
    five tries one time in 66 667. Then nothing is compared until five minutes pass without a try, so
    whoever keeps at it gets five tries in five minutes at best: 0.018 % an hour, 0.43 % in a day of
    it. And each try needs the ticket of a first step, or the user's session: whoever guesses has the
    user's inbox already, where each ticket cost an e-mail.
