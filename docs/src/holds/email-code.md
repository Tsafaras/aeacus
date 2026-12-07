# What it holds to: e-mailed codes

- **An e-mailed code is six digits made safe by everything around it** (`methods/email_code/`): it
  comes from the operating system's generator, every code as likely as any; only its hash is stored, in
  `auth.email_codes`; it
  is good once, for `EmailCodeSettings::lifetime` (ten minutes, and no more: OWASP ASVS 5.0
  requirement 6.5.5, "Out of band requests must have a maximum lifetime of 10 minutes"); a new code replaces the one before; it
  allows `EmailCodeSettings::attempts` tries (five), each counted by the database before the code is
  compared, so tries made at once are each counted, and after them the right code is refused too; the
  comparison takes the same time whatever the code, and is made whatever the cause; and every refusal is the same `code_invalid`, to
  the byte, whether the address has no user, no code is waiting, or the code is wrong, expired, used,
  dead, or used up by another request a moment before. A banned user is told so only for the right
  code. A dead code is not told apart either: to say so without saying the address has a user, an
  address without one would have to die of the same tries, which means keeping tries for every address
  anyone types. A client is told the tries a code allows when it asks for one, and counts. The hash of a
  code is no link's token: posted to `/magic-link/verify` or opened at `/magic-link/open`, where tries
  are not counted, it is refused (`link_invalid`), since links are looked for among links alone.
  **The odds**, a code by a code: one guess is right one time in a million, and a code's five tries one
  time in 200 000. Two paths give new codes, and each is held by its own bound:
  - *Asked for by anyone* (no token): a new code for an address once in `email_interval` (a minute), so
    whoever keeps asking and guessing gets five tries a minute, 300 an hour: 0.03 % an hour, 0.7 % in a
    day of it, each minute an e-mail in the user's inbox. All addresses together are held to
    `emails_per_hour` e-mails in any hour (a sliding window, not a bucket that refills, which would allow
    twice as many in some hours), which at 30 is 150 tries an hour, for each instance of the server (the
    count is in memory, starts over at a restart, and is not shared).
  - *Asked for to prove oneself again* (the user's token): no interval, so a new code at any time; but
    such a code is bound to the session that asked for it (`email_codes.session_id`), and reached only
    by a try with that session's token: so only whoever holds the session guesses at it. A try without
    it (no token, a token no good, another session's, another user's) is at the address's sign-in code,
    as if this one were not waiting: it is not compared, not counted, and refused as at an address with
    no code, to the byte (the audit log says `other_session`). Such a code waits beside the address's
    sign-in code, and neither replaces the other, so a stranger asking for a sign-in code takes it away
    no more. Every try with the session is also counted for the user, by the store before the code is
    compared, whichever code it is at (`auth.email_code_tries`; RFC 4226 section 7.3 counts "across
    login sessions to prevent attacks based on multiple parallel guessing"): this bounds a stolen
    session. After `EmailCodeSettings::attempts` (five) every such code is refused, the right one too,
    until no try was made for `EmailCodeSettings::again_quiet` (five minutes; one to sixty): five tries
    in five minutes at best, 60 an hour: 0.006 % an hour, 0.14 % in a day of it. At the shortest quiet
    spell allowed, a minute, it is the anonymous path's 300 an hour, no more. And each new code needs
    the user's live session, and goes to the user's inbox. The right code starts the count over.
    Whoever has the session and asks anonymously too adds the two: 360 an hour, 0.036 %. Strangers
    can't spend the count, so they can't lock a user out of proving itself again: only the session's
    holder can, the user or its thief.

  The count is not kept for links: a link's token is 224 random bits, its code 256, each tried once
  (a wrong verifier uses the code up), so a guess is right one time in 2^224 at best and nothing is
  gained by counting. The interval never held a link's guessing; it keeps strangers from filling an
  inbox, and a user asking for its own link is no stranger. A link asked for to prove oneself again is
  bound too, by its flow (`magic_link_flows.asked_by`): it is opened in a browser, which carries no
  token, so opening it gives its code as for any link, and the binding is where the proof counts, at
  `/magic-link/session`, which trades the code only with the token of the session that asked. Without
  it the code is refused as an unknown one (`invalid_grant`; the audit log says `other_session`) and
  not used up. Its token, a PKCE link's, is never taken at `/magic-link/verify`.
