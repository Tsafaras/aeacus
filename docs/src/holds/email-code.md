# E-mailed codes

An e-mailed code is six digits, made safe by everything around it.

- **It comes from the operating system's generator**, and only its hash is
  stored.
- **It belongs to the request that asked for it**
  ([below](#one-code-to-a-request)).
- **It is good once**, for `EmailCodeSettings::lifetime` (ten minutes, the most
  ASVS 6.5.5 allows).
- **It allows `EmailCodeSettings::attempts` tries** (five). The database counts
  each before the code is compared, so tries made at once all count. After them
  the right code is refused too. A client is told the number when it asks for a
  code.
- **Every refusal is the same `code_invalid`**, to the byte: a request that sent
  no code, or a code wrong, expired, used or out of tries. A banned user is told
  so only for the right code. A code out of tries is not told apart, since that
  would say the address has a user.
- **Every refusal takes the same work**, so its time doesn't say whether a code
  was e-mailed. The comparison is always made, in constant time. A try is
  counted at a request with no code too, in a row that names nobody and goes
  with the expired codes.
- **A code is never taken as a link's token**: at `/magic-link/verify` or
  `/magic-link/open` it is `link_invalid`.

## One code to a request

Whoever asks for a code is answered a `request`: 256 random bits, for every
address alike, of which only the hash is stored. The code is tried with it, and
with nothing else (ASVS 6.6.2: codes are "bound to the original authentication
request for which they were generated"). The e-mail does not hold it.

- **A stranger who knows an address can end nobody's code.** The code that a
  stranger asks for waits beside the user's, and a stranger's guesses count only
  at the stranger's own.
- **A request has one code.** Asked again with the same `request`, a code sent
  replaces the one before, its tries none. If none is sent, because it was too
  soon, the one waiting still works.
- **The right code ends all the user's**, whichever requests'.
- **A code asked for on one device is not good on another.** Ask on the device
  where it is typed.
- **What it does not stop**: an address gets one e-mail in an interval, so a
  stranger who asks each time can take every turn. The code that arrives is then
  the stranger's, and is refused on the user's page. Limiting each client is the
  host's, in front of the server ([limits](limits.md#e-mail)).

## Proving oneself again

A code asked for with a user's token is bound to the session that asked, as well
as to its request:

- Only a try with that session's token reaches it. Any other is refused as a
  wrong code, and not counted (the audit log says `other_session`).
- Each try at such a code is also counted for the user, across codes (RFC 4226
  section 7.3). After `attempts`, every such code is refused until no try was
  made for `EmailCodeSettings::again_quiet` (five minutes; one to sixty). The
  right code starts the count over.
- Only the session's holder can spend that count, so strangers can't lock a user
  out.

Links are bound the same way, at the step where the proof counts:
`/magic-link/session` trades the link's code only with the token of the session
that asked, and otherwise refuses it as unknown (`invalid_grant`) without using
it up. Their tries are not counted: a link's token is 224 random bits and its
code 256.

## The odds

One guess is right one time in a million, and a code's five tries one time in
200 000.

| Who guesses | Held by | Tries an hour | Odds in an hour | In a day |
|---|---|---|---|---|
| anyone, at one address | one code in `email_interval` (a minute) | 300 | 0.03 % | 0.7 % |
| anyone, at all addresses | `emails_per_hour` (at 30), for each instance | 150 | 0.015 % | 0.36 % |
| the holder of a session, at its user's codes | the user's count, at the default `again_quiet` | 60 | 0.006 % | 0.14 % |

At the shortest `again_quiet`, a minute, the last is 300 an hour. Whoever holds
the session can add the first path to it. A sign-in by e-mail ends the address's
interval, so each one leaves a stranger room for one code more, five tries, in
the first row.
