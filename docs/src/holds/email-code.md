# E-mailed codes

An e-mailed code is six digits, made safe by everything around it.

- **It comes from the operating system's generator**, and only its hash is stored.
- **It is good once**, for `EmailCodeSettings::lifetime` (ten minutes, the most ASVS 6.5.5 allows). A new
  code replaces the one before of its kind.
- **It allows `EmailCodeSettings::attempts` tries** (five). The database counts each before the code is
  compared, so tries made at once all count. After them the right code is refused too. A client is told
  the number when it asks for a code.
- **Every refusal is the same `code_invalid`**, to the byte: no such user, no code waiting, or a code
  wrong, expired, used or out of tries. The comparison is always made, in constant time. A banned user is
  told so only for the right code. A code out of tries is not told apart, since that would say the address
  has a user.
- **A code is never taken as a link's token**: at `/magic-link/verify` or `/magic-link/open` it is
  `link_invalid`.

## Proving oneself again

A code asked for with a user's token is bound to the session that asked:

- Only a try with that session's token reaches it. Any other try is at the address's sign-in code, as if
  this one were not there (the audit log says `other_session`).
- It waits beside the sign-in code, and neither replaces the other.
- Each try at such a code is also counted for the user, across codes (RFC 4226 section 7.3). After `attempts`,
  every such code is refused until no try was made for `EmailCodeSettings::again_quiet` (five minutes; one
  to sixty). The right code starts the count over.
- Only the session's holder can spend that count, so strangers can't lock a user out.

Links are bound the same way, at the step where the proof counts: `/magic-link/session` trades the link's
code only with the token of the session that asked, and otherwise refuses it as unknown (`invalid_grant`)
without using it up. Their tries are not counted: a link's token is 224 random bits and its code 256.

## The odds

One guess is right one time in a million, and a code's five tries one time in 200 000.

| Who guesses | Held by | Tries an hour | Odds in an hour | In a day |
|---|---|---|---|---|
| anyone, at one address | one code in `email_interval` (a minute) | 300 | 0.03 % | 0.7 % |
| anyone, at all addresses | `emails_per_hour` (at 30), for each instance | 150 | 0.015 % | 0.36 % |
| the holder of a session, at its user's codes | the user's count, at the default `again_quiet` | 60 | 0.006 % | 0.14 % |

At the shortest `again_quiet`, a minute, the last is 300 an hour. Whoever holds the session can add the
first path to it.
