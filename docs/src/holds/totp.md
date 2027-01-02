# The second step

A code from an authenticator app (RFC 6238), after any first step and never a
way in by itself: HMAC-SHA-1, six digits, thirty seconds, computed here and held
to the test vectors of RFC 4226 and RFC 6238.

- **Off, offered or required.** Off if the host names none. Named, it is asked
  of every user who turned it on; with `TotpSettings::required`, of everyone,
  and a user without it gets a ticket with `"enroll": true`, to make and confirm
  a secret before it has any session.
- **Turning it on** needs a [fresh proof](users.md#proving-oneself-again) (ASVS
  7.5.1). `POST /totp/enroll` answers the secret once, as text and as an
  `otpauth://` URI. It counts once a code made from it is typed at
  `/totp/verify`, which answers ten recovery codes, once. An unconfirmed secret
  is replaced by the next; one turned on is never made over (`second_step_on`).
- **Turning it off, or making new recovery codes**, needs a code or a recovery
  code, not just a session. With neither, it needs a
  [fresh proof](users.md#proving-oneself-again) by a passkey, which is the "full
  re-authentication" of ASVS 7.5.1: two factors by itself. So a user whose phone
  is lost needs no admin. Any other way in's proof is one factor, and is refused
  there (`insufficient_user_authentication`). An admin can remove a user's (ASVS
  6.5.6). The user is e-mailed when it is turned on or off, and when
  new recovery codes are made.
- **A code is accepted once.** The store keeps the time step of the last one
  accepted and takes only a later one (RFC 6238 section 5.2; ASVS 6.5.1).
- **The step before and after the server's are accepted too** (RFC 6238 sections
  5.2 and 6), since phones' clocks drift. So a code is good for up to ninety
  seconds, not the thirty of ASVS 6.5.5.
- **Tries are counted for the user before the code is compared** (RFC 4226
  section 7.3), recovery codes on the same count. After `TotpSettings::attempts`
  (five), every code is refused until no try was made for
  `second_step_lifetime`.
- **Every refusal is the same `second_step_invalid`**, to the byte and after the
  same store calls. A banned user is told so only with the right code.
- **A recovery code** is 120 random bits, in six groups of four, stored as its
  SHA-256 and good once.
- **The token says so**: `amr` gets the step's `otp`, and
  [`acr`](../access-token.md) its one value.

## The secret and its key

- **The secret is 160 random bits**, stored encrypted under a key of the host's
  (RFC 6238 section 5.1): XChaCha20-Poly1305 with a random nonce, bound to the
  user's id, so a row copied to another user opens nothing.
- **The key can change** (`TotpKeys`; ASVS 11.2.2). The host gives its keys
  oldest first, each with an id; the last seals. A secret under an older key is
  sealed again when a code from it is accepted, in the same step.
  `Totp::secrets_by_key` counts the secrets under each: at zero, drop the key. A
  user who never signs in keeps its secret under the old one, until an admin
  removes that second step.
- **A secret whose key is not given** refuses every code, and the server logs an
  error naming the user.

## The odds

Three codes are right at any time, so five tries are right one time in 66 667.
Then nothing is compared for five minutes: 0.018 % an hour, 0.43 % in a day.
Each try needs the ticket of a first step, or the user's session.
