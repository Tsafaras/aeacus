# Passkeys

A passkey is a key pair made on the user's device and bound to the site (WebAuthn Level 3). The
`webauthn-rs` crate does the ceremonies (sections 7.1 and 7.2).

- **The settings** (`PasskeySettings`): the site's id and its origins, compared exactly (section 13.4.9), the
  name a device shows, and how long a challenge is good for (five minutes; five to ten, section 15.1). An
  origin of another site, over plain HTTP but `localhost`'s, or with a path is refused.
- **A passkey never makes a user.** A user signs in some other way and adds one, after a
  [fresh proof](users.md#proving-oneself-again). The registration asks for a discoverable credential and the
  user verified, excludes the passkeys the user has, and asks for no attestation. A credential already someone's
  is refused (`identity_taken`), and one over 1023 bytes.
- **Signing in names nobody.** Anyone gets a challenge, with no `allowCredentials`; the device's answer names
  the user, who must be the passkey's owner. So there is no address to try.
- **The user must be verified by the device**, by a fingerprint, a face or a PIN (`userVerification:
  "required"`). So a passkey is two factors by itself: no second step is asked, and the token has `acr`.
- **`amr` is `pop`** (OpenID Connect EAP ACR Values 1.0 section 3). Not `hwk` or `swk`, since without
  attestation the server can't tell which.
- **A challenge is 32 random bytes, good once.** The store keeps it (section 13.4.3), and uses it up in the
  step that makes the session. The client is never given the state to keep.
- **A counter that goes backwards is refused** (section 7.2 step 22): the passkey may have been cloned. It is
  audited (`counter_backwards`) and logged. A device that keeps none, always zero, is accepted.
- **Every refusal of a sign-in is the same `passkey_invalid`**, to the byte and after the same statements of the
  store. A banned user is told so only for a right answer.
- **Nor does its time tell whether a credential is someone's** (section 14.6.2). A signature of each algorithm
  takes its own time, so an answer is checked against one record of each that a passkey may have (ES256, ES384,
  RS256): the credential's own, if it is someone's, and nobody's for the rest. It stops at the first failed check,
  so times differ by what is wrong with the answer, not by what is kept, but for the microseconds it takes to
  read a row that is there.
- **Whether a passkey may be backed up never changes** (section 7.2 step 19). An answer that says otherwise than
  the registration is refused (`invalid_answer`), after its signature is checked, not before.
- **What is kept**: the public key, the counter, the flags, a name the user gives it, and when it was added.
  It is removed as any way in is.

**A deviation**: the user handle is the user's id, 16 random bytes, where section 14.6.1 recommends 64.
`webauthn-rs` takes a UUID, and the id says nothing personal, which is what the section is after.
