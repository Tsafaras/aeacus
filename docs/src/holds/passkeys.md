# Passkeys

A passkey is a key pair made on the user's device and bound to the site
(WebAuthn Level 3). The ceremonies (sections 7.1 and 7.2) are aeacus's own:
[below](#the-ceremonies).

- **The settings** (`PasskeySettings`): the site's id and its origins, compared
  exactly (section 13.4.9), the name a device shows, and how long a challenge is
  good for (five minutes; five to ten, section 15.1). An origin of another site,
  over plain HTTP but `localhost`'s, or with a path is refused.
- **No page of another origin may frame it**, unless the host names it:
  [below](#in-a-frame).
- **A passkey never makes a user.** A user signs in some other way and adds one,
  after a [fresh proof](users.md#proving-oneself-again). The registration asks
  for a discoverable credential and the user verified, excludes the passkeys the
  user has, and asks for no attestation. A credential already someone's is
  refused (`identity_taken`, the user's own too), and one over 1023 bytes.
- **Signing in names nobody.** Anyone gets a challenge, with no
  `allowCredentials`; the device's answer names the user, who must be the
  passkey's owner. So there is no address to try.
- **The user must be verified by the device**, by a fingerprint, a face or a PIN
  (`userVerification: "required"`). So a passkey is two factors by itself: no
  second step is asked, and the token has `acr`.
- **`amr` is `pop`** (OpenID Connect EAP ACR Values 1.0 section 3). Not `hwk` or
  `swk`, since without attestation the server can't tell which.
- **A challenge is 32 random bytes, good once.** The store keeps it (section
  13.4.3), and uses it up in the step that makes the session. The client is
  never given the state to keep.
- **A counter that goes backwards is refused** (section 7.2 step 22): the
  passkey may have been cloned. It is audited (`counter_backwards`) and logged.
  A device that keeps none, always zero, is accepted.
- **Every refusal of a sign-in is the same `passkey_invalid`**, to the byte and
  after the same statements of the store. A banned user is told so only for a
  right answer.
- **Nor does its time tell whether a credential is someone's** (section 14.6.2).
  A signature of each algorithm takes its own time, so an answer's is checked by
  a key of each that a passkey may have (EdDSA, ES256, RS256): the credential's
  own, if it is someone's, and nobody's for the rest. An RSA signature takes the
  time of its size, whatever the size of the key kept. An answer is refused at
  the first failed check, so times differ by what is wrong with it, not by what
  is kept, but for the microseconds it takes to read a row that is there, and
  its key.
- **Whether a passkey may be backed up never changes** (section 6.1.3). An
  answer that says otherwise than the registration is refused
  (`invalid_answer`), after its signature is checked, not before. This is
  stricter than section 7.2 step 19, which asks it only of a site whose policy
  uses the backup state.
- **What is kept**: the public key, as the device wrote it (a COSE_Key, which
  names its algorithm), the counter, whether the passkey may be backed up and
  whether it is, a name the user gives it, and when it was added. It is removed
  as any way in is.

**A deviation**: the user handle is the user's id, 16 random bytes, where
section 14.6.1 recommends 64. The id says nothing personal, which is what the
section is after, and 64 bytes would be one more thing to keep.

**Another**: `transports`, how a device said it can be reached, are not kept,
though a credential record has them (section 7.1 step 27). They are a hint, for
a browser that is given a credential's id. A sign-in gives none, and a
registration only those to leave out.

## The ceremonies

Every step of sections 7.1 and 7.2 that is the server's is in `ceremonies.rs`,
by its number, with those that are left out and why. What a device says is read
there strictly, since anyone may send it before a sign-in:

- **The algorithms** are EdDSA (on Ed25519), ES256 and RS256, offered in that
  order: the three that section 5.4 says a site that wants a wide range of
  authenticators SHOULD offer. An RSA key has 2048 to 8192 bits, and the usual
  exponent, 65537: by another, a signature takes another time to check.
  aws-lc-rs checks the signatures: no cryptography is written here.
- **A key is what its algorithm says** (sections 5.8.5 and 6.5.1): ES256's is on
  P-256 and not compressed, EdDSA's on Ed25519, and none has a parameter more.
- **No attestation is asked for.** A browser then sends none, or the passkey's
  own (section 5.1.3), which is checked (section 8.2). Any other is refused
  (`invalid_answer`): there is nobody to trust for it.
- **CBOR is in the CTAP2 canonical form**, or refused: section 2.4 says a server
  SHOULD. Nothing may follow what is read. Binary members are base64url with no
  padding, and a credential's `id` and `rawId` are the same.
- **What nobody asked for is let go**: an extension's output, a member of the
  client data that has no meaning yet, and the flags kept for later.

**Why our own**: most of a library for WebAuthn is for attestation, which is not
asked for here. It puts parsers of X.509 and TPM structures, and some forty
crates, in front of a sign-in; and it chooses which algorithms are offered, and
how strictly an answer is read.

**What holds it to the standard**: the answers the standard prints (section 16),
made by somebody else's code, are let in or refused for what they are. The tests
give the same answers to `webauthn-rs`, with others of their own: right ones,
ones with one thing wrong, and a right one with each of its bits changed. It
lets in what is let in here, but for the differences `tests/each/passkeys.rs`
lists, each with its reason. No host builds it.

## In a frame

An answer made in a frame of another origin is refused (`wrong_origin`; section
7.2 steps 13 and 14). The site's own subdomains are other origins too.
`PasskeySettings::framed_by` names the origins whose pages may frame a sign-in,
by the rules of the site's own origins but of any site. It is empty by default.

- **Name only pages you trust as your own.** The page that frames a sign-in
  decides what the user sees around it, so it can trick the user into approving
  one (clickjacking, section 13.4.2).
- **A browser names the outermost page alone** (`topOrigin`). If it says that it
  is in a frame, and not whose, the answer is refused, whatever is named.
- **A passkey is added on the site's own page**, in no such frame, whatever is
  named (section 7.1 steps 10 and 11).

What else a frame needs is the host's to do:

- The page that frames the sign-in allows it:
  `<iframe allow="publickey-credentials-get">` (section 5.10).
- The framed page should send a `Content-Security-Policy` whose
  `frame-ancestors` names the same origins. The browser then checks every page
  around the sign-in, not the outermost alone (CSP Level 3 section 6.4.2).
- [Sessions in cookies](sessions.md#sessions-in-cookies) don't work in a frame
  of another site: the cookies are `SameSite=Lax`, which a browser neither keeps
  nor sends there (draft-ietf-httpbis-rfc6265bis section 4.1.2.7). In a frame of
  the site's own subdomain they do.
