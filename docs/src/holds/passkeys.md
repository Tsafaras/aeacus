# What it holds to: passkeys

- **A passkey is a key pair made on the user's device and bound to the site** (`methods/passkeys/`, the
  `passkeys` feature): WebAuthn Level 3, a W3C Recommendation of 25 August 2026, its ceremonies (section
  7.1, registering; 7.2, verifying an assertion) done by the `webauthn-rs` crate (0.6), not by hand.
  Nothing is typed, nothing can be phished, and the server keeps a public key.
  - **The settings** (`PasskeySettings`): the site's id (the RP ID, section 4: the origins' domain or a
    suffix of it), its origins, exactly (section 13.4.9: "exactly equal some element of a list of
    allowed origins"; `https://`, or `http://localhost`), the name a device shows (the site's id unless one is named), and how long a
    challenge is good for (five minutes; five to ten, section 15.1's range, which section 13.4.3 holds
    challenges to). Checked when the method is made: an origin of another site, over plain HTTP, or with
    a path is refused.
  - **A passkey is never how a user is made**: a user starts with its address, signs in by it, and adds
    a passkey as a way in (an identity of kind `passkeys`, its subject the credential's id, base64url).
    Adding one (`POST /passkeys/register`, then `POST /passkeys` with the device's answer and a name) is
    for a user who has just proved itself again (above), as any way in added is; the answer is an
    audit entry and an e-mail to the user. A credential's id that is a user's already is refused
    (section 7.1 step 26: `identity_taken`), and so is one over 1023 bytes (step 25). The registration
    asks for a discoverable credential (section 5.4.6, `residentKey: "required"`) and the user verified,
    and excludes the user's passkeys, so one device is not added twice. Attestation is not asked
    (`none`): the server trusts no maker of devices, and keeps no claim about one.
  - **Signing in names nobody.** `POST /passkeys/challenge` gives anyone a challenge with no
    `allowCredentials`: the device offers the passkeys it keeps for the site, and its answer's user
    handle (the user's id) names the user, which must be the passkey's owner (section 7.2 step 6). So
    there is no address to try. The answer goes to `POST /passkeys/verify`; with the token of a user
    signed in, it proves the user again.
  - **The user is verified by the device** (a fingerprint, a face, a PIN), not merely present:
    `userVerification: "required"`, and an answer without the UV flag is refused (section 7.2 step 17).
    Such a passkey is two factors by itself: no second step is asked after it, and the token has `acr`
    as for a second step. Its `amr` is `pop`, "Proof-of-possession of a key", which OpenID Connect EAP
    ACR Values 1.0 section 3 registered for a key that may be hardware- or software-secured, as a passkey
    synced between devices is: not RFC 8176's `hwk` or `swk`, since the server can't tell which without
    attestation; not `user`, a presence test, which is less; not `pin`, `fpt` or `face`, which the device
    does not say.
  - **A challenge is 32 random bytes** (section 13.4.3: "at least 16 bytes"), made by the server, and good
    once: its ceremony's state is kept by the store (`auth.passkey_challenges`; section 13.4.3: "store the
    challenge temporarily until the operation is complete"), and used up in the step that makes the
    session, or for a registration as the answer is read. It is never sent to the client to keep. Asking
    for one is the one answer to an unknown caller that waits on the store: it keeps the challenge, for
    whoever asks, and looks at no user.
  - **An answer for another origin or another site's id is refused** (section 7.2 steps 12 and 15), and so
    is one for another challenge or ceremony.
  - **A counter that goes backwards is refused** (section 7.2 step 22, which leaves it to the server):
    "a cloned authenticator may exist" (section 6.1.1). The audit log says `counter_backwards`, and a
    warning is logged. A counter is kept apart and set by the statement that uses the challenge up, only
    if it went up (or both are zero, a device that keeps none): of two answers at once, one counts.
  - **Every refusal of a sign-in is the same**, `passkey_invalid`, to the byte and after the same store
    calls: a challenge unknown, used or run out, a credential nobody has, a bad signature, another
    origin or site's id, a user not verified, a counter gone backwards. A credential nobody has is checked
    against a record of nobody's, so its answer is checked as fully (section 14.6.2: "indistinguishable
    whether verification failed because the signature is invalid or because no such user or credential
    is registered"). The library stops at the first check that fails, so a wrong origin is refused
    sooner than a bad signature; neither depends on whose the credential is. A banned user is told so
    only for a right answer. `tests/each/passkeys.rs` holds the routes to it with the harness.
  - **What is kept** (`auth.passkeys`): the credential record (section 7.1 step 27: the public key, the
    counter, the flags, as webauthn-rs keeps it), the counter, a name the user gives it, and when it was
    added. It is removed as any way in is (`DELETE /me/identities/{id}`, never the last), and by an admin.
