-- Passkeys (WebAuthn Level 3): a user's credentials, each a way in, and the ceremonies' challenges.

-- A credential record (WebAuthn section 7.1 step 27), one to an identity of kind `passkeys` whose
-- subject is the credential's id: removing the way in removes the passkey with it.
CREATE TABLE auth_passkeys (
    identity_id BLOB NOT NULL PRIMARY KEY REFERENCES auth_identities ON DELETE CASCADE,
    -- The record as webauthn-rs keeps it (its `Passkey`): the public key, the flags, the counter.
    credential TEXT NOT NULL,
    -- The signature counter (section 6.1.1), apart, for the store to compare and set in one statement.
    sign_count INTEGER NOT NULL CHECK (sign_count >= 0),
    -- What the user calls it.
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    created_at INTEGER NOT NULL
) STRICT;

-- A ceremony's state between its challenge and its answer (section 13.4.3: "store the challenge
-- temporarily until the operation is complete"): a registration's, for its user, or a sign-in's, for
-- nobody yet. Deleted as it is used, once.
CREATE TABLE auth_passkey_challenges (
    id BLOB NOT NULL PRIMARY KEY,
    user_id BLOB REFERENCES auth_users ON DELETE CASCADE,
    state TEXT NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX auth_passkey_challenges_user_id_idx ON auth_passkey_challenges (user_id);
CREATE INDEX auth_passkey_challenges_created_at_idx ON auth_passkey_challenges (created_at);
