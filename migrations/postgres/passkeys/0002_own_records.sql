-- What a passkey's sign-in is checked with is kept in columns of our own. A record was the JSON of the
-- webauthn-rs crate, which nothing reads any more, so every passkey is deleted, with its way in, and its user
-- adds it again. The ceremonies that wait for an answer are deleted too.
--
-- A user keeps one way in at least: who has passkeys alone is given the address back as one, or could neither
-- sign in nor add a passkey again.
INSERT INTO auth.identities (id, user_id, kind, subject, created_at)
SELECT gen_random_uuid(), id, 'email', email, now() FROM auth.users
WHERE id IN (SELECT user_id FROM auth.identities GROUP BY user_id HAVING min(kind) = 'passkeys' AND max(kind) = 'passkeys');
DELETE FROM auth.identities WHERE kind = 'passkeys';
DROP TABLE auth.passkeys;
DROP TABLE auth.passkey_challenges;

-- A credential record (WebAuthn section 7.1 step 27), one to an identity of kind `passkeys` whose
-- subject is the credential's id: removing the way in removes the passkey with it.
CREATE TABLE auth.passkeys (
    identity_id uuid PRIMARY KEY REFERENCES auth.identities ON DELETE CASCADE,
    -- A COSE_Key (RFC 9052 section 7), as the device wrote it: it names its algorithm.
    public_key bytea NOT NULL,
    -- The signature counter (section 6.1.1), as the last answer left it.
    sign_count bigint NOT NULL CHECK (sign_count >= 0),
    -- Whether it may be backed up, which never changes, and whether it is (section 6.1.3).
    backup_eligible boolean NOT NULL,
    backup_state boolean NOT NULL,
    -- What the user calls it.
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    created_at timestamptz NOT NULL,
    CHECK (backup_eligible OR NOT backup_state)
);

-- A ceremony's challenge until its answer (section 13.4.3: "store the challenge temporarily until the
-- operation is complete"): a registration's, for its user, or a sign-in's, for nobody yet. Deleted as it is
-- used, once.
CREATE TABLE auth.passkey_challenges (
    id uuid PRIMARY KEY,
    user_id uuid REFERENCES auth.users ON DELETE CASCADE,
    challenge bytea NOT NULL,
    created_at timestamptz NOT NULL
);

CREATE INDEX passkey_challenges_user_id_idx ON auth.passkey_challenges (user_id);
CREATE INDEX passkey_challenges_created_at_idx ON auth.passkey_challenges (created_at);
