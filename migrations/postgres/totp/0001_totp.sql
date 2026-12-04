-- The second step by an authenticator app (RFC 6238): a user's secret, and its recovery codes.
CREATE TABLE auth.totp_secrets (
    user_id uuid PRIMARY KEY REFERENCES auth.users ON DELETE CASCADE,
    -- The secret, encrypted under the host's key and bound to the user's id (XChaCha20-Poly1305): the
    -- nonce, then the ciphertext. Whoever reads the table makes no code.
    secret bytea NOT NULL,
    -- The id of the host's key it is encrypted under, so that the key can change: new secrets are sealed
    -- under the newest, and one under an older key is sealed again under the newest when a code from it
    -- is next accepted.
    key_id text NOT NULL,
    -- When a code made from it was first typed: it counts only from then.
    confirmed_at timestamptz,
    -- The time step of the last code accepted: a code of that step or an earlier one is refused
    -- (RFC 6238 section 5.2).
    last_step bigint NOT NULL DEFAULT 0,
    -- The tries since the last quiet spell, and the time of the last: counted before a code is compared.
    attempts smallint NOT NULL DEFAULT 0,
    attempted_at timestamptz,
    created_at timestamptz NOT NULL
);

-- The secrets never confirmed, which `delete_expired` looks for.
CREATE INDEX totp_secrets_unconfirmed_idx ON auth.totp_secrets (created_at) WHERE confirmed_at IS NULL;

-- A user's recovery codes, as their hashes (SHA-256): a row is deleted as its code is used.
CREATE TABLE auth.totp_recovery_codes (
    user_id uuid NOT NULL REFERENCES auth.totp_secrets ON DELETE CASCADE,
    code_hash text NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);
