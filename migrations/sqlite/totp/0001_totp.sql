-- The second step by an authenticator app (RFC 6238): a user's secret, and its recovery codes.
CREATE TABLE auth_totp_secrets (
    user_id BLOB NOT NULL PRIMARY KEY REFERENCES auth_users ON DELETE CASCADE,
    -- The secret, encrypted under the host's key and bound to the user's id (XChaCha20-Poly1305): the
    -- nonce, then the ciphertext. Whoever reads the table makes no code.
    secret BLOB NOT NULL,
    -- The id of the host's key it is encrypted under, so that the key can change: new secrets are sealed
    -- under the newest, and one under an older key is sealed again under the newest when a code from it
    -- is next accepted.
    key_id TEXT NOT NULL,
    -- When a code made from it was first typed: it counts only from then.
    confirmed_at INTEGER,
    -- The time step of the last code accepted: a code of that step or an earlier one is refused
    -- (RFC 6238 section 5.2).
    last_step INTEGER NOT NULL DEFAULT 0,
    -- The tries since the last quiet spell, and the time of the last: counted before a code is compared.
    attempts INTEGER NOT NULL DEFAULT 0,
    attempted_at INTEGER,
    created_at INTEGER NOT NULL
) STRICT;

-- The secrets never confirmed, which `delete_expired` looks for.
CREATE INDEX auth_totp_secrets_unconfirmed_idx ON auth_totp_secrets (created_at) WHERE confirmed_at IS NULL;

-- A user's recovery codes, as their hashes (SHA-256): a row is deleted as its code is used.
CREATE TABLE auth_totp_recovery_codes (
    user_id BLOB NOT NULL REFERENCES auth_totp_secrets ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    PRIMARY KEY (user_id, code_hash)
) STRICT;
