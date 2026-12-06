-- Clients of users': scripts, services and CI jobs that act for their user, and the assertions of a
-- client's key already used.

-- A client, its id its `client_id`. It proves itself by its public key (a JWK of an EC P-256 key), or by
-- an issuer's tokens about one subject: one or the other.
CREATE TABLE auth.clients (
    id uuid PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
    -- What its user calls it.
    name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 64),
    -- The scope its tokens may have: the host's words, space-separated.
    scope text NOT NULL,
    public_key jsonb,
    issuer text,
    subject text,
    created_at timestamptz NOT NULL,
    expires_at timestamptz,
    revoked_at timestamptz,
    -- When it last got a token, to the hour: a use moves it only once it is an hour old.
    used_at timestamptz,
    CHECK ((issuer IS NULL) = (subject IS NULL)),
    CHECK ((public_key IS NULL) = (issuer IS NOT NULL))
);

CREATE INDEX clients_user_id_idx ON auth.clients (user_id);
CREATE INDEX clients_revoked_at_idx ON auth.clients (revoked_at) WHERE revoked_at IS NOT NULL;
CREATE INDEX clients_expires_at_idx ON auth.clients (expires_at) WHERE expires_at IS NOT NULL;

-- An assertion of a client's key, used once (RFC 7523 section 3, item 7): the hash of its `jti`, kept
-- until its `exp`, after which it is refused for that alone.
CREATE TABLE auth.client_assertions (
    client_id uuid NOT NULL REFERENCES auth.clients ON DELETE CASCADE,
    jti_hash text NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (client_id, jti_hash)
);

CREATE INDEX client_assertions_expires_at_idx ON auth.client_assertions (expires_at);
