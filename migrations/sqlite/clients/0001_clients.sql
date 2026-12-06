-- Clients of users': scripts, services and CI jobs that act for their user, and the assertions of a
-- client's key already used.

-- A client, its id its `client_id`. It proves itself by its public key (a JWK of an EC P-256 key), or by
-- an issuer's tokens about one subject: one or the other.
CREATE TABLE auth_clients (
    id BLOB NOT NULL PRIMARY KEY,
    user_id BLOB NOT NULL REFERENCES auth_users ON DELETE CASCADE,
    -- What its user calls it.
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    -- The scope its tokens may have: the host's words, space-separated.
    scope TEXT NOT NULL,
    public_key TEXT,
    issuer TEXT,
    subject TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    revoked_at INTEGER,
    -- When it last got a token, to the hour: a use moves it only once it is an hour old.
    used_at INTEGER,
    CHECK ((issuer IS NULL) = (subject IS NULL)),
    CHECK ((public_key IS NULL) = (issuer IS NOT NULL))
) STRICT;

CREATE INDEX auth_clients_user_id_idx ON auth_clients (user_id);
CREATE INDEX auth_clients_revoked_at_idx ON auth_clients (revoked_at) WHERE revoked_at IS NOT NULL;
CREATE INDEX auth_clients_expires_at_idx ON auth_clients (expires_at) WHERE expires_at IS NOT NULL;

-- An assertion of a client's key, used once (RFC 7523 section 3, item 7): the hash of its `jti`, kept
-- until its `exp`, after which it is refused for that alone.
CREATE TABLE auth_client_assertions (
    client_id BLOB NOT NULL REFERENCES auth_clients ON DELETE CASCADE,
    jti_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (client_id, jti_hash)
) STRICT;

CREATE INDEX auth_client_assertions_expires_at_idx ON auth_client_assertions (expires_at);
