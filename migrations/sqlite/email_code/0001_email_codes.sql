-- E-mailed codes: the hash of a code, and the tries at it. A code belongs to the request that asked for it, so
-- that nobody who only knows an address ends the one its user waits for.

-- A row to a request, by its SHA-256. One whose request has no code, as nothing was e-mailed for it, has no user:
-- the first try at it makes the row, so that a try is counted, and committed, the same either way.
CREATE TABLE auth_email_codes (
    request_hash TEXT NOT NULL PRIMARY KEY,
    user_id BLOB REFERENCES auth_users ON DELETE CASCADE,
    code_hash TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    -- A code to prove the user again: the session that asked, the only one it is good with.
    session_id BLOB,
    created_at INTEGER NOT NULL,
    CHECK ((user_id IS NULL) = (code_hash IS NULL))
) STRICT;

-- A code used ends all its user's, and a user's deletion finds them by this too.
CREATE INDEX auth_email_codes_user_id_idx ON auth_email_codes (user_id);
CREATE INDEX auth_email_codes_created_at_idx ON auth_email_codes (created_at);

-- A user's tries at codes that prove it again, since the last quiet spell, and the time of the last:
-- counted before a code is compared (RFC 4226 section 7.3).
CREATE TABLE auth_email_code_tries (
    user_id BLOB NOT NULL PRIMARY KEY REFERENCES auth_users ON DELETE CASCADE,
    attempts INTEGER NOT NULL,
    attempted_at INTEGER NOT NULL
) STRICT;

CREATE INDEX auth_email_code_tries_attempted_at_idx ON auth_email_code_tries (attempted_at);
