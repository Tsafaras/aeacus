-- A code belongs to the request that asked for it, so that nobody who only knows an address ends the one
-- its user waits for. The table is made again: the codes in it name no request. They are good for ten minutes,
-- and whoever was about to type one asks for another.
DROP TABLE auth_email_codes;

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
