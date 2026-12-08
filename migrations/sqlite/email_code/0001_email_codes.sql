-- E-mailed codes: the hash of a user's code, one for signing in and one for a confirmation, and the
-- tries at it. A code asked for while signed in, to prove the user again (`again`), is good only with
-- the session that asked for it (`session_id`), and waits beside the user's sign-in code, which
-- neither replaces: a stranger's try, or a stranger's request for a sign-in code, never reaches it.
CREATE TABLE auth_email_codes (
    user_id BLOB NOT NULL REFERENCES auth_users ON DELETE CASCADE,
    confirmation INTEGER NOT NULL,
    code_hash TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    again INTEGER NOT NULL DEFAULT 0,
    session_id BLOB,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, confirmation, again),
    CHECK (again = (session_id IS NOT NULL))
) STRICT;

CREATE INDEX auth_email_codes_created_at_idx ON auth_email_codes (created_at);

-- A user's tries at codes that prove it again, since the last quiet spell, and the time of the last:
-- counted before a code is compared (RFC 4226 section 7.3).
CREATE TABLE auth_email_code_tries (
    user_id BLOB NOT NULL PRIMARY KEY REFERENCES auth_users ON DELETE CASCADE,
    attempts INTEGER NOT NULL,
    attempted_at INTEGER NOT NULL
) STRICT;

CREATE INDEX auth_email_code_tries_attempted_at_idx ON auth_email_code_tries (attempted_at);
