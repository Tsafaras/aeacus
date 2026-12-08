-- E-mailed codes: the hash of a user's code, one for signing in and one for a confirmation, and the
-- tries at it.
--
-- A code asked for while signed in, to prove the user again (`again`), is sent without the address's
-- interval, so its tries are counted for the user too. It is good only with the session that asked
-- for it (`session_id`), and waits beside the user's sign-in code, which neither replaces: a
-- stranger's try, or a stranger's request for a sign-in code, never reaches it.
CREATE TABLE auth.email_codes (
    user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
    confirmation boolean NOT NULL,
    code_hash text NOT NULL,
    attempts smallint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL,
    again boolean NOT NULL DEFAULT false,
    session_id uuid,
    CONSTRAINT email_codes_again_session CHECK (again = (session_id IS NOT NULL)),
    PRIMARY KEY (user_id, confirmation, again)
);

CREATE INDEX email_codes_created_at_idx ON auth.email_codes (created_at);

-- A user's tries at codes that prove it again, since the last quiet spell, and the time of the last:
-- counted before a code is compared (RFC 4226 section 7.3).
CREATE TABLE auth.email_code_tries (
    user_id uuid PRIMARY KEY REFERENCES auth.users ON DELETE CASCADE,
    attempts smallint NOT NULL,
    attempted_at timestamptz NOT NULL
);

CREATE INDEX email_code_tries_attempted_at_idx ON auth.email_code_tries (attempted_at);
