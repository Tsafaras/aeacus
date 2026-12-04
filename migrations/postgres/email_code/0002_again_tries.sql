-- A code asked for while signed in, to prove the user again: sent without the address's interval, so
-- its tries are counted for the user too, whichever code they were at.
ALTER TABLE auth.email_codes ADD COLUMN again boolean NOT NULL DEFAULT false;

-- A user's tries at codes that prove it again, since the last quiet spell, and the time of the last:
-- counted before a code is compared (RFC 4226 section 7.3).
CREATE TABLE auth.email_code_tries (
    user_id uuid PRIMARY KEY REFERENCES auth.users ON DELETE CASCADE,
    attempts smallint NOT NULL,
    attempted_at timestamptz NOT NULL
);

CREATE INDEX email_code_tries_attempted_at_idx ON auth.email_code_tries (attempted_at);
