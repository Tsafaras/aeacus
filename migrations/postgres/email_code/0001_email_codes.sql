-- E-mailed codes: the hash of a user's code, one for signing in and one for a confirmation, and the
-- tries at it.
CREATE TABLE auth.email_codes (
    user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
    confirmation boolean NOT NULL,
    code_hash text NOT NULL,
    attempts smallint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (user_id, confirmation)
);

CREATE INDEX email_codes_created_at_idx ON auth.email_codes (created_at);
