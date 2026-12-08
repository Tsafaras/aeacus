-- What a first step leaves for the second, when the user has one: a ticket, not a session. Only the
-- hash of its token is kept. The second step's store deletes the row as it makes the session.
CREATE TABLE auth.second_step_tickets (
    -- The token's SHA-256, in hex.
    token_hash text PRIMARY KEY,
    user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
    -- The session both steps are added to, when the first was made while signed in.
    session_id uuid REFERENCES auth.sessions ON DELETE CASCADE,
    -- The first step, as a session's `amr` keeps one.
    step jsonb NOT NULL,
    -- The role the first step's client named.
    account_role text CHECK (char_length(account_role) <= 64),
    created_at timestamptz NOT NULL
);

CREATE INDEX second_step_tickets_user_id_idx ON auth.second_step_tickets (user_id);
CREATE INDEX second_step_tickets_session_id_idx ON auth.second_step_tickets (session_id);
CREATE INDEX second_step_tickets_created_at_idx ON auth.second_step_tickets (created_at);
