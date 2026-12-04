-- A link to prove the user again: its flow's code is traded only with the session that asked for it
-- (`asked_by`), and its token waits beside the user's sign-in link, which neither replaces.
ALTER TABLE auth.magic_link_flows ADD COLUMN asked_by uuid;
ALTER TABLE auth.magic_link_tokens
    ADD COLUMN again boolean NOT NULL DEFAULT false,
    DROP CONSTRAINT magic_link_tokens_pkey,
    ADD PRIMARY KEY (user_id, confirmation, again);
