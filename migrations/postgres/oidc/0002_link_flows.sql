-- A user signed in links an account at a provider to itself: a flow of its own kind, which the
-- sign-in's statements never read, nor the link's a sign-in's. It is bound to the user and to the
-- session that started it, and goes with either.
ALTER TABLE auth.oidc_flows
    ADD COLUMN kind text NOT NULL DEFAULT 'sign_in' CHECK (kind IN ('sign_in', 'link')),
    -- A link's start, the browser not sent yet: the hash of the token the app sends it with.
    ADD COLUMN start_hash text UNIQUE,
    ADD COLUMN user_id uuid REFERENCES auth.users ON DELETE CASCADE,
    ADD COLUMN link_session_id uuid REFERENCES auth.sessions ON DELETE CASCADE,
    ALTER COLUMN browser_hash DROP NOT NULL,
    DROP CONSTRAINT oidc_flows_check,
    -- A flow is at one stage: started, sent to the provider, or answered.
    ADD CONSTRAINT oidc_flows_stage CHECK (num_nonnulls(start_hash, state_hash, code_hash) = 1),
    ADD CONSTRAINT oidc_flows_browser CHECK (start_hash IS NOT NULL OR browser_hash IS NOT NULL),
    ADD CONSTRAINT oidc_flows_link CHECK (
        (kind = 'link') = (user_id IS NOT NULL AND link_session_id IS NOT NULL)
        AND (start_hash IS NULL OR kind = 'link')
    );
