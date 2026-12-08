-- A sign-in's flow started to prove again a user who is signed in: its code adds a step to that user's
-- session, and never makes a session of its own.
ALTER TABLE auth_oidc_flows ADD COLUMN again INTEGER NOT NULL DEFAULT 0;
