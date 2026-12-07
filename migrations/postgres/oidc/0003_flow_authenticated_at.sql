-- When the provider says the user authenticated, for a flow that proves a user again: the time of
-- the step it adds, kept with the account until the code is traded.
ALTER TABLE auth.oidc_flows ADD COLUMN authenticated_at timestamptz;
