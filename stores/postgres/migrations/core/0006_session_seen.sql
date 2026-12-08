-- What a session keeps of where it was last used from, its sign-in or its latest renewal, each only
-- if the host turned it on: a name for what it is on (a browser and a system, the crate's own words,
-- never the client's text) and the client's address, whole, as text like the audit log's. What the
-- client says of itself: shown to the user, never compared. Deleted with the row.
ALTER TABLE auth.sessions
    ADD COLUMN device_name text CHECK (char_length(device_name) <= 64),
    ADD COLUMN address text CHECK (char_length(address) <= 45);
