-- The roles an admin gave a user: `admin` is the crate's, which makes the user's session an admin's;
-- any other is the host's. A list, never null: none for most users.
ALTER TABLE auth.users ADD COLUMN roles text[] NOT NULL DEFAULT '{}';
