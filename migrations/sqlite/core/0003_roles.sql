-- The roles an admin gave a user: `admin` is the crate's, which makes the user's session an admin's;
-- any other is the host's. A JSON list of texts, never null: none for most users.
ALTER TABLE auth_users ADD COLUMN roles TEXT NOT NULL DEFAULT '[]';
