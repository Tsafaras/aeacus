-- The id of the host's key a secret is encrypted under, so that the key can change: new secrets are
-- sealed under the newest, and one under an older key is sealed again under the newest when a code
-- from it is next accepted. A secret kept before this step has none: it is opened by whichever key the
-- host gives opens it (the AEAD refuses every other), and gets the newest's id when it is sealed again.
ALTER TABLE auth.totp_secrets ADD COLUMN key_id text;
