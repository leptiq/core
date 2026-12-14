-- Emailed invites: who it was sent to, by whom, and until when it is valid.
-- CLI invite codes leave these NULL (no expiry).
ALTER TABLE signup_invites ADD COLUMN email TEXT;
ALTER TABLE signup_invites ADD COLUMN created_by TEXT;
ALTER TABLE signup_invites ADD COLUMN expires BIGINT;
