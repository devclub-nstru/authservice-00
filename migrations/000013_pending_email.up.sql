ALTER TABLE users
    ADD COLUMN IF NOT EXISTS pending_email TEXT;

ALTER TABLE email_verification_tokens
    ADD COLUMN IF NOT EXISTS target_email TEXT;
