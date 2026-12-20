ALTER TABLE email_verification_tokens
    DROP COLUMN IF EXISTS target_email;

ALTER TABLE users
    DROP COLUMN IF EXISTS pending_email;
