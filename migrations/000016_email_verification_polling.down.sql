DROP INDEX IF EXISTS idx_email_verification_tokens_poll_token_hash;

ALTER TABLE email_verification_tokens
    DROP COLUMN IF EXISTS claimed_at,
    DROP COLUMN IF EXISTS poll_token_hash,
    DROP COLUMN IF EXISTS keep_active;
