ALTER TABLE email_verification_tokens
    ADD COLUMN IF NOT EXISTS keep_active BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS poll_token_hash TEXT,
    ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ;

CREATE UNIQUE INDEX IF NOT EXISTS idx_email_verification_tokens_poll_token_hash
    ON email_verification_tokens (poll_token_hash)
    WHERE poll_token_hash IS NOT NULL;
