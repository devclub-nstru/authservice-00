ALTER TABLE email_verification_tokens
    ADD COLUMN IF NOT EXISTS device_id TEXT,
    ADD COLUMN IF NOT EXISTS tx_id TEXT;
