ALTER TABLE email_verification_tokens
    DROP COLUMN IF EXISTS tx_id,
    DROP COLUMN IF EXISTS device_id;
