ALTER TABLE oidc_authorization_transactions
    ADD COLUMN IF NOT EXISTS session_id uuid REFERENCES sessions(id) ON DELETE SET NULL;
