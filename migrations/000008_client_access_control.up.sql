ALTER TABLE clients
    ADD COLUMN IF NOT EXISTS access_mode text NOT NULL DEFAULT 'open'
    CHECK (access_mode IN ('open', 'restricted'));

CREATE TABLE IF NOT EXISTS client_allowed_domains (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id  uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    domain     text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (client_id, domain)
);

CREATE INDEX IF NOT EXISTS idx_client_allowed_domains_client_id
    ON client_allowed_domains(client_id);

CREATE TABLE IF NOT EXISTS client_allowed_emails (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id  uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    email      text NOT NULL,
    role       text NOT NULL DEFAULT 'member',
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (client_id, email)
);

CREATE INDEX IF NOT EXISTS idx_client_allowed_emails_client_id
    ON client_allowed_emails(client_id);
