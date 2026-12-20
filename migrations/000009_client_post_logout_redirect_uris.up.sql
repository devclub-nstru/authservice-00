CREATE TABLE IF NOT EXISTS client_post_logout_redirect_uris (
    id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id uuid NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    uri       text NOT NULL,
    UNIQUE (client_id, uri)
);

CREATE INDEX IF NOT EXISTS idx_client_post_logout_redirect_uris_client_id
    ON client_post_logout_redirect_uris(client_id);
