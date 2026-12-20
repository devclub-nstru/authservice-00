DROP TABLE IF EXISTS client_allowed_emails;
DROP TABLE IF EXISTS client_allowed_domains;
ALTER TABLE clients DROP COLUMN IF EXISTS access_mode;
