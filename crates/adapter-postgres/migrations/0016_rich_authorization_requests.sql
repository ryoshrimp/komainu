ALTER TABLE authorization_requests ADD COLUMN authorization_details jsonb NOT NULL DEFAULT '[]';
ALTER TABLE authorization_codes ADD COLUMN authorization_details jsonb NOT NULL DEFAULT '[]';
ALTER TABLE grants ADD COLUMN authorization_details jsonb NOT NULL DEFAULT '[]';
ALTER TABLE access_tokens ADD COLUMN authorization_details jsonb NOT NULL DEFAULT '[]';
ALTER TABLE clients ADD COLUMN authorization_details_types text[] NOT NULL DEFAULT '{}';
