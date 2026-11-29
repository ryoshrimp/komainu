ALTER TABLE clients ADD COLUMN allowed_origins text[] NOT NULL DEFAULT '{}';
