ALTER TABLE trusted_issuers
    ALTER COLUMN jwks DROP NOT NULL,
    ADD COLUMN jwks_uri text CHECK (jwks_uri IS NULL OR octet_length(jwks_uri) BETWEEN 1 AND 2048),
    ADD CONSTRAINT trusted_issuers_keys_check CHECK ((jwks IS NULL) <> (jwks_uri IS NULL));
