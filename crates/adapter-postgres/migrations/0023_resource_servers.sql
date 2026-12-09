CREATE TABLE resource_servers (
    uri text PRIMARY KEY CHECK (octet_length(uri) BETWEEN 1 AND 255),
    jwks text NULL,
    jwks_uri text NULL,
    encryption_alg text NOT NULL CHECK (encryption_alg IN ('ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW', 'RSA-OAEP-256')),
    encryption_enc text NOT NULL CHECK (encryption_enc IN ('A128GCM', 'A256GCM')),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CHECK ((jwks IS NULL) <> (jwks_uri IS NULL))
);
