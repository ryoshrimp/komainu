-- Encryption of JWT introspection responses (RFC 9701 §5): the `alg` and `enc` come as a pair.
ALTER TABLE clients
    ADD COLUMN introspection_encrypted_response_alg text NULL
        CHECK (introspection_encrypted_response_alg IN ('ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A256KW', 'RSA-OAEP-256')),
    ADD COLUMN introspection_encrypted_response_enc text NULL
        CHECK (introspection_encrypted_response_enc IN ('A128GCM', 'A256GCM')),
    ADD CONSTRAINT clients_introspection_encryption_pair
        CHECK ((introspection_encrypted_response_alg IS NULL) = (introspection_encrypted_response_enc IS NULL));

-- A client with an encrypted introspection response keeps `keys` even with a secret method.
ALTER TABLE clients DROP CONSTRAINT clients_keys_check;
ALTER TABLE clients ADD CONSTRAINT clients_keys_check CHECK (
    NOT (jwks IS NOT NULL AND jwks_uri IS NOT NULL)
    AND (auth_method <> 'private_key_jwt' OR jwks IS NOT NULL OR jwks_uri IS NOT NULL)
    AND (auth_method NOT IN ('client_secret_basic', 'client_secret_post', 'none')
         OR (jwks IS NULL AND jwks_uri IS NULL)
         OR (auth_method <> 'none' AND introspection_encrypted_response_alg IS NOT NULL))
    AND (introspection_encrypted_response_alg IS NULL
         OR jwks IS NOT NULL OR jwks_uri IS NOT NULL)
);
