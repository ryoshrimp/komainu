-- OID4VCI: pre-authorized codes, issuer_state, extension grants and client authentication methods.

CREATE TABLE pre_authorized_codes (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 32),
    subject text NOT NULL,
    client_id text REFERENCES clients (id),
    credential_configuration_ids text[] NOT NULL
        CHECK (cardinality(credential_configuration_ids) BETWEEN 1 AND 10),
    tx_code_hash bytea CHECK (tx_code_hash IS NULL OR octet_length(tx_code_hash) = 32),
    tx_code_input_mode text CHECK (tx_code_input_mode IN ('numeric', 'text')),
    tx_code_length smallint CHECK (tx_code_length BETWEEN 4 AND 8),
    tx_code_failures smallint NOT NULL DEFAULT 0 CHECK (tx_code_failures BETWEEN 0 AND 5),
    status text NOT NULL CHECK (status IN ('active', 'redeemed', 'locked')),
    grant_id uuid REFERENCES grants (id),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK ((tx_code_hash IS NULL) = (tx_code_input_mode IS NULL)
       AND (tx_code_hash IS NULL) = (tx_code_length IS NULL)),
    CHECK ((status = 'redeemed') = (grant_id IS NOT NULL))
);
CREATE INDEX pre_authorized_codes_expires_at_idx ON pre_authorized_codes (expires_at);
CREATE INDEX pre_authorized_codes_grant_id_idx ON pre_authorized_codes (grant_id);
CREATE INDEX pre_authorized_codes_client_id_idx ON pre_authorized_codes (client_id);

ALTER TABLE authorization_requests ADD COLUMN issuer_state text
    CHECK (issuer_state IS NULL OR octet_length(issuer_state) BETWEEN 1 AND 512);
ALTER TABLE pushed_authorization_requests ADD COLUMN issuer_state text
    CHECK (issuer_state IS NULL OR octet_length(issuer_state) BETWEEN 1 AND 512);
ALTER TABLE authorization_codes ADD COLUMN issuer_state text
    CHECK (issuer_state IS NULL OR octet_length(issuer_state) BETWEEN 1 AND 512);
ALTER TABLE grants ADD COLUMN issuer_state text
    CHECK (issuer_state IS NULL OR octet_length(issuer_state) BETWEEN 1 AND 512);

-- Grants: pre-authorized codes and extension grants.
ALTER TABLE grants ADD COLUMN origin_grant_type text
    CHECK (origin_grant_type IS NULL OR octet_length(origin_grant_type) BETWEEN 1 AND 255);
ALTER TABLE grants DROP CONSTRAINT grants_origin_check;
ALTER TABLE grants ADD CONSTRAINT grants_origin_check
    CHECK (origin IN ('authorization_code', 'client_credentials', 'jwt_bearer',
                      'pre_authorized_code', 'extension'));
-- 0001 declared an unnamed table CHECK (origin <> 'authorization_code' OR origin_code_hash IS NOT NULL),
-- which Postgres named grants_check. grants_origin_code_hash_check is the column CHECK on the hash length.
ALTER TABLE grants DROP CONSTRAINT grants_check;
ALTER TABLE grants ADD CONSTRAINT grants_origin_code_hash_required_check
    CHECK (origin NOT IN ('authorization_code', 'pre_authorized_code')
           OR origin_code_hash IS NOT NULL);
ALTER TABLE grants ADD CONSTRAINT grants_origin_grant_type_match_check
    CHECK ((origin = 'extension') = (origin_grant_type IS NOT NULL));

-- Clients: extension authentication methods (any registered name).
ALTER TABLE clients DROP CONSTRAINT clients_auth_method_check;
ALTER TABLE clients ADD CONSTRAINT clients_auth_method_check
    CHECK (octet_length(auth_method) BETWEEN 1 AND 255);
ALTER TABLE clients DROP CONSTRAINT clients_keys_check;
ALTER TABLE clients ADD CONSTRAINT clients_keys_check CHECK (
    NOT (jwks IS NOT NULL AND jwks_uri IS NOT NULL)
    AND (auth_method <> 'private_key_jwt' OR jwks IS NOT NULL OR jwks_uri IS NOT NULL)
    AND (auth_method NOT IN ('client_secret_basic', 'client_secret_post', 'none')
         OR (jwks IS NULL AND jwks_uri IS NULL))
);
ALTER TABLE clients ADD CONSTRAINT clients_extension_auth_check CHECK (
    auth_method IN ('client_secret_basic', 'client_secret_post', 'none', 'private_key_jwt')
    OR (client_type = 'confidential' AND secret_hash IS NULL)
);
