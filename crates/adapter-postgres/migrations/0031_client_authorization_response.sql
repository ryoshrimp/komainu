-- #41: JARM §3 and FAPI 2.0 Message Signing §5.3.3. NULL response_modes: any mode.
ALTER TABLE clients
    ADD COLUMN response_modes text[]
        CHECK (response_modes IS NULL OR response_modes <@ ARRAY['query', 'query.jwt', 'jwt']),
    ADD COLUMN authorization_signed_response_alg text NOT NULL DEFAULT 'ES256'
        CHECK (authorization_signed_response_alg IN ('RS256', 'ES256'));
-- A client that wrote its own metadata gets the JARM default (RS256) unless it is fapi2.
UPDATE clients SET authorization_signed_response_alg = 'RS256'
    WHERE origin IN ('dynamic', 'metadata_document') AND security_profile IS NULL;
