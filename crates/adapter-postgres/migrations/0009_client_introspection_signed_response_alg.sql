ALTER TABLE clients
    ADD COLUMN introspection_signed_response_alg text NOT NULL DEFAULT 'RS256'
        CHECK (introspection_signed_response_alg IN ('RS256', 'ES256'));
