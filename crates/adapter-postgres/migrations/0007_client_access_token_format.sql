ALTER TABLE clients
    ADD COLUMN access_token_format text NOT NULL DEFAULT 'opaque'
        CHECK (access_token_format IN ('opaque', 'jwt')),
    ADD COLUMN access_token_audiences text[] NOT NULL DEFAULT '{}',
    ADD COLUMN access_token_signing_alg text NOT NULL DEFAULT 'RS256'
        CHECK (access_token_signing_alg IN ('RS256', 'ES256'));
