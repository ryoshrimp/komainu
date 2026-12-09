-- DPoP (RFC 9449): the proof key's thumbprint on requests, codes and tokens, the client
-- setting, and the `dpop_proof` replay kind.

ALTER TABLE authorization_requests
    ADD COLUMN dpop_jkt text CHECK (dpop_jkt IS NULL OR octet_length(dpop_jkt) = 43);
ALTER TABLE authorization_codes
    ADD COLUMN dpop_jkt text CHECK (dpop_jkt IS NULL OR octet_length(dpop_jkt) = 43);
ALTER TABLE access_tokens
    ADD COLUMN dpop_jkt text CHECK (dpop_jkt IS NULL OR octet_length(dpop_jkt) = 43);
ALTER TABLE refresh_tokens
    ADD COLUMN dpop_jkt text CHECK (dpop_jkt IS NULL OR octet_length(dpop_jkt) = 43);
ALTER TABLE clients ADD COLUMN dpop_bound_access_tokens boolean NOT NULL DEFAULT false;

ALTER TABLE used_assertions DROP CONSTRAINT used_assertions_kind_check;
ALTER TABLE used_assertions ADD CONSTRAINT used_assertions_kind_check
    CHECK (kind IN ('client_authentication', 'authorization_grant', 'dpop_proof'));
