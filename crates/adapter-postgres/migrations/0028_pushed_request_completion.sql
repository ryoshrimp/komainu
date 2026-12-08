-- #202: request_uri is used up when the authorization completes, not when /authorize loads it.
ALTER TABLE pushed_authorization_requests
    ADD COLUMN used_at timestamptz,
    ADD COLUMN retain_until timestamptz;
UPDATE pushed_authorization_requests SET retain_until = expires_at;
ALTER TABLE pushed_authorization_requests
    ALTER COLUMN retain_until SET NOT NULL,
    ADD CONSTRAINT pushed_authorization_requests_retain_check CHECK (retain_until >= expires_at);
DROP INDEX pushed_authorization_requests_expires_idx;
CREATE INDEX pushed_authorization_requests_retain_idx ON pushed_authorization_requests (retain_until);
ALTER TABLE authorization_requests
    ADD COLUMN request_uri_hash bytea
        CHECK (request_uri_hash IS NULL OR octet_length(request_uri_hash) = 32);
