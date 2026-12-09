-- Authorization requests pushed to /par (RFC 9126). Only the hash of request_uri is stored.
CREATE TABLE pushed_authorization_requests (
    request_uri_hash bytea PRIMARY KEY CHECK (octet_length(request_uri_hash) = 32),
    client_id text NOT NULL REFERENCES clients (id),
    parameters jsonb NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX pushed_authorization_requests_expires_idx ON pushed_authorization_requests (expires_at);
ALTER TABLE clients ADD COLUMN require_pushed_authorization_requests boolean NOT NULL DEFAULT false;
