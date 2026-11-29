-- Redirectable authorization errors held until the user signs in (RFC 9700 §4.11.2).
CREATE TABLE deferred_authorization_errors (
    id uuid PRIMARY KEY,
    client_id text NOT NULL REFERENCES clients (id),
    redirect_uri text NOT NULL,
    state text,
    error text NOT NULL,
    error_description text NOT NULL,
    csrf_token_hash bytea NOT NULL CHECK (octet_length(csrf_token_hash) = 32),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX deferred_authorization_errors_expires_idx ON deferred_authorization_errors (expires_at);
