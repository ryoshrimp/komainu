-- RFC 8628: device authorizations and the count of wrong user_code entries.

CREATE TABLE device_authorizations (
    id bytea PRIMARY KEY CHECK (octet_length(id) = 32),
    user_code_hash bytea NOT NULL UNIQUE CHECK (octet_length(user_code_hash) = 32),
    client_id text NOT NULL REFERENCES clients (id),
    scope text[] NOT NULL,
    resources text[] NOT NULL,
    authorization_details jsonb NOT NULL,
    requested_ip inet,
    interval_secs integer NOT NULL CHECK (interval_secs >= 5),
    last_polled_at timestamptz,
    subject text,
    status text NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'redeemed')),
    grant_id uuid REFERENCES grants (id),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK (status = 'pending' OR subject IS NOT NULL),
    CHECK ((status = 'redeemed') = (grant_id IS NOT NULL))
);
CREATE INDEX device_authorizations_expires_at_idx ON device_authorizations (expires_at);
CREATE INDEX device_authorizations_grant_id_idx ON device_authorizations (grant_id);
CREATE INDEX device_authorizations_client_id_idx ON device_authorizations (client_id);

CREATE TABLE user_code_attempts (
    subject text PRIMARY KEY,
    failures smallint NOT NULL CHECK (failures BETWEEN 0 AND 5),
    window_ends_at timestamptz NOT NULL
);
CREATE INDEX user_code_attempts_window_ends_at_idx ON user_code_attempts (window_ends_at);

-- Grants: device codes.
ALTER TABLE grants DROP CONSTRAINT grants_origin_check;
ALTER TABLE grants ADD CONSTRAINT grants_origin_check
    CHECK (origin IN ('authorization_code', 'client_credentials', 'jwt_bearer',
                      'pre_authorized_code', 'extension', 'device_code'));
ALTER TABLE grants DROP CONSTRAINT grants_origin_code_hash_required_check;
ALTER TABLE grants ADD CONSTRAINT grants_origin_code_hash_required_check
    CHECK (origin NOT IN ('authorization_code', 'pre_authorized_code', 'device_code')
           OR origin_code_hash IS NOT NULL);
