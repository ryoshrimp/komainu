-- Dynamic client registration (RFC 7591 / 7592).
ALTER TABLE clients
    ADD COLUMN origin text NOT NULL DEFAULT 'admin' CHECK (origin IN ('admin', 'dynamic')),
    ADD COLUMN registration_metadata jsonb,
    ADD COLUMN registration_token_hash bytea UNIQUE
        CHECK (registration_token_hash IS NULL OR octet_length(registration_token_hash) = 32),
    ADD COLUMN first_used_at timestamptz,
    ADD COLUMN deleted_at timestamptz;
ALTER TABLE clients DROP CONSTRAINT clients_status_check;
ALTER TABLE clients ADD CONSTRAINT clients_status_check
    CHECK (status IN ('active', 'disabled', 'deleted'));
ALTER TABLE clients ADD CONSTRAINT clients_dynamic_check
    CHECK ((origin = 'dynamic') = (registration_metadata IS NOT NULL AND registration_token_hash IS NOT NULL));
ALTER TABLE clients ADD CONSTRAINT clients_deleted_check
    CHECK ((status = 'deleted') = (deleted_at IS NOT NULL));
CREATE INDEX clients_unused_dynamic_idx ON clients (created_at)
    WHERE origin = 'dynamic' AND first_used_at IS NULL AND status <> 'deleted';

ALTER TABLE grants DROP CONSTRAINT grants_revocation_reason_check;
ALTER TABLE grants ADD CONSTRAINT grants_revocation_reason_check
    CHECK (revocation_reason IN ('code_replay', 'refresh_token_replay', 'client_disabled', 'user_disabled', 'client_request', 'client_deleted'));

CREATE TABLE initial_access_tokens (
    id uuid PRIMARY KEY,
    token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    label text NOT NULL,
    expires_at timestamptz,
    max_uses integer CHECK (max_uses IS NULL OR max_uses >= 1),
    uses integer NOT NULL DEFAULT 0 CHECK (uses >= 0),
    status text NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at timestamptz NOT NULL,
    revoked_at timestamptz
);

ALTER TABLE trusted_issuers ADD COLUMN software_statements_allowed boolean NOT NULL DEFAULT false;
