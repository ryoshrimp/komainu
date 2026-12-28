-- #34: the authentication context (auth_time, acr, amr) from the session to the grant, and what
-- an authorization request asks of it.
ALTER TABLE login_sessions
    ADD COLUMN auth_time timestamptz,
    ADD COLUMN acr text,
    ADD COLUMN amr text[] NOT NULL DEFAULT '{}';
UPDATE login_sessions SET auth_time = created_at;
ALTER TABLE login_sessions
    ALTER COLUMN auth_time SET NOT NULL;
ALTER TABLE authorization_requests
    ADD COLUMN max_age integer CHECK (max_age >= 0),
    ADD COLUMN acr_values text[] NOT NULL DEFAULT '{}',
    ADD COLUMN prompt text[] NOT NULL DEFAULT '{}',
    ADD COLUMN login_hint text,
    ADD COLUMN login_completed_at timestamptz,
    ADD COLUMN auth_time timestamptz,
    ADD COLUMN acr text,
    ADD COLUMN amr text[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT authorization_requests_authentication CHECK (
        auth_time IS NOT NULL OR (acr IS NULL AND amr = '{}')
    );
ALTER TABLE authorization_codes
    ADD COLUMN auth_time timestamptz,
    ADD COLUMN acr text,
    ADD COLUMN amr text[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT authorization_codes_authentication CHECK (
        auth_time IS NOT NULL OR (acr IS NULL AND amr = '{}')
    );
ALTER TABLE grants
    ADD COLUMN auth_time timestamptz,
    ADD COLUMN acr text,
    ADD COLUMN amr text[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT grants_authentication CHECK (
        auth_time IS NOT NULL OR (acr IS NULL AND amr = '{}')
    );
ALTER TABLE device_authorizations
    ADD COLUMN auth_time timestamptz,
    ADD COLUMN acr text,
    ADD COLUMN amr text[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT device_authorizations_authentication CHECK (
        auth_time IS NOT NULL OR (acr IS NULL AND amr = '{}')
    );
