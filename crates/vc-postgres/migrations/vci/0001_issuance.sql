CREATE TABLE komainu_vci_transactions (
    id_hash BYTEA PRIMARY KEY,
    credential_configuration_id TEXT NOT NULL,
    credential_identifier TEXT,
    client_id TEXT NOT NULL,
    subject TEXT,
    holder_keys JSONB NOT NULL, -- array of JWK JSON strings
    reference TEXT,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX komainu_vci_transactions_expires_at ON komainu_vci_transactions (expires_at);

CREATE TABLE komainu_vci_notifications (
    id_hash BYTEA PRIMARY KEY,
    credential_configuration_id TEXT NOT NULL,
    credential_identifier TEXT,
    client_id TEXT NOT NULL,
    subject TEXT,
    issued_at TIMESTAMPTZ NOT NULL,
    statuses JSONB NOT NULL, -- array of objects or nulls
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX komainu_vci_notifications_expires_at ON komainu_vci_notifications (expires_at);
