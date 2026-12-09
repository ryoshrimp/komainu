CREATE TABLE komainu_vci_credential_offers (
    id TEXT PRIMARY KEY,
    offer JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX komainu_vci_credential_offers_expires_at ON komainu_vci_credential_offers (expires_at);
