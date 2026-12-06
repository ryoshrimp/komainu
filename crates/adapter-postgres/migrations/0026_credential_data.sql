CREATE TABLE credential_data (
    subject TEXT NOT NULL,
    credential_configuration_id TEXT NOT NULL,
    claims JSONB NOT NULL,
    ready BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (subject, credential_configuration_id)
);
