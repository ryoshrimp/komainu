CREATE TABLE komainu_status_lists (
    id          TEXT PRIMARY KEY,
    seq         BIGSERIAL NOT NULL UNIQUE,
    bits        SMALLINT NOT NULL CHECK (bits IN (1, 2, 4, 8)),
    size        INTEGER NOT NULL CHECK (size > 0),
    open        BOOLEAN NOT NULL DEFAULT TRUE,
    used        INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL
);

CREATE TABLE komainu_status_list_entries (
    list_id                     TEXT NOT NULL REFERENCES komainu_status_lists (id),
    idx                         INTEGER NOT NULL CHECK (idx >= 0),
    status                      SMALLINT NOT NULL DEFAULT 0 CHECK (status BETWEEN 0 AND 255),
    subject                     TEXT,
    client_id                   TEXT NOT NULL,
    credential_configuration_id TEXT NOT NULL,
    credential_identifier       TEXT,
    issued_at                   TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (list_id, idx)
);

CREATE INDEX komainu_status_list_entries_subject ON komainu_status_list_entries (subject);
CREATE INDEX komainu_status_list_entries_client ON komainu_status_list_entries (client_id);
CREATE INDEX komainu_status_list_entries_nonzero ON komainu_status_list_entries (list_id) WHERE status <> 0;
