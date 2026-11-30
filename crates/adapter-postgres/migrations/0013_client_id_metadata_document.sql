-- Client ID metadata documents (draft-ietf-oauth-client-id-metadata-document-03).
ALTER TABLE clients DROP CONSTRAINT clients_origin_check;
ALTER TABLE clients ADD CONSTRAINT clients_origin_check
    CHECK (origin IN ('admin', 'dynamic', 'metadata_document'));
ALTER TABLE clients
    ADD COLUMN metadata_fetched_at timestamptz,
    ADD COLUMN metadata_expires_at timestamptz;
ALTER TABLE clients DROP CONSTRAINT clients_dynamic_check;
ALTER TABLE clients ADD CONSTRAINT clients_dynamic_check
    CHECK ((origin = 'dynamic') = (registration_token_hash IS NOT NULL));
ALTER TABLE clients ADD CONSTRAINT clients_registration_metadata_check
    CHECK ((origin IN ('dynamic', 'metadata_document')) = (registration_metadata IS NOT NULL));
ALTER TABLE clients ADD CONSTRAINT clients_metadata_document_check
    CHECK ((origin = 'metadata_document')
           = (metadata_fetched_at IS NOT NULL AND metadata_expires_at IS NOT NULL));
CREATE INDEX clients_unused_metadata_document_idx ON clients (created_at)
    WHERE origin = 'metadata_document' AND first_used_at IS NULL AND status <> 'deleted';

ALTER TABLE grants DROP CONSTRAINT grants_revocation_reason_check;
ALTER TABLE grants ADD CONSTRAINT grants_revocation_reason_check
    CHECK (revocation_reason IN ('code_replay', 'refresh_token_replay', 'client_disabled',
        'user_disabled', 'client_request', 'client_deleted', 'client_metadata_invalidated'));
