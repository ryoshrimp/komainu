ALTER TABLE used_assertions DROP CONSTRAINT used_assertions_kind_check;
ALTER TABLE used_assertions ADD CONSTRAINT used_assertions_kind_check
    CHECK (kind IN ('client_authentication', 'authorization_grant', 'dpop_proof',
                    'extension_client_authentication'));
ALTER TABLE refresh_tokens ADD COLUMN instance_jkt TEXT NULL;
