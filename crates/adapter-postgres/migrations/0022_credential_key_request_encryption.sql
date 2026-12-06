-- A `request-encryption` key decrypts VCI Credential Requests. It has no certificate.
ALTER TABLE credential_signing_keys DROP CONSTRAINT credential_signing_keys_usage_check;
ALTER TABLE credential_signing_keys ADD CONSTRAINT credential_signing_keys_usage_check
    CHECK (usage IN ('mdoc', 'sd-jwt-vc', 'request-encryption'));
ALTER TABLE credential_signing_keys ADD CONSTRAINT credential_signing_keys_request_encryption_no_cert
    CHECK (usage <> 'request-encryption' OR (certificate_chain IS NULL AND not_before IS NULL AND not_after IS NULL));
