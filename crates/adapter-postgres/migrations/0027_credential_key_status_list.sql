-- A `status-list` key signs Status List Tokens. It has a certificate, like `mdoc` and `sd-jwt-vc`.
ALTER TABLE credential_signing_keys DROP CONSTRAINT credential_signing_keys_usage_check;
ALTER TABLE credential_signing_keys ADD CONSTRAINT credential_signing_keys_usage_check
    CHECK (usage IN ('mdoc', 'sd-jwt-vc', 'request-encryption', 'status-list'));
