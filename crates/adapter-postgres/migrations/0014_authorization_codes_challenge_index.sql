-- Serves AuthorizationCodeRepository::exists_with_challenge (RFC 9700 §2.1.1).
CREATE INDEX authorization_codes_client_challenge_idx
    ON authorization_codes (client_id, code_challenge);
