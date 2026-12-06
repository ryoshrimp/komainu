-- The `jti` of a JWT access token, kept so that Introspection can return it even when the
-- token is encrypted. Rows stored before this migration stay NULL.
ALTER TABLE access_tokens
    ADD COLUMN jti text NULL CHECK (jti IS NULL OR octet_length(jti) BETWEEN 1 AND 255);
