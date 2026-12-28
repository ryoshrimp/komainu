-- #40: RFC 8705 §3.
ALTER TABLE clients
    ADD COLUMN tls_client_certificate_bound_access_tokens boolean NOT NULL DEFAULT false;
ALTER TABLE access_tokens
    ADD COLUMN x5t_s256 text CHECK (x5t_s256 IS NULL OR octet_length(x5t_s256) = 43),
    ADD CONSTRAINT access_tokens_one_confirmation CHECK (dpop_jkt IS NULL OR x5t_s256 IS NULL);
ALTER TABLE refresh_tokens
    ADD COLUMN x5t_s256 text CHECK (x5t_s256 IS NULL OR octet_length(x5t_s256) = 43),
    ADD CONSTRAINT refresh_tokens_one_confirmation CHECK (dpop_jkt IS NULL OR x5t_s256 IS NULL);
