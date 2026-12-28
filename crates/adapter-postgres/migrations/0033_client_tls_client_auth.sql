-- #40: RFC 8705 §2.1.2.
ALTER TABLE clients
    ADD COLUMN tls_client_auth_subject_kind text,
    ADD COLUMN tls_client_auth_subject_value text,
    ADD CONSTRAINT clients_tls_client_auth_subject_pair CHECK (
        (tls_client_auth_subject_kind IS NULL) = (tls_client_auth_subject_value IS NULL)
    ),
    ADD CONSTRAINT clients_tls_client_auth_subject_kind CHECK (
        tls_client_auth_subject_kind IN ('subject_dn', 'san_dns', 'san_uri', 'san_ip', 'san_email')
    );
