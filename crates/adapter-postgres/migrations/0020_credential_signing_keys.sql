-- Issuer (Document Signer) keys with X.509 certificates for mdoc and SD-JWT VC.
CREATE TABLE credential_signing_keys (
    kid text PRIMARY KEY CHECK (octet_length(kid) = 43),
    usage text NOT NULL CHECK (usage IN ('mdoc', 'sd-jwt-vc')),
    algorithm text NOT NULL CHECK (algorithm = 'ES256'),
    sealed_private_key bytea NOT NULL,
    public_jwk text NOT NULL,
    certificate_chain bytea[] CHECK (certificate_chain IS NULL OR cardinality(certificate_chain) BETWEEN 1 AND 10),
    not_before timestamptz,
    not_after timestamptz,
    created_at timestamptz NOT NULL,
    CHECK ((certificate_chain IS NULL) = (not_before IS NULL)
       AND (certificate_chain IS NULL) = (not_after IS NULL)),
    CHECK (not_before IS NULL OR not_before < not_after)
);
