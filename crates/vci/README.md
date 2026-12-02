# komainu-vci

Credential Issuer support for komainu: the Credential Issuer metadata of [OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) §12.2, with the Credential configurations for `dc+sd-jwt` and `mso_mdoc`, their claims and display. `CredentialIssuerMetadata` is built with a builder that checks everything, serializes to the JSON document, and has an axum `Router` that serves it at `/.well-known/openid-credential-issuer` (plus the path of the issuer identifier). The crate also has the Nonce Endpoint (§7) and the verification of the `jwt` key proof (Appendix F).

```rust
use axum::Router;
use komainu_vci::{
    ClaimDescription, ClaimPathElement, CredentialConfiguration, CredentialIssuerMetadata,
    CredentialSigningAlg, IssuerDisplay,
};

fn main() -> Result<(), komainu_vci::MetadataError> {
    let metadata = CredentialIssuerMetadata::builder("https://issuer.example")
        .authorization_server("https://auth.example")
        .display(IssuerDisplay::new("Example Issuer").locale("en-US"))
        .credential_configuration(
            "identity_sd_jwt",
            CredentialConfiguration::sd_jwt_vc("https://credentials.example/identity")
                .scope("identity")
                .credential_signing_algs([CredentialSigningAlg::jose("ES256")])
                .key_binding(["ES256"])
                .claim(ClaimDescription::new([ClaimPathElement::name("given_name")]).mandatory(true)),
        )
        .build()?;

    let app: Router = Router::new().merge(metadata.router());
    let _ = app;
    Ok(())
}
```

This crate is separate from the authorization server crates and depends only on `komainu-jose` among the komainu crates: the Credential Issuer and the authorization server can be in different processes. Call `authorization_server` for every authorization server that issues access tokens for the issuer. It must be called whenever the issuer of the authorization server differs from the `credential_issuer`. When you never call it, `authorization_servers` is left out of the metadata, and a wallet treats the identifier of the Credential Issuer as the issuer of the authorization server.

## Nonce Endpoint and key proofs

A configuration with `key_binding` makes the wallet send a key proof that holds a `c_nonce`, so the metadata then publishes a `nonce_endpoint`. Merge the `Router` of `NonceIssuer` as well as the one of the metadata: without it nothing answers at `nonce_endpoint`, and no wallet can get a `c_nonce`. `ProofVerifier` checks a proof against the metadata and the same `NonceIssuer`, and gives back the key to put in the credential (`cnf`).

```rust
use axum::Router;
use komainu_jose::{SigningKey, jws::{self, SignOptions}};
use komainu_vci::{
    CredentialConfiguration, CredentialIssuerMetadata, NonceIssuer, NonceKey, ProofContext,
    ProofVerifier,
};
use time::OffsetDateTime;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let metadata = CredentialIssuerMetadata::builder("https://issuer.example")
        .credential_configuration(
            "identity_sd_jwt",
            CredentialConfiguration::sd_jwt_vc("https://credentials.example/identity")
                .key_binding(["ES256"]),
        )
        .build()?;
    let nonces = NonceIssuer::new(NonceKey::generate()?);
    let verifier = ProofVerifier::new(&metadata, nonces.clone());

    // The metadata and the Nonce Endpoint (`POST /nonce`).
    let _app: Router = Router::new()
        .merge(metadata.router())
        .merge(nonces.router(&metadata));

    // What a wallet does: take a `c_nonce` and sign a proof that holds it.
    let now = OffsetDateTime::now_utc();
    let wallet_key = SigningKey::generate_es256()?;
    let claims = serde_json::json!({
        "aud": "https://issuer.example",
        "iat": now.unix_timestamp(),
        "nonce": nonces.issue(now)?,
    });
    let proof = jws::sign(
        &serde_json::to_vec(&claims)?,
        &wallet_key,
        &SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk(),
    )?;

    // What the Credential Endpoint does with it.
    let verified = verifier.verify("identity_sd_jwt", &proof, &ProofContext::anonymous(), now)?;
    assert_eq!(
        verified.key().jwk_thumbprint(),
        wallet_key.verifying_key().jwk_thumbprint()
    );
    Ok(())
}
```

When you run more than one instance, make the `NonceKey` from the same secret with `NonceKey::from_bytes` in each of them: with `generate()` an instance rejects the nonces that another one issued.

On failure, `ProofError::error_code()` is the `error` of the response. A `c_nonce` can be used again until it expires (`NonceIssuer::ttl`).

There is no Credential endpoint yet. The metadata names `{credential_issuer}/credential`, but nothing answers there, so do not publish this metadata in production until the endpoint exists. An identifier with the `http` scheme is accepted only for a loopback host (`localhost`, `127.0.0.1`, `[::1]`), for development.

## JWT VC Issuer Metadata

`JwtVcIssuerMetadata` is the JWT VC Issuer Metadata of [draft-ietf-oauth-sd-jwt-vc-28](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28) §4. A Verifier of an SD-JWT VC fetches it from `/.well-known/jwt-vc-issuer` to find the keys of the issuer. Give it either a `jwks_uri` or the JWK Set itself, never both. The issuer must be an `https` URL (loopback `http` is not accepted, unlike `credential_issuer`), and `jwks_uri` must be `https` without a fragment or userinfo.

```rust
use axum::Router;
use komainu_vci::{JwtVcIssuerMetadata, Url};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let metadata = JwtVcIssuerMetadata::with_jwks_uri(
        "https://issuer.example/tenant",
        Url::parse("https://issuer.example/jwks")?,
    )?;
    assert_eq!(metadata.well_known_path(), "/.well-known/jwt-vc-issuer/tenant");

    let app: Router = Router::new().merge(metadata.router());
    let _ = app;
    Ok(())
}
```

Set the `iss` claim of the VC to the same string with `issuer(..)`, and sign with a key that has a `kid`: this crate does not check that they match.

This crate is part of [komainu](https://github.com/ryoshrimp/komainu), an embeddable OAuth 2.0 authorization server.

See the [repository](https://github.com/ryoshrimp/komainu) for documentation.
