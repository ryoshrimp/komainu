# komainu-vci

Credential Issuer support for komainu: the Credential Issuer metadata of [OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) §12.2, with the Credential configurations for `dc+sd-jwt` and `mso_mdoc`, their claims and display. `CredentialIssuerMetadata` is built with a builder that checks everything, serializes to the JSON document, and has an axum `Router` that serves it at `/.well-known/openid-credential-issuer` (plus the path of the issuer identifier).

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

This crate is separate from the authorization server crates and depends on none of them: the Credential Issuer and the authorization server can be in different processes. Call `authorization_server` for every authorization server that issues access tokens for the issuer. It must be called whenever the issuer of the authorization server differs from the `credential_issuer`. When you never call it, `authorization_servers` is left out of the metadata, and a wallet treats the identifier of the Credential Issuer as the issuer of the authorization server.

There is no Credential endpoint yet. The metadata names `{credential_issuer}/credential`, but nothing answers there, so do not publish this metadata in production until the endpoint exists. An identifier with the `http` scheme is accepted only for a loopback host (`localhost`, `127.0.0.1`, `[::1]`), for development.

This crate is part of [komainu](https://github.com/ryoshrimp/komainu), an embeddable OAuth 2.0 authorization server.

See the [repository](https://github.com/ryoshrimp/komainu) for documentation.
