# komainu-vc-http

axum routers for the Verifiable Credential crates of [komainu](https://github.com/ryoshrimp/komainu). Each function returns the `axum::Router<S>` of one endpoint, and does only the HTTP part (reading the body, headers and status codes); the work is done by `komainu-vci` and `komainu-status-list`, which depend on neither axum nor `komainu-resource-server`.

| Function | Endpoint |
|---|---|
| `metadata_router` | `GET /.well-known/openid-credential-issuer` (OID4VCI §12.2.2) |
| `jwt_vc_issuer_router` | `GET /.well-known/jwt-vc-issuer` (draft-ietf-oauth-sd-jwt-vc-28 §4) |
| `nonce_router` | `POST` at the `nonce_endpoint` (§7) |
| `credential_offer_router` | `GET {credential_issuer}/credential-offer/{id}` (§4.1) |
| `credential_router` | `POST` at the Credential, Deferred Credential and Notification Endpoints (§8, §9, §11), behind a `BearerLayer` |
| `status_list_router` (feature `status-list`) | `GET {base}/status-lists/{list_id}` and `GET {base}/status-lists` (draft-ietf-oauth-status-list-21 §8, §9) |

`BearerLayer` is the layer of `komainu-resource-server` that checks the access token; build it with a `TokenVerifier` (the verifiers for JWT access tokens or Token Introspection, which you enable in your own dependencies). The audience of the token must be the resource of the `BearerConfig`, here the Credential Endpoint itself.

```rust
use std::sync::Arc;

use axum::Router;
use komainu_resource_server::{BearerConfig, BearerToken, TokenVerifier, VerifiedToken, VerifyError};
use komainu_vc_http::BearerLayer;
use komainu_vci::{
    BoxFuture, CredentialConfiguration, CredentialData, CredentialDataError,
    CredentialDataRequest, CredentialDataSource, CredentialEndpoint, CredentialIssuance,
    CredentialIssuerMetadata, KeySigner, NonceIssuer, NonceKey, SigningKey,
};

// Replace with `JwtVerifier` or `IntrospectionVerifier` from `komainu-resource-server`.
struct Tokens;

impl TokenVerifier for Tokens {
    fn verify<'a>(
        &'a self,
        _token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(async { Ok(None) })
    }
}

// Your claims: look the subject up in your own store.
struct Claims;

impl CredentialDataSource for Claims {
    fn credential_data<'a>(
        &'a self,
        request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async move {
            let _subject = request.token.subject.as_deref();
            let claims = serde_json::json!({ "given_name": "Alice" });
            let claims = claims.as_object().cloned().unwrap_or_default();
            Ok(CredentialData::new(claims).disclosable("/given_name").into())
        })
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let metadata = CredentialIssuerMetadata::builder("https://issuer.example")
        .credential_configuration(
            "identity_sd_jwt",
            CredentialConfiguration::sd_jwt_vc("https://credentials.example/identity")
                .scope("identity")
                .key_binding(["ES256"]),
        )
        .build()?;
    let nonces = NonceIssuer::new(NonceKey::generate()?);
    let signer = Arc::new(KeySigner::new(SigningKey::generate_es256()?));
    let endpoint = CredentialEndpoint::builder(&metadata, nonces.clone(), signer, Arc::new(Claims))
        .build()?;
    let bearer = BearerLayer::new(
        BearerConfig::new("https://issuer.example/credential")?,
        Arc::new(Tokens),
    );

    // The metadata and the Nonce Endpoint go together: the metadata advertises the nonce
    // endpoint when a configuration has `key_binding`.
    let _app: Router = Router::new()
        .merge(komainu_vc_http::metadata_router(&metadata))
        .merge(komainu_vc_http::nonce_router(&nonces, &metadata))
        .merge(komainu_vc_http::credential_router(&endpoint, bearer));
    Ok(())
}
```

The Status List router does not compress its answers: a Status List can be large, so wrap it in `tower_http::compression::CompressionLayer` (your application adds `tower-http` with the feature `compression-gzip`).

```rust,ignore
let app = komainu_vc_http::status_list_router(&manager)
    .layer(tower_http::compression::CompressionLayer::new());
```

With another HTTP framework, call `CredentialEndpoint::credential`, `deferred_credential` and `notification` of `komainu-vci` yourself, with the request body and an `AccessToken`.

This crate is part of [komainu](https://github.com/ryoshrimp/komainu), an embeddable OAuth 2.0 authorization server. See the repository for documentation.
