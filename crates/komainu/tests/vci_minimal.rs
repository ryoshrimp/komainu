//! With only the feature `vci`, the Credential Endpoint router can be built: a `BearerLayer`
//! from `komainu::resource_server` goes into `komainu::vc_http::credential_router`.

use std::sync::Arc;

use komainu::resource_server::{
    BearerConfig, BearerLayer, BearerToken, BoxFuture, TokenVerifier, VerifiedToken, VerifyError,
};
use komainu::vc_http::credential_router;
use komainu::vci::{
    CredentialConfiguration, CredentialData, CredentialDataError, CredentialDataRequest,
    CredentialDataSource, CredentialEndpoint, CredentialIssuance, CredentialIssuerMetadata,
    KeySigner, NonceIssuer, NonceKey, SigningKey,
};

const ISSUER: &str = "https://issuer.example.com";

struct NoTokens;

impl TokenVerifier for NoTokens {
    fn verify<'a>(
        &'a self,
        _token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(async { Ok(None) })
    }
}

struct NoClaims;

impl CredentialDataSource for NoClaims {
    fn credential_data<'a>(
        &'a self,
        _request: &'a CredentialDataRequest<'a>,
    ) -> komainu::vci::BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async { Ok(CredentialData::new(serde_json::Map::new()).into()) })
    }
}

#[test]
fn credential_router_is_built() {
    let metadata = CredentialIssuerMetadata::builder(ISSUER)
        .authorization_server("https://as.example.com")
        .credential_configuration(
            "identity_sd_jwt",
            CredentialConfiguration::sd_jwt_vc(format!("{ISSUER}/identity")).key_binding(["ES256"]),
        )
        .build()
        .unwrap();
    let nonces = NonceIssuer::new(NonceKey::from_bytes(&[9u8; 32]).unwrap());
    let endpoint = CredentialEndpoint::builder(
        &metadata,
        nonces,
        Arc::new(KeySigner::new(SigningKey::generate_es256().unwrap())),
        Arc::new(NoClaims),
    )
    .build()
    .unwrap();
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
        Arc::new(NoTokens),
    );
    let _router = credential_router::<()>(&endpoint, bearer);
}
