#![cfg(feature = "credential-endpoint")]
//! The 202 of the Credential Endpoint and the Deferred Credential Endpoint
//! (design deferred-credential.md section 7).

use std::sync::Arc;

use komainu_jose::{Secret, SigningKey};
use komainu_vci::{
    BoxFuture, CredentialConfiguration, CredentialData, CredentialDataError, CredentialDataRequest,
    CredentialDataSource, CredentialEndpoint, CredentialEndpointError, CredentialIssuance,
    CredentialIssuerMetadata, CredentialSigningAlg, InMemoryIssuanceStore, KeySigner, NonceIssuer,
    NonceKey,
};
use serde_json::json;

const ISSUER: &str = "https://issuer.example";
const KEY: &str = include_str!("fixtures/es256.pem");

fn nonces() -> NonceIssuer {
    NonceIssuer::new(NonceKey::from_bytes(&[9u8; 32]).unwrap())
}

/// Answers every request with the same claims.
struct Port;

impl CredentialDataSource for Port {
    fn credential_data<'a>(
        &'a self,
        _request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async {
            let claims = json!({ "given_name": "Alice" });
            Ok(CredentialData::new(claims.as_object().unwrap().clone()).into())
        })
    }
}

fn metadata(issuer: &str, deferred: bool) -> CredentialIssuerMetadata {
    let mut builder = CredentialIssuerMetadata::builder(issuer)
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid")
                .scope("pid")
                .credential_signing_algs([CredentialSigningAlg::jose("ES256")])
                .key_binding(["ES256"]),
        )
        .credential_configuration(
            "plain",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/plain").scope("plain"),
        )
        .batch_size(3);
    if deferred {
        builder = builder.deferred_credential_endpoint();
    }
    builder.build().unwrap()
}

#[tokio::test]
async fn build_checks_the_store() {
    let port = Arc::new(Port);
    let signer = || {
        Arc::new(KeySigner::new(
            SigningKey::from_pkcs8_pem(&Secret::new(KEY.to_owned())).unwrap(),
        ))
    };
    let store = || Arc::new(InMemoryIssuanceStore::new());
    let build = |meta: &CredentialIssuerMetadata, with_store: bool| {
        let mut b = CredentialEndpoint::builder(meta, nonces(), signer(), port.clone());
        if with_store {
            b = b.issuance_store(store());
        }
        b.build().err()
    };
    assert!(matches!(
        build(&metadata(ISSUER, true), false),
        Some(CredentialEndpointError::MissingIssuanceStore)
    ));
    assert!(matches!(
        build(&metadata(ISSUER, false), true),
        Some(CredentialEndpointError::UnusedIssuanceStore)
    ));
    assert!(build(&metadata(ISSUER, true), true).is_none());
    assert!(build(&metadata(ISSUER, false), false).is_none());
    // The Notification Endpoint alone also needs a store.
    let meta = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "plain",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/plain").scope("plain"),
        )
        .notification_endpoint()
        .build()
        .unwrap();
    assert!(matches!(
        build(&meta, false),
        Some(CredentialEndpointError::MissingIssuanceStore)
    ));
    // With the store it still needs the handler (checked in tests/notification.rs).
    assert!(matches!(
        build(&meta, true),
        Some(CredentialEndpointError::MissingNotificationHandler)
    ));
}
