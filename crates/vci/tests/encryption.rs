#![cfg(feature = "credential-endpoint")]
//! Encryption of the Credential Request and Response (design vci-encryption.md).

use std::sync::Arc;

use komainu_jose::Kid;
use komainu_jose::jwe::{DecryptionKey, KeyManagementAlgorithm as Alg};
use komainu_vci::{
    CredentialConfiguration, CredentialIssuerMetadata, CredentialIssuerMetadataBuilder,
    MetadataError, RequestEncryption, ResponseEncryption, StaticDecryptionKeys,
};

const ISSUER: &str = "https://issuer.example";

fn kid(s: &str) -> Kid {
    Kid::try_new(s.to_owned()).unwrap()
}

fn server_key() -> DecryptionKey {
    DecryptionKey::generate_p256(Alg::EcdhEs)
        .unwrap()
        .with_kid(kid("srv-1"))
}

fn base(keys: Vec<DecryptionKey>) -> CredentialIssuerMetadataBuilder {
    CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid")
                .scope("pid")
                .key_binding(["ES256"]),
        )
        .deferred_credential_endpoint()
        .credential_request_encryption(RequestEncryption::new(Arc::new(StaticDecryptionKeys::new(
            keys,
        ))))
}

#[test]
fn metadata_is_unchanged_without_encryption() {
    let meta = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://x.example"),
        )
        .build()
        .unwrap();
    let text = serde_json::to_string(&meta).unwrap();
    assert!(!text.contains("encryption"));
    assert!(meta.credential_request_encryption().is_none());
    assert!(meta.credential_response_encryption().is_none());
}

#[tokio::test]
async fn keys_without_a_kid_are_left_out() {
    let keyless = DecryptionKey::generate_p256(Alg::EcdhEs).unwrap();
    let meta = base(vec![keyless, server_key()]).build().unwrap();
    let doc = meta.document().await.unwrap();
    let keys = doc["credential_request_encryption"]["jwks"]["keys"]
        .as_array()
        .unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["kid"], "srv-1");
}

#[test]
fn build_checks_the_settings() {
    let configuration = || CredentialConfiguration::sd_jwt_vc("https://x.example");
    let keys = || Arc::new(StaticDecryptionKeys::new(vec![server_key()]));
    let err = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration("pid", configuration())
        .credential_response_encryption(ResponseEncryption::new())
        .build()
        .unwrap_err();
    assert_eq!(
        err,
        MetadataError::ResponseEncryptionWithoutRequestEncryption
    );
    let err = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration("pid", configuration())
        .credential_request_encryption(RequestEncryption::new(keys()).enc_values([]))
        .build()
        .unwrap_err();
    assert_eq!(err, MetadataError::EmptyEncryptionValues("enc_values"));
    let err = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration("pid", configuration())
        .credential_request_encryption(RequestEncryption::new(keys()))
        .credential_response_encryption(ResponseEncryption::new().alg_values([]))
        .build()
        .unwrap_err();
    assert_eq!(err, MetadataError::EmptyEncryptionValues("alg_values"));
}
