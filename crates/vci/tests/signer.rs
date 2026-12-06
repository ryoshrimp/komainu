#![cfg(feature = "credential-endpoint")]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use komainu_jose::jws::{self, VerifyOptions};
use komainu_jose::{Kid, Secret};
use komainu_vci::{CertificateChain, CredentialSigner, KeySigner, SigningKey};

const KEY: &str = include_str!("fixtures/es256.pem");
const LEAF: &str = include_str!("fixtures/x5c/es256.crt.pem");
const CA: &str = include_str!("fixtures/x5c/ca.crt.pem");

fn key() -> SigningKey {
    SigningKey::from_pkcs8_pem(&Secret::new(KEY.to_owned()))
        .unwrap()
        .with_kid(Kid::try_new("issuer-key-1".to_owned()).unwrap())
}

fn header(jws: &str) -> serde_json::Value {
    let part = jws.split('.').next().unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

async fn sign_and_verify(signer: &KeySigner, key: &SigningKey) -> serde_json::Value {
    let payload = br#"{"iss":"https://issuer.example"}"#;
    let jws = signer.sign(payload).await.unwrap();
    let options = VerifyOptions::new().require_typ("dc+sd-jwt");
    let verified = jws::verify(&jws, &[key.verifying_key()], &options).unwrap();
    assert_eq!(verified.payload, payload);
    header(&jws)
}

#[tokio::test]
async fn signs_with_typ_and_kid() {
    let key = key();
    let signer = KeySigner::new(key.clone());
    assert_eq!(signer.algorithm(), "ES256");
    let header = sign_and_verify(&signer, &key).await;
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["typ"], "dc+sd-jwt");
    assert_eq!(header["kid"], "issuer-key-1");
    assert!(header.get("x5c").is_none());
}

#[tokio::test]
async fn signs_with_x5c() {
    let key = key();
    let chain = CertificateChain::from_pem(&format!("{LEAF}{CA}")).unwrap();
    let signer = KeySigner::new(key.clone()).with_x5c(chain);
    let header = sign_and_verify(&signer, &key).await;
    assert_eq!(header["typ"], "dc+sd-jwt");
    assert_eq!(header["kid"], "issuer-key-1");
    assert_eq!(header["x5c"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn x5c_of_another_key_fails() {
    let other = SigningKey::generate_es256().unwrap();
    let chain = CertificateChain::from_pem(&format!("{LEAF}{CA}")).unwrap();
    let err = KeySigner::new(other)
        .with_x5c(chain)
        .sign(b"{}")
        .await
        .unwrap_err();
    assert!(err.to_string().starts_with("credential signing failed"));
}

#[tokio::test]
async fn not_before_is_that_of_the_first_certificate() {
    let chain = CertificateChain::from_pem(&format!("{LEAF}{CA}")).unwrap();
    let expected = chain.not_before();
    let signer = KeySigner::new(key()).with_x5c(chain);
    assert_eq!(signer.not_before().await.unwrap(), Some(expected));
    assert_eq!(KeySigner::new(key()).not_before().await.unwrap(), None);
}
