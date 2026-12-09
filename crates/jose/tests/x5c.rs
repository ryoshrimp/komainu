//! `CertificateChain` and `SignOptions::x5c`.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use komainu_jose::jws::{self, SignOptions, VerifyOptions};
use komainu_jose::jwt::{self, Claims};
use komainu_jose::{CertificateChain, JoseError, Kid, Secret, SigningKey};
use x509_cert::Certificate;
use x509_cert::der::DecodePem;

const ES: &str = include_str!("fixtures/es256.pem");
const ES_B: &str = include_str!("fixtures/es256b.pem");
const LEAF_PEM: &str = include_str!("fixtures/x5c/es256.crt.pem");
const CA_PEM: &str = include_str!("fixtures/x5c/ca.crt.pem");
const ES_B_CRT: &str = include_str!("fixtures/x5c/es256b.crt.pem");
const RSA_CRT: &str = include_str!("fixtures/x5c/rsa2048.crt.pem");
const RSA: &str = include_str!("fixtures/rsa2048.pem");
const P384_CRT: &str = include_str!("fixtures/x5c/es384.crt.pem");

fn key(pem: &str) -> SigningKey {
    SigningKey::from_pkcs8_pem(&Secret::new(pem.to_owned())).unwrap()
}

fn der(pem: &str) -> Vec<u8> {
    use x509_cert::der::Encode;
    Certificate::from_pem(pem).unwrap().to_der().unwrap()
}

fn chain() -> CertificateChain {
    CertificateChain::from_der([der(LEAF_PEM), der(CA_PEM)]).unwrap()
}

fn header(token: &str) -> String {
    let h = token.split('.').next().unwrap();
    String::from_utf8(URL_SAFE_NO_PAD.decode(h).unwrap()).unwrap()
}

#[test]
fn leaf_names_are_rfc4514_strings() {
    let chain = chain();
    assert_eq!(chain.leaf_subject(), "CN=komainu test leaf");
    assert_eq!(chain.leaf_issuer(), "CN=komainu test CA");
}

#[test]
fn from_der_keeps_bytes_and_order() {
    let chain = chain();
    assert_eq!(chain.certificates(), &[der(LEAF_PEM), der(CA_PEM)]);
    assert_eq!(chain.leaf_key(), &key(ES).verifying_key());
}

#[test]
fn from_pem_reads_blocks_in_order() {
    let chain = CertificateChain::from_pem(&format!("{LEAF_PEM}{CA_PEM}")).unwrap();
    assert_eq!(chain.certificates(), &[der(LEAF_PEM), der(CA_PEM)]);
}

#[test]
fn empty_chain() {
    assert_eq!(
        CertificateChain::from_der(Vec::<Vec<u8>>::new()).unwrap_err(),
        JoseError::InvalidCertificate("empty chain")
    );
    assert_eq!(
        CertificateChain::from_pem("").unwrap_err(),
        JoseError::InvalidCertificate("empty chain")
    );
}

#[test]
fn unreadable_der_and_pem() {
    assert_eq!(
        CertificateChain::from_der([vec![1, 2, 3]]).unwrap_err(),
        JoseError::InvalidCertificate("der")
    );
    // a bad second certificate is rejected too
    assert_eq!(
        CertificateChain::from_der([der(LEAF_PEM), vec![0]]).unwrap_err(),
        JoseError::InvalidCertificate("der")
    );
    assert_eq!(
        CertificateChain::from_pem("not pem").unwrap_err(),
        JoseError::InvalidCertificate("pem")
    );
}

#[test]
fn pem_with_other_blocks_or_preamble_is_rejected() {
    assert_eq!(
        CertificateChain::from_pem(&format!("{ES}{LEAF_PEM}")).unwrap_err(),
        JoseError::InvalidCertificate("pem")
    );
    assert_eq!(
        CertificateChain::from_pem(&format!("note\n{LEAF_PEM}")).unwrap_err(),
        JoseError::InvalidCertificate("pem")
    );
}

#[test]
fn unusable_leaf_keys_are_rejected() {
    assert!(matches!(
        CertificateChain::from_pem(P384_CRT).unwrap_err(),
        JoseError::InvalidKey(_)
    ));
    // RSA 2048 is fine
    assert!(CertificateChain::from_pem(RSA_CRT).is_ok());
}

#[test]
fn debug_shows_only_the_count() {
    let shown = format!("{:?}", chain());
    assert_eq!(shown, "CertificateChain { certificates: 2 }");
}

#[test]
fn sign_writes_x5c_and_verify_ignores_it() {
    let key = key(ES);
    let token = jws::sign(b"hi", &key, &SignOptions::new().typ("JWT").x5c(chain())).unwrap();
    let expected: Vec<String> = chain()
        .certificates()
        .iter()
        .map(|d| STANDARD.encode(d))
        .collect();
    assert_eq!(
        header(&token),
        format!(
            r#"{{"alg":"ES256","typ":"JWT","x5c":["{}","{}"]}}"#,
            expected[0], expected[1]
        )
    );
    // standard base64 with padding, back to the DER
    let h: serde_json::Value = serde_json::from_str(&header(&token)).unwrap();
    let first = h["x5c"][0].as_str().unwrap();
    assert_eq!(STANDARD.decode(first).unwrap(), der(LEAF_PEM));
    let verified = jws::verify(
        &token,
        &[key.verifying_key()],
        &VerifyOptions::new().max_token_len(16384),
    )
    .unwrap();
    assert_eq!(verified.payload, b"hi");
}

#[test]
fn rsa_x5c_signs() {
    let chain = CertificateChain::from_pem(RSA_CRT).unwrap();
    assert!(jws::sign(b"", &key(RSA), &SignOptions::new().x5c(chain)).is_ok());
}

#[test]
fn mismatching_key_signs_nothing() {
    assert_eq!(
        jws::sign(b"", &key(ES_B), &SignOptions::new().x5c(chain())).unwrap_err(),
        JoseError::CertificateKeyMismatch
    );
    let other = CertificateChain::from_pem(ES_B_CRT).unwrap();
    assert_eq!(
        jws::sign(b"", &key(ES), &SignOptions::new().x5c(other)).unwrap_err(),
        JoseError::CertificateKeyMismatch
    );
    // key type differs
    assert_eq!(
        jws::sign(b"", &key(RSA), &SignOptions::new().x5c(chain())).unwrap_err(),
        JoseError::CertificateKeyMismatch
    );
}

#[test]
fn without_x5c_the_header_is_unchanged() {
    let token = jws::sign(b"", &key(ES), &SignOptions::new()).unwrap();
    assert_eq!(header(&token), r#"{"alg":"ES256"}"#);
}

#[test]
fn jwt_encode_writes_x5c_and_checks_the_key() {
    let claims: Claims = Claims::default();
    let token = jwt::encode(&claims, &key(ES), &SignOptions::new().x5c(chain())).unwrap();
    let h: serde_json::Value = serde_json::from_str(&header(&token)).unwrap();
    assert_eq!(h["x5c"].as_array().unwrap().len(), 2);
    assert_eq!(
        jwt::encode(&claims, &key(ES_B), &SignOptions::new().x5c(chain())).unwrap_err(),
        JoseError::CertificateKeyMismatch
    );
    let plain = jwt::encode(&claims, &key(ES), &SignOptions::new()).unwrap();
    assert_eq!(header(&plain), r#"{"alg":"ES256"}"#);
}

#[test]
fn pem_text_between_blocks_is_rejected_and_whitespace_is_not() {
    assert_eq!(
        CertificateChain::from_pem(&format!("{LEAF_PEM}note\n{CA_PEM}")).unwrap_err(),
        JoseError::InvalidCertificate("pem")
    );
    assert_eq!(
        CertificateChain::from_pem(&format!("{LEAF_PEM}{CA_PEM}trailing")).unwrap_err(),
        JoseError::InvalidCertificate("pem")
    );
    let chain = CertificateChain::from_pem(&format!("\n{LEAF_PEM}  \n\n{CA_PEM}  \n")).unwrap();
    assert_eq!(chain.certificates().len(), 2);
    assert!(CertificateChain::from_pem(&format!("{LEAF_PEM}  ")).is_ok());
}

#[test]
fn header_member_order_with_kid() {
    let kid = Kid::try_new("k1".to_owned()).unwrap();
    let token = jws::sign(
        b"",
        &key(ES).with_kid(kid),
        &SignOptions::new().typ("JWT").x5c(chain()),
    )
    .unwrap();
    let x: Vec<String> = chain()
        .certificates()
        .iter()
        .map(|d| STANDARD.encode(d))
        .collect();
    assert_eq!(
        header(&token),
        format!(
            r#"{{"alg":"ES256","kid":"k1","typ":"JWT","x5c":["{}","{}"]}}"#,
            x[0], x[1]
        )
    );
}
