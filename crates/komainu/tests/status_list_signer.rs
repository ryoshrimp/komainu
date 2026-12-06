//! `StoreStatusListSigner`: Status List Tokens signed with the current `status-list` key of the
//! issuer key store, with its certificate in `x5c`.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use komainu::application::AuditActor;
use komainu::jose::jws::{self, VerifyOptions};
use komainu::jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu::status_list::{Bits, StatusList, StatusListSigner, TokenClaims, build_cwt, build_jwt};
use komainu::{
    CredentialKeyConfig, CredentialKeyService, CredentialKeyUsage, Komainu, StoreStatusListSigner,
};
use komainu_testkit::{InMemoryUnitOfWorkFactory, TestKeySealer};
use time::OffsetDateTime;

const ISSUER: &str = "https://issuer.example";

fn service(ca: &TestCa) -> CredentialKeyService {
    let komainu = Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .http_config(komainu::http::HttpConfig::new_insecure(ISSUER).unwrap())
        .key_sealer(Arc::new(TestKeySealer))
        .credential_keys(
            CredentialKeyConfig::default()
                .trust_anchors(CredentialKeyUsage::StatusList, ca.trust_anchors()),
        )
        .build()
        .unwrap();
    komainu.credential_keys().unwrap().clone()
}

fn claims(list: &StatusList) -> TokenClaims<'_> {
    let now = OffsetDateTime::now_utc();
    TokenClaims {
        uri: "https://issuer.example/status-lists/a",
        issued_at: now,
        expires_at: now + time::Duration::hours(1),
        ttl: Duration::from_secs(300),
        list,
        aggregation_uri: None,
    }
}

#[tokio::test]
async fn tokens_carry_the_certificate_of_the_current_key_and_verify_with_it() {
    let ca = TestCa::iaca(TestCurve::P256, OffsetDateTime::now_utc());
    let keys = service(&ca);
    let signer = StoreStatusListSigner::new(keys.clone());
    let list = StatusList::new(Bits::One, 16).unwrap();

    // No key yet.
    assert!(build_jwt(&claims(&list), &signer).await.is_err());

    let created = keys
        .create(
            CredentialKeyUsage::StatusList,
            "CN=Test Status List,O=Komainu Test,C=JP",
            AuditActor::Admin,
        )
        .await
        .unwrap();
    // A key without a certificate is not used.
    assert!(build_jwt(&claims(&list), &signer).await.is_err());

    let chain = ca.issue_csr(
        &created.csr_pem,
        &DsOptions {
            basic: true,
            ..Default::default()
        },
        OffsetDateTime::now_utc(),
    );
    keys.attach_certificate(&created.kid, &chain, AuditActor::Admin)
        .await
        .unwrap();
    let current = keys.current(CredentialKeyUsage::StatusList).await.unwrap();

    let token = build_jwt(&claims(&list), &signer).await.unwrap();
    let header: serde_json::Value = {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(token.split('.').next().unwrap())
                .unwrap(),
        )
        .unwrap()
    };
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["typ"], "statuslist+jwt");
    assert_eq!(header["kid"], created.kid.as_str());
    let x5c: Vec<Vec<u8>> = header["x5c"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| STANDARD.decode(c.as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(x5c, current.chain.certificates());
    let options = VerifyOptions::new().require_typ("statuslist+jwt");
    jws::verify(&token, &[current.key.verifying_key()], &options).unwrap();

    // The CWT works too, and the signer alone (without `for_token`) never signs.
    build_cwt(&claims(&list), &signer).await.unwrap();
    assert_eq!(signer.algorithm(), komainu::jose::Algorithm::Es256);
    assert!(signer.sign(b"x").await.is_err());
}
