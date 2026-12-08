//! The issuer key store behind `StoreCredentialSigner` (design mdoc-mso section 5.6): create a key,
//! get a certificate for its CSR, attach it, and issue an `mso_mdoc` Credential and an SD-JWT VC
//! with it through the Credential Endpoint.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use http_body_util::BodyExt;
use komainu::application::{AuditActor, port::BoxFuture};
use komainu::http::HttpConfig;
use komainu::jose::jws::{self, SignOptions};
use komainu::jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu::resource_server::{
    BearerConfig, BearerLayer, BearerToken, TokenVerifier, VerifiedToken, VerifyError,
};
use komainu::vci::mdoc::{IssuerSigned, Value};
use komainu::vci::{
    CredentialConfiguration, CredentialData, CredentialDataError, CredentialDataRequest,
    CredentialDataSource, CredentialEndpoint, CredentialIssuance, CredentialIssuerMetadata,
    CredentialSigner, MdocSigner, NonceIssuer, NonceKey, RequestEncryption, SigningKey,
};
use komainu::{
    BuildError, CredentialKeyConfig, CredentialKeyStatus, CredentialKeyUsage, Komainu,
    StoreCredentialSigner, StoreRequestDecryptionKeys,
};
use komainu_testkit::{InMemoryUnitOfWorkFactory, TestKeySealer};
use serde_json::{Value as Json, json};
use time::OffsetDateTime;
use tower::ServiceExt;

const ISSUER: &str = "https://issuer.example";
const DOCTYPE: &str = "org.iso.18013.5.1.mDL";
const NS: &str = "org.iso.18013.5.1";

struct Tokens;

impl TokenVerifier for Tokens {
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(async move {
            Ok((token.as_str() == "wallet").then(|| {
                VerifiedToken::new(
                    "wallet",
                    BTreeSet::from(["mdl".to_owned(), "pid".to_owned()]),
                    vec![format!("{ISSUER}/credential")],
                    OffsetDateTime::now_utc() + time::Duration::minutes(10),
                )
                .with_subject("user-1")
            }))
        })
    }
}

struct Data;

impl CredentialDataSource for Data {
    fn credential_data<'a>(
        &'a self,
        request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async move {
            if request.credential_configuration_id == "mdl" {
                Ok(CredentialData::mdoc()
                    .mdoc_namespace(NS, [("family_name".to_owned(), Value::from("Doe"))])
                    .into())
            } else {
                let claims = json!({ "given_name": "Alice" });
                Ok(CredentialData::new(claims.as_object().unwrap().clone()).into())
            }
        })
    }
}

struct Env {
    app: Router,
    nonces: NonceIssuer,
    sd_jwt_kid: String,
}

/// Creates a key per usage, has `ca` certify both and wires the endpoint with the store.
async fn env(attach: bool) -> Env {
    let ca = TestCa::iaca(TestCurve::P256, OffsetDateTime::now_utc());
    let komainu = Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .http_config(HttpConfig::new_insecure(ISSUER).unwrap())
        .key_sealer(Arc::new(TestKeySealer))
        .credential_keys(
            CredentialKeyConfig::default()
                .trust_anchors(CredentialKeyUsage::Mdoc, ca.trust_anchors())
                .trust_anchors(CredentialKeyUsage::SdJwtVc, ca.trust_anchors()),
        )
        .build()
        .unwrap();
    let keys = komainu.credential_keys().unwrap();
    let mut sd_jwt_kid = String::new();
    for (usage, subject, options) in [
        (
            CredentialKeyUsage::Mdoc,
            "CN=Test Document Signer,O=Komainu Test,C=JP",
            DsOptions::default(),
        ),
        (
            CredentialKeyUsage::SdJwtVc,
            "CN=Test SD-JWT VC Issuer,O=Komainu Test,C=JP",
            DsOptions {
                basic: true,
                ..Default::default()
            },
        ),
    ] {
        let created = keys
            .create(usage, subject, AuditActor::Admin)
            .await
            .unwrap();
        assert!(created.csr_pem.contains("CERTIFICATE REQUEST"));
        if usage == CredentialKeyUsage::SdJwtVc {
            sd_jwt_kid = created.kid.clone();
        }
        let listed = keys.list().await.unwrap();
        let summary = listed.iter().find(|k| k.kid == created.kid).unwrap();
        assert_eq!(summary.status, CredentialKeyStatus::PendingCertificate);
        if attach {
            let chain = ca.issue_csr(&created.csr_pem, &options, OffsetDateTime::now_utc());
            let summary = keys
                .attach_certificate(&created.kid, &chain, AuditActor::Admin)
                .await
                .unwrap();
            assert_eq!(summary.status, CredentialKeyStatus::Active);
        }
    }

    let metadata = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "mdl",
            CredentialConfiguration::mso_mdoc(DOCTYPE)
                .scope("mdl")
                .key_binding(["ES256"]),
        )
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid")
                .scope("pid")
                .key_binding(["ES256"]),
        )
        .build()
        .unwrap();
    let nonces = NonceIssuer::new(NonceKey::from_bytes(&[9u8; 32]).unwrap());
    let endpoint = CredentialEndpoint::builder(
        &metadata,
        nonces.clone(),
        Arc::new(StoreCredentialSigner::sd_jwt_vc(keys.clone())),
        Arc::new(Data),
    )
    .mdoc_signer(Arc::new(StoreCredentialSigner::mdoc(keys.clone())))
    .build()
    .unwrap();
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
        Arc::new(Tokens),
    );
    Env {
        app: komainu_vc_http::credential_router(&endpoint, bearer),
        nonces,
        sd_jwt_kid,
    }
}

async fn issue(env: &Env, configuration: &str) -> (StatusCode, Json) {
    let now = OffsetDateTime::now_utc();
    let holder = SigningKey::generate_es256().unwrap();
    let claims = json!({
        "aud": ISSUER, "iat": now.unix_timestamp(), "iss": "wallet",
        "nonce": env.nonces.issue(now).unwrap(),
    });
    let proof = jws::sign(
        &serde_json::to_vec(&claims).unwrap(),
        &holder,
        &SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk(),
    )
    .unwrap();
    let body =
        json!({ "credential_configuration_id": configuration, "proofs": { "jwt": [proof] } });
    let request = Request::builder()
        .method(Method::POST)
        .uri("/credential")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer wallet")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let res = env.app.clone().oneshot(request).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Json::Null))
}

#[tokio::test]
async fn the_store_signs_an_mdoc() {
    let env = env(true).await;
    let (status, body) = issue(&env, "mdl").await;
    assert_eq!(status, StatusCode::OK);
    let text = body["credentials"][0]["credential"].as_str().unwrap();
    let signed = IssuerSigned::from_slice(&B64.decode(text).unwrap()).unwrap();
    let mso = signed.verify(DOCTYPE).unwrap();
    assert_eq!(mso.doc_type, DOCTYPE);
    let items = signed.items().unwrap();
    assert_eq!(items[0].0, NS);
    assert_eq!(items[0].1.element_identifier, "family_name");
}

#[tokio::test]
async fn the_store_signs_an_sd_jwt_vc_with_x5c_and_the_kid() {
    let env = env(true).await;
    let (status, body) = issue(&env, "pid").await;
    assert_eq!(status, StatusCode::OK);
    let sd_jwt = body["credentials"][0]["credential"].as_str().unwrap();
    let jws = sd_jwt.split('~').next().unwrap();
    let header: Json =
        serde_json::from_slice(&B64.decode(jws.split('.').next().unwrap()).unwrap()).unwrap();
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["typ"], "dc+sd-jwt");
    assert_eq!(header["x5c"].as_array().unwrap().len(), 1);
    assert_eq!(header["kid"], env.sd_jwt_kid.as_str());
}

#[tokio::test]
async fn a_key_without_a_certificate_is_not_used() {
    let env = env(false).await;
    let (status, _) = issue(&env, "mdl").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let (status, _) = issue(&env, "pid").await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn a_signer_used_for_the_other_format_fails() {
    let komainu = Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .http_config(HttpConfig::new_insecure(ISSUER).unwrap())
        .key_sealer(Arc::new(TestKeySealer))
        .credential_keys(CredentialKeyConfig::default())
        .build()
        .unwrap();
    let keys = komainu.credential_keys().unwrap().clone();
    let error = StoreCredentialSigner::mdoc(keys.clone())
        .sign(b"payload")
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("credential signing key usage mismatch")
    );
    let error = StoreCredentialSigner::sd_jwt_vc(keys)
        .begin()
        .await
        .err()
        .unwrap();
    assert!(
        error
            .to_string()
            .contains("credential signing key usage mismatch")
    );
}

#[test]
fn credential_keys_without_a_sealer_is_reported() {
    let error = Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .http_config(HttpConfig::new_insecure(ISSUER).unwrap())
        .credential_keys(CredentialKeyConfig::default())
        .build()
        .err()
        .unwrap();
    assert!(matches!(error, BuildError::MissingKeySealer));
}

#[tokio::test]
async fn the_store_publishes_the_request_encryption_keys_in_the_metadata() {
    let komainu = Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .http_config(HttpConfig::new_insecure(ISSUER).unwrap())
        .key_sealer(Arc::new(TestKeySealer))
        .credential_keys(CredentialKeyConfig::default())
        .build()
        .unwrap();
    let keys = komainu.credential_keys().unwrap().clone();
    let first = keys
        .create_request_encryption_key(AuditActor::Admin)
        .await
        .unwrap();
    let second = keys
        .create_request_encryption_key(AuditActor::Admin)
        .await
        .unwrap();

    let metadata = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid").scope("pid"),
        )
        .credential_request_encryption(RequestEncryption::new(Arc::new(
            StoreRequestDecryptionKeys::new(keys.clone()),
        )))
        .build()
        .unwrap();
    let document = metadata.document().await.unwrap();
    let jwks = document["credential_request_encryption"]["jwks"]["keys"]
        .as_array()
        .unwrap();
    let kids: Vec<&str> = jwks.iter().map(|k| k["kid"].as_str().unwrap()).collect();
    assert_eq!(kids, [second.as_str(), first.as_str()]);
    assert!(
        jwks.iter()
            .all(|k| k["use"] == "enc" && k["alg"] == "ECDH-ES" && k.get("d").is_none())
    );

    // A revoked key leaves the metadata at once.
    keys.revoke(&second, AuditActor::Admin).await.unwrap();
    let document = metadata.document().await.unwrap();
    let jwks = document["credential_request_encryption"]["jwks"]["keys"]
        .as_array()
        .unwrap();
    assert_eq!(jwks.len(), 1);
    assert_eq!(jwks[0]["kid"], first.as_str());
}
