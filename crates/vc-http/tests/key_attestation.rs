//! Key Attestation at the Credential Endpoint (docs/design/credential-issuer/key-attestation.md,
//! the section "振る舞いの決定").
use komainu_resource_server::VerifiedToken;
use komainu_vc_http::BearerLayer;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, Response, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use http_body_util::BodyExt;
use komainu_jose::jwe::{
    self, ContentEncryptionAlgorithm as Enc, DecryptionKey, EncryptOptions,
    KeyManagementAlgorithm as Alg,
};
use komainu_jose::jws::{self, SignOptions};
use komainu_jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu_jose::{CertificateChain, Kid, Secret, SigningKey, VerifyingKey};
use komainu_resource_server::{BearerConfig, BearerToken, TokenVerifier, VerifyError};
use komainu_vci::{
    BoxFuture, Clock, CredentialConfiguration, CredentialData, CredentialDataError,
    CredentialDataRequest, CredentialDataSource, CredentialEndpoint, CredentialEndpointBuilder,
    CredentialEndpointError, CredentialIssuance, CredentialIssuerMetadata,
    CredentialIssuerMetadataBuilder, InMemoryIssuanceStore, KeyAttestationRequirement,
    KeyAttestationsRequired, KeySigner, NonceIssuer, NonceKey, Pending, RequestEncryption,
    StaticDecryptionKeys,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tower::ServiceExt;

const ISSUER: &str = "https://issuer.example";
const NOW: i64 = 1_800_000_000;
const KEY: &str = include_str!("fixtures/es256.pem");

fn at(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).unwrap()
}

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        at(NOW)
    }
}

fn nonces() -> NonceIssuer {
    NonceIssuer::new(NonceKey::from_bytes(&[9u8; 32]).unwrap())
}

struct Tokens;

impl TokenVerifier for Tokens {
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(async move {
            Ok((token.as_str() == "scope").then(|| {
                VerifiedToken::new(
                    "wallet",
                    ["ka", "plain", "mdl"]
                        .map(str::to_owned)
                        .into_iter()
                        .collect::<BTreeSet<_>>(),
                    vec![format!("{ISSUER}/credential")],
                    at(NOW + 100_000),
                )
                .with_subject("user-1")
            }))
        })
    }
}

/// What the data source saw of one call.
#[derive(Debug, Clone)]
struct Seen {
    deferred: bool,
    proofs: usize,
    key_storage: Vec<String>,
}

/// Answers `Pending` on the first call when `pending` is set, then issues.
struct Data {
    pending: bool,
    seen: Mutex<Vec<Seen>>,
}

impl CredentialDataSource for Data {
    fn credential_data<'a>(
        &'a self,
        request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async move {
            let mut seen = self.seen.lock().unwrap();
            seen.push(Seen {
                deferred: request.deferred,
                proofs: request.proofs.len(),
                key_storage: request
                    .proofs
                    .iter()
                    .filter_map(|p| p.key_attestation())
                    .flat_map(|a| a.key_storage().to_vec())
                    .collect(),
            });
            if self.pending && !request.deferred {
                return Ok(Pending::new(std::time::Duration::from_secs(1)).into());
            }
            Ok(CredentialData::new(
                json!({ "given_name": "Alice" })
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .into())
        })
    }
}

fn ka_config(requirement: KeyAttestationRequirement) -> CredentialConfiguration {
    CredentialConfiguration::sd_jwt_vc("https://issuer.example/ka")
        .scope("ka")
        .key_binding(["ES256"])
        .key_attestations(requirement)
}

fn plain_config() -> CredentialConfiguration {
    CredentialConfiguration::sd_jwt_vc("https://issuer.example/plain")
        .scope("plain")
        .key_binding(["ES256"])
}

fn base() -> CredentialIssuerMetadataBuilder {
    CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration("ka", ka_config(KeyAttestationRequirement::Optional))
        .credential_configuration("plain", plain_config())
}

struct Harness {
    app: Router,
    data: Arc<Data>,
}

fn try_harness(
    meta: &CredentialIssuerMetadata,
    pending: bool,
    configure: impl FnOnce(CredentialEndpointBuilder) -> CredentialEndpointBuilder,
) -> Result<Harness, CredentialEndpointError> {
    let data = Arc::new(Data {
        pending,
        seen: Mutex::default(),
    });
    let builder = CredentialEndpoint::builder(
        meta,
        nonces(),
        Arc::new(KeySigner::new(
            SigningKey::from_pkcs8_pem(&Secret::new(KEY.to_owned())).unwrap(),
        )),
        data.clone(),
    )
    .clock(Arc::new(FixedClock));
    let endpoint = configure(builder).build()?;
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
        Arc::new(Tokens),
    );
    Ok(Harness {
        app: komainu_vc_http::credential_router(&endpoint, bearer),
        data,
    })
}

fn harness(
    meta: &CredentialIssuerMetadata,
    pending: bool,
    configure: impl FnOnce(CredentialEndpointBuilder) -> CredentialEndpointBuilder,
) -> Harness {
    try_harness(meta, pending, configure).unwrap_or_else(|e| panic!("build failed: {e}"))
}

fn ca() -> TestCa {
    TestCa::iaca(TestCurve::P256, at(NOW))
}

fn es_key() -> SigningKey {
    SigningKey::generate_es256().unwrap()
}

fn jwk(key: &SigningKey) -> Value {
    serde_json::from_str(&key.verifying_key().to_jwk()).unwrap()
}

fn chain_for(ca: &TestCa, key: &SigningKey) -> CertificateChain {
    let options = DsOptions {
        basic: true,
        ..DsOptions::default()
    };
    ca.issue(&key.verifying_key(), &options, at(NOW))
}

fn att_claims(keys: &[&SigningKey]) -> Value {
    json!({
        "iat": NOW,
        "exp": NOW + 3600,
        "nonce": nonces().issue(at(NOW)).unwrap(),
        "attested_keys": keys.iter().map(|k| jwk(k)).collect::<Vec<_>>(),
    })
}

fn attestation(ca: &TestCa, claims: &Value) -> String {
    let signer = es_key();
    let options = SignOptions::new()
        .typ("key-attestation+jwt")
        .x5c(chain_for(ca, &signer));
    jws::sign(&serde_json::to_vec(claims).unwrap(), &signer, &options).unwrap()
}

/// A jwt proof signed with `key` that carries `att` as its `key_attestation` header.
fn ka_proof(key: &SigningKey, att: &str) -> String {
    let claims = json!({ "aud": ISSUER, "iat": NOW, "nonce": nonces().issue(at(NOW)).unwrap() });
    let header = json!({
        "alg": "ES256",
        "typ": "openid4vci-proof+jwt",
        "jwk": jwk(key),
        "key_attestation": att,
    });
    let input = format!(
        "{}.{}",
        B64.encode(serde_json::to_vec(&header).unwrap()),
        B64.encode(serde_json::to_vec(&claims).unwrap())
    );
    let sig = key.sign_message(input.as_bytes()).unwrap();
    format!("{input}.{}", B64.encode(sig))
}

async fn post_to(app: &Router, uri: &str, content_type: &str, body: Vec<u8>) -> Response<Body> {
    let request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::AUTHORIZATION, "Bearer scope")
        .body(Body::from(body))
        .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

async fn send(h: &Harness, body: &Value) -> Response<Body> {
    post_to(
        &h.app,
        "/credential",
        "application/json",
        serde_json::to_vec(body).unwrap(),
    )
    .await
}

fn attestation_request(configuration: &str, atts: &[&str]) -> Value {
    json!({ "credential_configuration_id": configuration, "proofs": { "attestation": atts } })
}

fn jwt_request(configuration: &str, jwts: &[String]) -> Value {
    json!({ "credential_configuration_id": configuration, "proofs": { "jwt": jwts } })
}

async fn bytes(res: Response<Body>) -> Vec<u8> {
    res.into_body().collect().await.unwrap().to_bytes().to_vec()
}

async fn json_body(res: Response<Body>) -> Value {
    serde_json::from_slice(&bytes(res).await).unwrap()
}

async fn assert_error(res: Response<Body>, error: &str) {
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(res).await["error"], error);
}

/// The `cnf.jwk` thumbprints of the SD-JWT VCs of `body`.
fn thumbprints(body: &Value) -> Vec<String> {
    body["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let jwt = c["credential"].as_str().unwrap().split('~').next().unwrap();
            let payload = jwt.split('.').nth(1).unwrap();
            let payload: Value = serde_json::from_slice(&B64.decode(payload).unwrap()).unwrap();
            VerifyingKey::from_jwk(&payload["cnf"]["jwk"].to_string())
                .unwrap()
                .jwk_thumbprint()
                .to_string()
        })
        .collect()
}

fn expected(keys: &[&SigningKey]) -> Vec<String> {
    keys.iter()
        .map(|k| k.verifying_key().jwk_thumbprint().to_string())
        .collect()
}

fn batch_meta() -> CredentialIssuerMetadata {
    base().batch_size(2).build().unwrap()
}

#[tokio::test]
async fn e1_attestation_proof_issues_one_credential_per_attested_key() {
    let ca = ca();
    let h = harness(&batch_meta(), false, |b| {
        b.key_attestation_trust(ca.trust_anchors())
    });
    let (a, b) = (es_key(), es_key());
    let att = attestation(&ca, &att_claims(&[&a, &b]));
    let res = send(&h, &attestation_request("ka", &[&att])).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(thumbprints(&json_body(res).await), expected(&[&a, &b]));
}

#[tokio::test]
async fn e2_without_batch_two_keys_are_an_invalid_proof() {
    let ca = ca();
    let meta = base().build().unwrap();
    let h = harness(&meta, false, |b| {
        b.key_attestation_trust(ca.trust_anchors())
    });
    let (a, b) = (es_key(), es_key());
    let att = attestation(&ca, &att_claims(&[&a, &b]));
    assert_error(
        send(&h, &attestation_request("ka", &[&att])).await,
        "invalid_proof",
    )
    .await;
    // One key is fine.
    let att = attestation(&ca, &att_claims(&[&a]));
    let res = send(&h, &attestation_request("ka", &[&att])).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn e3_attestation_for_a_configuration_without_key_attestations() {
    let ca = ca();
    let h = harness(&batch_meta(), false, |b| {
        b.key_attestation_trust(ca.trust_anchors())
    });
    let att = attestation(&ca, &att_claims(&[&es_key()]));
    assert_error(
        send(&h, &attestation_request("plain", &[&att])).await,
        "invalid_credential_request",
    )
    .await;
}

#[tokio::test]
async fn e4_attestation_array_must_have_one_element() {
    let ca = ca();
    let h = harness(&batch_meta(), false, |b| {
        b.key_attestation_trust(ca.trust_anchors())
    });
    let one = attestation(&ca, &att_claims(&[&es_key()]));
    let two = attestation(&ca, &att_claims(&[&es_key()]));
    assert_error(
        send(&h, &attestation_request("ka", &[&one, &two])).await,
        "invalid_credential_request",
    )
    .await;
    assert_error(
        send(&h, &attestation_request("ka", &[])).await,
        "invalid_credential_request",
    )
    .await;
}

#[tokio::test]
async fn e5_jwt_proof_with_a_key_attestation_header() {
    let ca = ca();
    let h = harness(&batch_meta(), false, |b| {
        b.key_attestation_trust(ca.trust_anchors())
    });
    let (a, b) = (es_key(), es_key());
    let att = attestation(&ca, &att_claims(&[&a, &b]));
    let res = send(&h, &jwt_request("ka", &[ka_proof(&a, &att)])).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(thumbprints(&json_body(res).await), expected(&[&a, &b]));
}

#[tokio::test]
async fn e6_attestations_of_two_proofs_must_not_share_a_key() {
    let ca = ca();
    let meta = base().batch_size(4).build().unwrap();
    let h = harness(&meta, false, |b| {
        b.key_attestation_trust(ca.trust_anchors())
    });
    let (a, b, c) = (es_key(), es_key(), es_key());
    let first = ka_proof(&a, &attestation(&ca, &att_claims(&[&a, &b])));
    let second = ka_proof(&c, &attestation(&ca, &att_claims(&[&c, &b])));
    assert_error(
        send(&h, &jwt_request("ka", &[first.clone(), second])).await,
        "invalid_proof",
    )
    .await;
    // The same proof twice is a duplicate too.
    assert_error(
        send(&h, &jwt_request("ka", &[first.clone(), first])).await,
        "invalid_proof",
    )
    .await;
}

#[tokio::test]
async fn e7_the_data_source_sees_the_attested_properties() {
    let ca = ca();
    let h = harness(&batch_meta(), false, |b| {
        b.key_attestation_trust(ca.trust_anchors())
    });
    let k = es_key();
    let mut claims = att_claims(&[&k]);
    claims["key_storage"] = json!(["iso_18045_high"]);
    let att = attestation(&ca, &claims);
    let res = send(&h, &attestation_request("ka", &[&att])).await;
    assert_eq!(res.status(), StatusCode::OK);
    let seen = h.data.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].proofs, 1);
    assert_eq!(seen[0].key_storage, ["iso_18045_high"]);
}

#[tokio::test]
async fn e8_pending_keeps_every_attested_key_for_the_deferred_request() {
    let ca = ca();
    let meta = base()
        .batch_size(2)
        .deferred_credential_endpoint()
        .build()
        .unwrap();
    let h = harness(&meta, true, |b| {
        b.key_attestation_trust(ca.trust_anchors())
            .issuance_store(Arc::new(InMemoryIssuanceStore::default()))
    });
    let (a, b) = (es_key(), es_key());
    let att = attestation(&ca, &att_claims(&[&a, &b]));
    let res = send(&h, &attestation_request("ka", &[&att])).await;
    assert_eq!(res.status(), StatusCode::ACCEPTED);
    let id = json_body(res).await["transaction_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let res = post_to(
        &h.app,
        "/deferred_credential",
        "application/json",
        serde_json::to_vec(&json!({ "transaction_id": id })).unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(thumbprints(&json_body(res).await), expected(&[&a, &b]));
    let seen = h.data.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert!(!seen[0].deferred && seen[0].proofs == 1);
    assert!(seen[1].deferred && seen[1].proofs == 0);
}

#[test]
fn e9_a_configuration_with_key_attestations_needs_anchors() {
    let meta = base().build().unwrap();
    let missing = |r: Result<Harness, CredentialEndpointError>| match r {
        Err(CredentialEndpointError::KeyAttestationTrustMissing(id)) => Some(id),
        _ => None,
    };
    assert_eq!(missing(try_harness(&meta, false, |b| b)), Some("ka".into()));
    let ca = ca();
    assert_eq!(
        missing(try_harness(&meta, false, |b| b
            .key_attestation_trust(ca.trust_anchors()))),
        None
    );
    // No configuration with key attestations, no anchors needed.
    let plain = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration("plain", plain_config())
        .build()
        .unwrap();
    assert!(try_harness(&plain, false, |b| b).is_ok());
    let required = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "ka",
            ka_config(KeyAttestationRequirement::Required(
                KeyAttestationsRequired::new(),
            )),
        )
        .build()
        .unwrap();
    assert_eq!(
        missing(try_harness(&required, false, |b| b)),
        Some("ka".into())
    );
}

#[cfg(feature = "status-list")]
mod status {
    use super::*;
    use komainu_status_list::{
        Bits, BoxFuture as StatusFuture, Status, StatusList, StatusListChecker,
        StatusListFetchError, StatusListFetcher,
    };
    use std::time::Duration;

    const URI: &str = "https://issuer.example/statuslists/1";

    #[derive(Default)]
    struct MemoryFetcher(Mutex<Option<String>>);

    impl StatusListFetcher for MemoryFetcher {
        fn fetch<'a>(
            &'a self,
            _uri: &'a str,
        ) -> StatusFuture<'a, Result<String, StatusListFetchError>> {
            let answer = self
                .0
                .lock()
                .unwrap()
                .clone()
                .ok_or(StatusListFetchError::Timeout);
            Box::pin(async move { answer })
        }
    }

    /// 4 entries: 0 valid, 1 invalid.
    fn token(ca: &TestCa) -> String {
        let mut list = StatusList::new(Bits::Two, 4).unwrap();
        list.set(1, Status::INVALID).unwrap();
        let key = es_key();
        let claims = json!({
            "sub": URI,
            "iat": NOW,
            "exp": NOW + 3600,
            "ttl": 600,
            "status_list": { "bits": 2, "lst": list.to_lst() },
        });
        jws::sign(
            claims.to_string().as_bytes(),
            &key,
            &SignOptions::new()
                .typ("statuslist+jwt")
                .x5c(chain_for(ca, &key)),
        )
        .unwrap()
    }

    fn with_status(ca: &TestCa, idx: u32) -> String {
        let mut claims = att_claims(&[&es_key()]);
        claims["status"] = json!({ "status_list": { "idx": idx, "uri": URI } });
        attestation(ca, &claims)
    }

    fn setup(ca: &TestCa, fetched: Option<String>, checker: bool) -> Harness {
        let fetcher = Arc::new(MemoryFetcher(Mutex::new(fetched)));
        harness(&batch_meta(), false, |b| {
            let b = b.key_attestation_trust(ca.trust_anchors());
            if checker {
                b.key_attestation_status(Arc::new(StatusListChecker::new(
                    fetcher,
                    Duration::from_secs(300),
                )))
            } else {
                b
            }
        })
    }

    #[tokio::test]
    async fn e10_status_decides() {
        let ca = ca();
        let h = setup(&ca, Some(token(&ca)), true);
        let res = send(&h, &attestation_request("ka", &[&with_status(&ca, 0)])).await;
        assert_eq!(res.status(), StatusCode::OK);
        assert_error(
            send(&h, &attestation_request("ka", &[&with_status(&ca, 1)])).await,
            "invalid_proof",
        )
        .await;
        // Outside the list.
        assert_error(
            send(&h, &attestation_request("ka", &[&with_status(&ca, 100)])).await,
            "invalid_proof",
        )
        .await;
    }

    #[tokio::test]
    async fn e10_fetch_failure_and_foreign_token_are_503() {
        let ca = ca();
        let h = setup(&ca, None, true);
        let res = send(&h, &attestation_request("ka", &[&with_status(&ca, 0)])).await;
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(bytes(res).await.is_empty());

        // A Status List Token signed under another CA.
        let other = TestCa::iaca(TestCurve::P256, at(NOW));
        let h = setup(&ca, Some(token(&other)), true);
        let res = send(&h, &attestation_request("ka", &[&with_status(&ca, 0)])).await;
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(bytes(res).await.is_empty());
    }

    #[tokio::test]
    async fn e10_without_a_checker_a_status_is_an_invalid_proof() {
        let ca = ca();
        let h = setup(&ca, Some(token(&ca)), false);
        assert_error(
            send(&h, &attestation_request("ka", &[&with_status(&ca, 0)])).await,
            "invalid_proof",
        )
        .await;
        // An attestation without `status` needs no checker.
        let att = attestation(&ca, &att_claims(&[&es_key()]));
        let res = send(&h, &attestation_request("ka", &[&att])).await;
        assert_eq!(res.status(), StatusCode::OK);
    }
}
#[tokio::test]
async fn e11_the_attested_key_is_the_device_key() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use komainu_cose::CoseKey;
    use komainu_mdoc::IssuerSigned;
    use komainu_vci::CredentialSigningAlg;

    const DOCTYPE: &str = "org.iso.18013.5.1.mDL";
    const NS: &str = "org.iso.18013.5.1";

    struct MdlData;
    impl CredentialDataSource for MdlData {
        fn credential_data<'a>(
            &'a self,
            _request: &'a CredentialDataRequest<'a>,
        ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
            Box::pin(async {
                Ok(CredentialData::mdoc()
                    .mdoc_namespace(
                        NS,
                        [(
                            "family_name".to_owned(),
                            komainu_cose::cbor::Value::from("Doe"),
                        )],
                    )
                    .into())
            })
        }
    }

    let ca = ca();
    let meta = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "mdl",
            CredentialConfiguration::mso_mdoc(DOCTYPE)
                .scope("mdl")
                .credential_signing_algs([CredentialSigningAlg::cose(-7)])
                .key_binding(["ES256"])
                .key_attestations(KeyAttestationRequirement::Optional),
        )
        .batch_size(2)
        .build()
        .unwrap();
    let ds = es_key();
    let ds_ca = TestCa::iaca(TestCurve::P256, at(NOW));
    let signer = Arc::new(KeySigner::new(ds.clone()).with_x5c(ds_ca.issue(
        &ds.verifying_key(),
        &DsOptions::default(),
        at(NOW),
    )));
    let endpoint = CredentialEndpoint::builder(
        &meta,
        nonces(),
        Arc::new(KeySigner::new(es_key())),
        Arc::new(MdlData),
    )
    .clock(Arc::new(FixedClock))
    .key_attestation_trust(ca.trust_anchors())
    .mdoc_signer(signer)
    .build()
    .unwrap();
    let app = komainu_vc_http::credential_router(
        &endpoint,
        BearerLayer::new(
            BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
            Arc::new(Tokens),
        ),
    );
    let (a, b) = (es_key(), es_key());
    let att = attestation(&ca, &att_claims(&[&a, &b]));
    let body = attestation_request("mdl", &[&att]);
    let res = post_to(
        &app,
        "/credential",
        "application/json",
        serde_json::to_vec(&body).unwrap(),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = json_body(res).await;
    let device_keys: Vec<_> = body["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let raw = URL_SAFE_NO_PAD
                .decode(c["credential"].as_str().unwrap())
                .unwrap();
            IssuerSigned::from_slice(&raw)
                .unwrap()
                .verify(DOCTYPE)
                .unwrap()
                .device_key
        })
        .collect();
    assert_eq!(
        device_keys,
        [
            CoseKey::from_verifying_key(&a.verifying_key()).unwrap(),
            CoseKey::from_verifying_key(&b.verifying_key()).unwrap()
        ]
    );
}

#[tokio::test]
async fn e13_a_large_key_attestation_in_an_encrypted_request() {
    let ca = ca();
    let server = DecryptionKey::generate_p256(Alg::EcdhEs)
        .unwrap()
        .with_kid(Kid::try_new("srv-1".to_owned()).unwrap());
    let meta = base()
        .batch_size(2)
        .credential_request_encryption(RequestEncryption::new(Arc::new(StaticDecryptionKeys::new(
            vec![server.clone()],
        ))))
        .build()
        .unwrap();
    let h = harness(&meta, false, |b| {
        b.key_attestation_trust(ca.trust_anchors())
    });
    let k = es_key();
    let mut claims = att_claims(&[&k]);
    claims["pad"] = json!("a".repeat(16_000));
    let att = attestation(&ca, &claims);
    assert!((22_000..=24 * 1024).contains(&att.len()), "{}", att.len());
    let body = jwt_request("ka", &[ka_proof(&k, &att)]);
    let sealed = jwe::encrypt(
        &serde_json::to_vec(&body).unwrap(),
        &server.encryption_key(),
        Enc::A256Gcm,
        &EncryptOptions::default(),
    )
    .unwrap()
    .into_bytes();
    let res = post_to(&h.app, "/credential", "application/jwt", sealed).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(thumbprints(&json_body(res).await), expected(&[&k]));
}

#[test]
fn e9_existing_build_errors_come_before_the_missing_anchors() {
    let meta = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "ka",
            ka_config(KeyAttestationRequirement::Optional)
                .credential_signing_algs([komainu_vci::CredentialSigningAlg::jose("RS256")]),
        )
        .build()
        .unwrap();
    assert!(matches!(
        try_harness(&meta, false, |b| b),
        Err(CredentialEndpointError::SigningAlgorithmNotSupported(id)) if id == "ka"
    ));
}
