#![cfg(feature = "credential-endpoint")]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, Response, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use http_body_util::BodyExt;
use komainu_jose::jws::{self, SignOptions, VerifyOptions};
use komainu_jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu_jose::{Kid, Secret};
use komainu_resource_server::{BearerConfig, BearerToken, TokenVerifier, VerifyError};
use komainu_vci::{
    AccessToken, BearerLayer, BoxFuture, Clock, CredentialConfiguration, CredentialData,
    CredentialDataError, CredentialDataRequest, CredentialDataSource, CredentialEndpoint,
    CredentialEndpointError, CredentialIssuance, CredentialIssuerMetadata, CredentialSigner,
    CredentialSigningAlg, EndpointRequest, EndpointResponse, IssuanceTime, KeySigner,
    MAX_REQUEST_BYTES, NonceIssuer, NonceKey, ResponseBody, SignerError, SigningKey, VerifiedToken,
    VerifyingKey,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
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

/// Maps a fixed string to a fixed token.
struct Tokens;

impl TokenVerifier for Tokens {
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(async move {
            let scopes = |s: &[&str]| s.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>();
            let new = |s: &[&str]| {
                VerifiedToken::new(
                    "wallet",
                    scopes(s),
                    vec![format!("{ISSUER}/credential")],
                    at(NOW + 600),
                )
                .with_subject("user-1")
            };
            Ok(match token.as_str() {
                "scope" => Some(new(&["pid", "plain"])),
                "noscope" => Some(new(&["other"])),
                "details" => Some(new(&[]).with_authorization_details(vec![
                    json!({
                        "type": "openid_credential",
                        "credential_configuration_id": "pid",
                        "credential_identifiers": ["id-1", "id-2"],
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ])),
                "both" => Some(new(&["pid"]).with_authorization_details(vec![
                    json!({
                        "type": "openid_credential",
                        "credential_configuration_id": "pid",
                        "credential_identifiers": ["id-1"],
                    })
                    .as_object()
                    .unwrap()
                    .clone(),
                ])),
                _ => None,
            })
        })
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Ok,
    Denied,
    Unavailable,
    SubClaim,
    /// `expires_at = NOW + 1000` and `not_before = NOW + 10`.
    Times,
}

struct Data {
    mode: Mode,
    calls: Mutex<Vec<(String, Option<String>)>>,
}

impl CredentialDataSource for Data {
    fn credential_data<'a>(
        &'a self,
        request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push((
                request.credential_configuration_id.to_owned(),
                request.credential_identifier.map(str::to_owned),
            ));
            let claims = |v: Value| v.as_object().unwrap().clone();
            match self.mode {
                Mode::Ok => Ok(CredentialData::new(claims(
                    json!({ "given_name": "Alice", "family_name": "Doe" }),
                ))
                .disclosable("/given_name")
                .subject("holder-1")
                .into()),
                Mode::Denied => Err(CredentialDataError::Denied),
                Mode::Unavailable => Err(CredentialDataError::Unavailable("db down".into())),
                Mode::Times => Ok(CredentialData::new(claims(json!({ "a": 1 })))
                    .disclosable("/a")
                    .expires_at(at(NOW + 1000))
                    .not_before(at(NOW + 10))
                    .into()),
                Mode::SubClaim => Ok(CredentialData::new(claims(json!({ "sub": "x" }))).into()),
            }
        })
    }
}

struct FailingSigner;

impl CredentialSigner for FailingSigner {
    fn algorithm(&self) -> &str {
        "ES256"
    }

    fn sign<'a>(&'a self, _payload: &'a [u8]) -> BoxFuture<'a, Result<String, SignerError>> {
        Box::pin(async { Err(SignerError::new("hsm down")) })
    }
}

fn issuer_key() -> SigningKey {
    SigningKey::from_pkcs8_pem(&Secret::new(KEY.to_owned()))
        .unwrap()
        .with_kid(Kid::try_new("issuer-key-1".to_owned()).unwrap())
}

fn metadata(batch_size: Option<u32>) -> CredentialIssuerMetadata {
    let mut builder = CredentialIssuerMetadata::builder(ISSUER)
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
        .credential_configuration(
            "noscope",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/noscope")
                .key_binding(["ES256"]),
        );
    if let Some(n) = batch_size {
        builder = builder.batch_size(n);
    }
    builder.build().unwrap()
}

struct Harness {
    app: Router,
    data: Arc<Data>,
}

fn harness_with(batch_size: Option<u32>, mode: Mode, signer: Arc<dyn CredentialSigner>) -> Harness {
    harness_time(batch_size, mode, signer, IssuanceTime::default())
}

fn harness_time(
    batch_size: Option<u32>,
    mode: Mode,
    signer: Arc<dyn CredentialSigner>,
    time: IssuanceTime,
) -> Harness {
    let data = Arc::new(Data {
        mode,
        calls: Mutex::new(Vec::new()),
    });
    let endpoint =
        CredentialEndpoint::builder(&metadata(batch_size), nonces(), signer, data.clone())
            .clock(Arc::new(FixedClock))
            .issuance_time(time)
            .build()
            .unwrap();
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
        Arc::new(Tokens),
    );
    Harness {
        app: endpoint.router(bearer),
        data,
    }
}

fn harness(batch_size: Option<u32>) -> Harness {
    harness_with(batch_size, Mode::Ok, Arc::new(KeySigner::new(issuer_key())))
}

fn proof_with(key: &SigningKey, nonce: &str) -> String {
    let claims = json!({ "aud": ISSUER, "iat": NOW, "iss": "wallet", "nonce": nonce });
    let options = SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk();
    jws::sign(&serde_json::to_vec(&claims).unwrap(), key, &options).unwrap()
}

fn proof(key: &SigningKey) -> String {
    proof_with(key, &nonces().issue(at(NOW)).unwrap())
}

fn request(token: Option<&str>, content_type: &str, body: Vec<u8>) -> Request<Body> {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri("/credential")
        .header(header::CONTENT_TYPE, content_type);
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    b.body(Body::from(body)).unwrap()
}

async fn send(h: &Harness, token: Option<&str>, body: &Value) -> Response<Body> {
    send_raw(
        h,
        token,
        "application/json",
        serde_json::to_vec(body).unwrap(),
    )
    .await
}

async fn send_raw(
    h: &Harness,
    token: Option<&str>,
    content_type: &str,
    body: Vec<u8>,
) -> Response<Body> {
    h.app
        .clone()
        .oneshot(request(token, content_type, body))
        .await
        .unwrap()
}

async fn json_body(res: Response<Body>) -> Value {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn assert_error(res: Response<Body>, error: &str) {
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(json_body(res).await, json!({ "error": error }));
}

async fn assert_500(res: Response<Body>) {
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert!(
        res.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
}

fn holder() -> SigningKey {
    SigningKey::generate_es256().unwrap()
}

struct Parsed {
    header: Value,
    payload: Value,
    disclosures: Vec<Value>,
}

/// Verifies the issuer signature and splits the SD-JWT VC.
fn parse(credential: &str) -> Parsed {
    let mut parts = credential.split('~');
    let jwt = parts.next().unwrap();
    let key = issuer_key().verifying_key();
    let verified =
        jws::verify(jwt, &[key], &VerifyOptions::new().require_typ("dc+sd-jwt")).unwrap();
    let header =
        serde_json::from_slice(&B64.decode(jwt.split('.').next().unwrap()).unwrap()).unwrap();
    let raw: Vec<&str> = parts.filter(|d| !d.is_empty()).collect();
    let payload: Value = serde_json::from_slice(&verified.payload).unwrap();
    // Every Disclosure digest (RFC 9901 section 4.2.3) is in `_sd`.
    let sd = payload["_sd"].as_array().unwrap();
    for d in &raw {
        let digest = B64.encode(Sha256::digest(d.as_bytes()));
        assert!(
            sd.iter().any(|v| v == digest.as_str()),
            "digest of {d} not in _sd"
        );
    }
    let mut disclosures: Vec<Value> = raw
        .iter()
        .map(|d| serde_json::from_slice(&B64.decode(d).unwrap()).unwrap())
        .collect();
    disclosures.sort_by_key(|d| d.to_string());
    Parsed {
        header,
        payload,
        disclosures,
    }
}

fn cnf_key(payload: &Value) -> VerifyingKey {
    VerifyingKey::from_jwk(&payload["cnf"]["jwk"].to_string()).unwrap()
}

async fn credentials(res: Response<Body>) -> Vec<String> {
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    let body = json_body(res).await;
    body["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["credential"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn f9_scope_issues_a_credential() {
    let h = harness(None);
    let key = holder();
    let body = json!({ "credential_configuration_id": "pid", "proofs": { "jwt": [proof(&key)] } });
    let list = credentials(send(&h, Some("scope"), &body).await).await;
    assert_eq!(list.len(), 1);
    let vc = parse(&list[0]);
    assert_eq!(vc.payload["vct"], "https://issuer.example/pid");
    assert_eq!(vc.payload["iss"], ISSUER);
    let iat = vc.payload["iat"].as_i64().unwrap();
    assert!((NOW - 86_400..=NOW).contains(&iat));
    assert_eq!(vc.payload["sub"], "holder-1");
    assert_eq!(vc.payload["family_name"], "Doe");
    assert!(vc.payload.get("given_name").is_none());
    assert_eq!(
        cnf_key(&vc.payload).jwk_thumbprint(),
        key.verifying_key().jwk_thumbprint()
    );
    assert_eq!(vc.header["typ"], "dc+sd-jwt");
    assert_eq!(vc.header["kid"], "issuer-key-1");
    assert_eq!(vc.disclosures.len(), 1);
    assert_eq!(vc.disclosures[0][1], "given_name");
    assert_eq!(vc.disclosures[0][2], "Alice");
}

#[tokio::test]
async fn f10_identifier_is_passed_to_the_data_source() {
    let h = harness(None);
    let body = json!({ "credential_identifier": "id-2", "proofs": { "jwt": [proof(&holder())] } });
    assert_eq!(
        credentials(send(&h, Some("details"), &body).await)
            .await
            .len(),
        1
    );
    assert_eq!(
        *h.data.calls.lock().unwrap(),
        [("pid".to_owned(), Some("id-2".to_owned()))]
    );
}

#[tokio::test]
async fn f11_batch() {
    let h = harness(Some(3));
    let keys = [holder(), holder(), holder()];
    let jwt: Vec<_> = keys.iter().map(proof).collect();
    let body = json!({ "credential_configuration_id": "pid", "proofs": { "jwt": jwt } });
    let list = credentials(send(&h, Some("scope"), &body).await).await;
    assert_eq!(list.len(), 3);
    assert_eq!(h.data.calls.lock().unwrap().len(), 1);
    let mut salts = BTreeSet::new();
    for (credential, key) in list.iter().zip(&keys) {
        let vc = parse(credential);
        assert_eq!(
            cnf_key(&vc.payload).jwk_thumbprint(),
            key.verifying_key().jwk_thumbprint()
        );
        salts.insert(vc.disclosures[0][0].as_str().unwrap().to_owned());
    }
    assert_eq!(salts.len(), 3);

    let jwt: Vec<_> = (0..4).map(|_| proof(&holder())).collect();
    let body = json!({ "credential_configuration_id": "pid", "proofs": { "jwt": jwt } });
    assert_error(
        send(&h, Some("scope"), &body).await,
        "invalid_credential_request",
    )
    .await;

    let same = holder();
    let body = json!({
        "credential_configuration_id": "pid",
        "proofs": { "jwt": [proof(&same), proof(&same)] },
    });
    assert_error(send(&h, Some("scope"), &body).await, "invalid_proof").await;
}

#[tokio::test]
async fn f11_undeclared_batch_size_allows_one_proof() {
    let h = harness(None);
    let body = json!({
        "credential_configuration_id": "pid",
        "proofs": { "jwt": [proof(&holder()), proof(&holder())] },
    });
    assert_error(
        send(&h, Some("scope"), &body).await,
        "invalid_credential_request",
    )
    .await;
}

#[tokio::test]
async fn f12_request_errors() {
    let h = harness(None);
    let p = || proof(&holder());
    let ok = |extra: Value| {
        let mut m: Map<String, Value> = json!({ "credential_configuration_id": "pid" })
            .as_object()
            .unwrap()
            .clone();
        m.extend(extra.as_object().unwrap().clone());
        Value::Object(m)
    };
    let bad = "invalid_credential_request";

    let res = send_raw(&h, Some("scope"), "text/plain", b"{}".to_vec()).await;
    assert_error(res, bad).await;
    let res = send_raw(&h, Some("scope"), "application/json", vec![b' '; 65537]).await;
    assert_error(res, bad).await;
    let res = send_raw(&h, Some("scope"), "application/json", b"[]".to_vec()).await;
    assert_error(res, bad).await;
    let res = send(
        &h,
        Some("scope"),
        &ok(json!({ "credential_response_encryption": {}, "proofs": { "jwt": [p()] } })),
    )
    .await;
    assert_error(res, "invalid_encryption_parameters").await;
    let both = json!({ "credential_configuration_id": "pid", "credential_identifier": "id-1" });
    assert_error(send(&h, Some("both"), &both).await, bad).await;
    assert_error(send(&h, Some("scope"), &json!({})).await, bad).await;
    let unknown = json!({ "credential_configuration_id": "nope" });
    assert_error(
        send(&h, Some("scope"), &unknown).await,
        "unknown_credential_configuration",
    )
    .await;
    let unknown = json!({ "credential_identifier": "id-9" });
    assert_error(
        send(&h, Some("details"), &unknown).await,
        "unknown_credential_identifier",
    )
    .await;
    // The configuration is authorized by authorization_details: only the identifier is allowed.
    let by_id = ok(json!({ "proofs": { "jwt": [p()] } }));
    assert_error(send(&h, Some("both"), &by_id).await, bad).await;
    // A configuration without a scope cannot be requested by id.
    let no_scope = json!({ "credential_configuration_id": "noscope", "proofs": { "jwt": [p()] } });
    assert_error(send(&h, Some("scope"), &no_scope).await, bad).await;
    // proofs shapes
    for proofs in [
        json!({ "proof": { "proof_type": "jwt", "jwt": p() } }),
        json!({ "di_vp": [p()] }),
        json!({ "jwt": [] }),
        json!({ "jwt": [p()], "di_vp": [] }),
    ] {
        let res = send(&h, Some("scope"), &ok(json!({ "proofs": proofs }))).await;
        assert_error(res, bad).await;
    }
    let res = send(&h, Some("scope"), &ok(json!({}))).await;
    assert_error(res, "invalid_proof").await;
    // The legacy top-level `proof` is not read: same as no `proofs`.
    let legacy = ok(json!({ "proof": { "proof_type": "jwt", "jwt": p() } }));
    assert_error(send(&h, Some("scope"), &legacy).await, "invalid_proof").await;
    // nonce
    let stale = proof_with(&holder(), &nonces().issue(at(NOW - 100_000)).unwrap());
    let res = send(
        &h,
        Some("scope"),
        &ok(json!({ "proofs": { "jwt": [stale] } })),
    )
    .await;
    assert_error(res, "invalid_nonce").await;
    assert!(h.data.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn f12_insufficient_scope_is_403() {
    let h = harness(None);
    let body =
        json!({ "credential_configuration_id": "pid", "proofs": { "jwt": [proof(&holder())] } });
    let res = send(&h, Some("noscope"), &body).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    let www = res.headers()[header::WWW_AUTHENTICATE].to_str().unwrap();
    assert!(www.contains("insufficient_scope"), "{www}");
    assert!(www.contains("pid"), "{www}");
}

#[tokio::test]
async fn f12_data_source_and_signer_failures() {
    let body =
        json!({ "credential_configuration_id": "pid", "proofs": { "jwt": [proof(&holder())] } });
    let h = harness_with(None, Mode::Denied, Arc::new(KeySigner::new(issuer_key())));
    assert_error(
        send(&h, Some("scope"), &body).await,
        "credential_request_denied",
    )
    .await;
    let h = harness_with(
        None,
        Mode::Unavailable,
        Arc::new(KeySigner::new(issuer_key())),
    );
    assert_500(send(&h, Some("scope"), &body).await).await;
    let h = harness_with(None, Mode::Ok, Arc::new(FailingSigner));
    assert_500(send(&h, Some("scope"), &body).await).await;
    // `sub` in the claims conflicts with the one the endpoint sets (VcClaimConflict).
    let h = harness_with(None, Mode::SubClaim, Arc::new(KeySigner::new(issuer_key())));
    assert_500(send(&h, Some("scope"), &body).await).await;
}

#[tokio::test]
async fn f13_without_key_binding() {
    let h = harness(None);
    let body = json!({ "credential_configuration_id": "plain" });
    let list = credentials(send(&h, Some("scope"), &body).await).await;
    assert_eq!(list.len(), 1);
    assert!(parse(&list[0]).payload.get("cnf").is_none());

    let body =
        json!({ "credential_configuration_id": "plain", "proofs": { "jwt": [proof(&holder())] } });
    assert_error(
        send(&h, Some("scope"), &body).await,
        "invalid_credential_request",
    )
    .await;
}

#[test]
fn f14_build_errors() {
    let signer = || Arc::new(KeySigner::new(issuer_key()));
    let data = || {
        Arc::new(Data {
            mode: Mode::Ok,
            calls: Mutex::new(Vec::new()),
        })
    };
    let mdoc = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "mdl",
            CredentialConfiguration::mso_mdoc("org.iso.18013.5.1.mDL"),
        )
        .build()
        .unwrap();
    #[cfg(not(feature = "mso-mdoc"))]
    {
        let err = CredentialEndpoint::builder(&mdoc, nonces(), signer(), data())
            .build()
            .err()
            .unwrap();
        assert!(matches!(err, CredentialEndpointError::UnsupportedFormat(id) if id == "mdl"));
    }
    #[cfg(feature = "mso-mdoc")]
    let _ = mdoc;

    let es384 = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid")
                .credential_signing_algs([CredentialSigningAlg::jose("ES384")]),
        )
        .build()
        .unwrap();
    let err = CredentialEndpoint::builder(&es384, nonces(), signer(), data())
        .build()
        .err()
        .unwrap();
    assert!(
        matches!(err, CredentialEndpointError::SigningAlgorithmNotSupported(id) if id == "pid")
    );
}

#[tokio::test]
async fn unauthenticated_is_401_and_get_is_405() {
    let h = harness(None);
    let body = json!({ "credential_configuration_id": "plain" });
    let res = send(&h, None, &body).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let res = send(&h, Some("unknown"), &body).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let req = Request::builder()
        .method(Method::GET)
        .uri("/credential")
        .header(header::AUTHORIZATION, "Bearer scope")
        .body(Body::empty())
        .unwrap();
    let res = h.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);
}

// Issuance time (design batch-issuance-time).

const DAY: i64 = 86_400;

/// Issues one batch of `n` Credentials with `time` and returns their payloads.
async fn batch_payloads(h: &Harness, n: usize) -> Vec<Value> {
    let jwt: Vec<_> = (0..n).map(|_| proof(&holder())).collect();
    let body = json!({ "credential_configuration_id": "pid", "proofs": { "jwt": jwt } });
    credentials(send(h, Some("scope"), &body).await)
        .await
        .iter()
        .map(|c| parse(c).payload)
        .collect()
}

fn iats(payloads: &[Value]) -> Vec<i64> {
    payloads
        .iter()
        .map(|p| p["iat"].as_i64().unwrap())
        .collect()
}

#[tokio::test]
async fn issuance_time_f1_default_batch_times_differ() {
    let h = harness(Some(10));
    let iats = iats(&batch_payloads(&h, 10).await);
    assert!(iats.iter().all(|iat| (NOW - DAY..=NOW).contains(iat)));
    assert!(iats.iter().any(|iat| *iat != iats[0]));
}

#[tokio::test]
async fn issuance_time_f2_exact_uses_the_time_of_the_request() {
    let h = harness_time(
        Some(3),
        Mode::Ok,
        Arc::new(KeySigner::new(issuer_key())),
        IssuanceTime::Exact,
    );
    assert_eq!(iats(&batch_payloads(&h, 3).await), [NOW; 3]);
}

#[tokio::test]
async fn issuance_time_f3_rounded_to_the_start_of_the_day() {
    let h = harness_time(
        Some(3),
        Mode::Ok,
        Arc::new(KeySigner::new(issuer_key())),
        IssuanceTime::Rounded {
            unit: time::Duration::days(1),
        },
    );
    let start = NOW - NOW.rem_euclid(DAY);
    assert_eq!(iats(&batch_payloads(&h, 3).await), [start; 3]);
}

#[tokio::test]
async fn issuance_time_f4_data_source_times_move_by_the_same_amount() {
    let times = [
        IssuanceTime::default(),
        IssuanceTime::Exact,
        IssuanceTime::Rounded {
            unit: time::Duration::hours(1),
        },
    ];
    for time in times {
        let h = harness_time(
            Some(5),
            Mode::Times,
            Arc::new(KeySigner::new(issuer_key())),
            time,
        );
        for p in batch_payloads(&h, 5).await {
            let d = NOW - p["iat"].as_i64().unwrap();
            assert!((0..=DAY).contains(&d));
            assert_eq!(p["exp"], NOW + 1000 - d);
            assert_eq!(p["nbf"], NOW + 10 - d);
        }
    }
}

#[test]
fn issuance_time_f7_range() {
    let build = |time| {
        let data = Arc::new(Data {
            mode: Mode::Ok,
            calls: Mutex::new(Vec::new()),
        });
        CredentialEndpoint::builder(
            &metadata(None),
            nonces(),
            Arc::new(KeySigner::new(issuer_key())),
            data,
        )
        .issuance_time(time)
        .build()
    };
    let ms = time::Duration::milliseconds;
    let secs = time::Duration::seconds;
    let week = time::Duration::days(7);
    for d in [secs(0), ms(500), week + secs(1), secs(-1)] {
        for time in [
            IssuanceTime::Randomized { window: d },
            IssuanceTime::Rounded { unit: d },
        ] {
            assert!(
                matches!(
                    build(time),
                    Err(CredentialEndpointError::InvalidIssuanceTime)
                ),
                "{d:?}"
            );
        }
    }
    for d in [secs(1), week, week + ms(500)] {
        assert!(
            build(IssuanceTime::Randomized { window: d }).is_ok(),
            "{d:?}"
        );
        assert!(build(IssuanceTime::Rounded { unit: d }).is_ok(), "{d:?}");
    }
    assert!(build(IssuanceTime::Exact).is_ok());
}

/// A signer that reports a fixed `notBefore`.
struct BoundedSigner(KeySigner, Option<OffsetDateTime>);

impl CredentialSigner for BoundedSigner {
    fn algorithm(&self) -> &str {
        self.0.algorithm()
    }

    fn sign<'a>(&'a self, payload: &'a [u8]) -> BoxFuture<'a, Result<String, SignerError>> {
        self.0.sign(payload)
    }

    fn not_before<'a>(&'a self) -> BoxFuture<'a, Result<Option<OffsetDateTime>, SignerError>> {
        Box::pin(async move { Ok(self.1) })
    }
}

#[tokio::test]
async fn issuance_time_f11_iat_is_not_before_the_certificate() {
    let bounded = |nb| {
        harness_time(
            Some(10),
            Mode::Times,
            Arc::new(BoundedSigner(KeySigner::new(issuer_key()), Some(nb))),
            IssuanceTime::default(),
        )
    };
    // notBefore an hour ago: every iat is within the hour, and the bound is reached.
    let h = bounded(at(NOW - 3600));
    let mut all = Vec::new();
    for _ in 0..5 {
        all.extend(iats(&batch_payloads(&h, 10).await));
    }
    assert!(all.iter().all(|iat| (NOW - 3600..=NOW).contains(iat)));
    assert!(all.contains(&(NOW - 3600)));

    // notBefore in the future: nothing moves.
    let h = bounded(at(NOW + 5));
    assert_eq!(iats(&batch_payloads(&h, 10).await), [NOW; 10]);

    // The data source's times move by the same amount.
    let h = bounded(at(NOW - 60));
    for p in batch_payloads(&h, 10).await {
        let d = NOW - p["iat"].as_i64().unwrap();
        assert!((0..=60).contains(&d));
        assert_eq!(p["exp"], NOW + 1000 - d);
    }

    // Without a bound, the whole window is used.
    let h = harness_time(
        Some(10),
        Mode::Ok,
        Arc::new(BoundedSigner(KeySigner::new(issuer_key()), None)),
        IssuanceTime::Randomized {
            window: time::Duration::days(1),
        },
    );
    let iats = iats(&batch_payloads(&h, 10).await);
    assert!(iats.iter().any(|iat| *iat < NOW - 3600));
}

#[tokio::test]
async fn issuance_time_f11_x5c_iat_is_not_before_the_certificate() {
    // A certificate that has been valid for an hour only.
    let ca = TestCa::iaca(TestCurve::P256, at(NOW));
    let key = SigningKey::generate_es256().unwrap();
    let chain = ca.issue(
        &key.verifying_key(),
        &DsOptions {
            validity: Some((at(NOW - 3600), at(NOW + 365 * DAY))),
            ..DsOptions::default()
        },
        at(NOW),
    );
    let not_before = chain.not_before().unix_timestamp();
    assert_eq!(not_before, NOW - 3600);
    let h = harness_time(
        Some(10),
        Mode::Ok,
        Arc::new(KeySigner::new(key).with_x5c(chain)),
        IssuanceTime::default(),
    );
    let mut all = Vec::new();
    for _ in 0..5 {
        let jwt: Vec<_> = (0..10).map(|_| proof(&holder())).collect();
        let body = json!({ "credential_configuration_id": "pid", "proofs": { "jwt": jwt } });
        for c in credentials(send(&h, Some("scope"), &body).await).await {
            let part = c.split('~').next().unwrap().split('.').nth(1).unwrap();
            let payload: Value = serde_json::from_slice(&B64.decode(part).unwrap()).unwrap();
            all.push(payload["iat"].as_i64().unwrap());
        }
    }
    assert!(all.iter().all(|iat| (not_before..=NOW).contains(iat)));
    assert!(all.contains(&not_before));
}

/// The endpoint without HTTP: no router, no `HeaderMap`.
fn bare_endpoint() -> CredentialEndpoint {
    let data = Arc::new(Data {
        mode: Mode::Ok,
        calls: Mutex::new(Vec::new()),
    });
    CredentialEndpoint::builder(
        &metadata(None),
        nonces(),
        Arc::new(KeySigner::new(issuer_key())),
        data,
    )
    .clock(Arc::new(FixedClock))
    .build()
    .unwrap()
}

#[tokio::test]
async fn endpoint_answers_without_http() {
    let endpoint = bare_endpoint();
    let token = AccessToken::new("wallet")
        .with_subject("user-1")
        .with_scopes(["pid"]);
    let body = serde_json::to_vec(&json!({
        "credential_configuration_id": "pid",
        "proofs": { "jwt": [proof(&holder())] },
    }))
    .unwrap();
    let response = endpoint
        .credential(
            &token,
            EndpointRequest {
                content_type: Some("application/json"),
                body: Some(&body),
            },
        )
        .await;
    let EndpointResponse::Success {
        status: 200,
        body: ResponseBody::Json(json),
    } = response
    else {
        panic!("not a 200 with a JSON body: {response:?}");
    };
    let json: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["credentials"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn endpoint_without_a_body_is_invalid_credential_request() {
    // A body longer than `MAX_REQUEST_BYTES` reaches the endpoint as `None`.
    let endpoint = bare_endpoint();
    let token = AccessToken::new("wallet").with_scopes(["pid"]);
    let response = endpoint
        .credential(
            &token,
            EndpointRequest {
                content_type: Some("application/json"),
                body: None,
            },
        )
        .await;
    assert_eq!(
        response,
        EndpointResponse::BadRequest {
            error: "invalid_credential_request"
        }
    );
    let too_long = vec![b' '; MAX_REQUEST_BYTES + 1];
    let response = endpoint
        .credential(
            &token,
            EndpointRequest {
                content_type: Some("application/json"),
                body: Some(&too_long),
            },
        )
        .await;
    assert_eq!(
        response,
        EndpointResponse::BadRequest {
            error: "invalid_credential_request"
        }
    );
}
