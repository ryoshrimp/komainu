//! `mso_mdoc` issuance (design mdoc-mso section 5.4, F-13 to F-16).
#![cfg(feature = "mso-mdoc")]

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, Response, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use http_body_util::BodyExt;
use komainu_cose::CoseKey;
use komainu_cose::cbor::Value;
use komainu_jose::jws::{self, SignOptions};
use komainu_jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu_resource_server::{BearerConfig, BearerToken, TokenVerifier, VerifyError};
use komainu_vci::mdoc::IssuerSigned;
use komainu_vci::{
    BearerLayer, BoxFuture, CertificateChain, Clock, CredentialConfiguration, CredentialData,
    CredentialDataError, CredentialDataRequest, CredentialDataSource, CredentialEndpoint,
    CredentialEndpointError, CredentialIssuance, CredentialIssuerMetadata, CredentialSigningAlg,
    IssuanceTime, KeySigner, MdocSigner, MdocSigning, NonceIssuer, NonceKey, SignerError,
    SigningKey, VerifiedToken,
};
use serde_json::{Value as Json, json};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

const ISSUER: &str = "https://issuer.example";
const DOCTYPE: &str = "org.iso.18013.5.1.mDL";
const NS: &str = "org.iso.18013.5.1";
const NOW: i64 = 1_800_000_000;

fn at(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(secs).unwrap()
}

fn now() -> OffsetDateTime {
    at(NOW)
}

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        now()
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
                    BTreeSet::from(["mdl".to_owned(), "pid".to_owned()]),
                    vec![format!("{ISSUER}/credential")],
                    at(NOW + 600),
                )
                .with_subject("user-1")
            }))
        })
    }
}

type MakeData = Box<dyn Fn() -> CredentialData + Send + Sync>;

struct Data(MakeData);

impl CredentialDataSource for Data {
    fn credential_data<'a>(
        &'a self,
        _request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async move { Ok(CredentialIssuance::Ready((self.0)())) })
    }
}

fn mdl_data() -> CredentialData {
    CredentialData::mdoc().mdoc_namespace(
        NS,
        [
            ("family_name".to_owned(), Value::from("Doe")),
            ("given_name".to_owned(), Value::from("Alice")),
        ],
    )
}

fn metadata() -> CredentialIssuerMetadata {
    CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "mdl",
            CredentialConfiguration::mso_mdoc(DOCTYPE)
                .scope("mdl")
                .credential_signing_algs([CredentialSigningAlg::cose(-7)])
                .key_binding(["ES256"]),
        )
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid")
                .scope("pid")
                .key_binding(["ES256"]),
        )
        .batch_size(2)
        .build()
        .unwrap()
}

struct Ds {
    key: SigningKey,
    chain: CertificateChain,
}

fn ds_with(options: &DsOptions) -> Ds {
    let ca = TestCa::iaca(TestCurve::P256, now());
    let key = SigningKey::generate_es256().unwrap();
    let chain = ca.issue(&key.verifying_key(), options, now());
    Ds { key, chain }
}

fn ds() -> Ds {
    ds_with(&DsOptions::default())
}

fn mdoc_signer(ds: &Ds) -> Arc<KeySigner> {
    Arc::new(KeySigner::new(ds.key.clone()).with_x5c(ds.chain.clone()))
}

fn sd_jwt_signer() -> Arc<KeySigner> {
    Arc::new(KeySigner::new(SigningKey::generate_es256().unwrap()))
}

/// Most tests check the times against `now`, so they use `IssuanceTime::Exact`.
fn app_with(
    builder: impl FnOnce(
        komainu_vci::CredentialEndpointBuilder,
    ) -> komainu_vci::CredentialEndpointBuilder,
    data: MakeData,
) -> Router {
    app_timed(IssuanceTime::Exact, builder, data)
}

fn app_timed(
    time: IssuanceTime,
    builder: impl FnOnce(
        komainu_vci::CredentialEndpointBuilder,
    ) -> komainu_vci::CredentialEndpointBuilder,
    data: MakeData,
) -> Router {
    let endpoint = builder(CredentialEndpoint::builder(
        &metadata(),
        nonces(),
        sd_jwt_signer(),
        Arc::new(Data(data)),
    ))
    .clock(Arc::new(FixedClock))
    .issuance_time(time)
    .build()
    .unwrap();
    router(&endpoint)
}

fn router(endpoint: &CredentialEndpoint) -> Router {
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
        Arc::new(Tokens),
    );
    endpoint.router(bearer)
}

fn app_for(ds: &Ds, data: MakeData) -> Router {
    let signer = mdoc_signer(ds);
    app_with(|b| b.mdoc_signer(signer), data)
}

fn proof(key: &SigningKey) -> String {
    let claims = json!({ "aud": ISSUER, "iat": NOW, "iss": "wallet", "nonce": nonces().issue(now()).unwrap() });
    let options = SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk();
    jws::sign(&serde_json::to_vec(&claims).unwrap(), key, &options).unwrap()
}

async fn send(app: &Router, configuration: &str, holders: &[&SigningKey]) -> Response<Body> {
    send_proofs(
        app,
        configuration,
        holders.iter().map(|k| proof(k)).collect(),
    )
    .await
}

async fn send_proofs(app: &Router, configuration: &str, proofs: Vec<String>) -> Response<Body> {
    let body = json!({ "credential_configuration_id": configuration, "proofs": { "jwt": proofs } });
    let request = Request::builder()
        .method(Method::POST)
        .uri("/credential")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer scope")
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

async fn issued(res: Response<Body>) -> Vec<IssuerSigned> {
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body: Json = serde_json::from_slice(&bytes).unwrap();
    body["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let text = c["credential"].as_str().unwrap();
            assert!(!text.contains('=') && !text.contains('+') && !text.contains('/'));
            IssuerSigned::from_slice(&B64.decode(text).unwrap()).unwrap()
        })
        .collect()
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

#[tokio::test]
async fn f13_issues_a_verifiable_issuer_signed() {
    let ds = ds();
    let app = app_for(&ds, Box::new(mdl_data));
    let holder = holder();
    let credentials = issued(send(&app, "mdl", &[&holder]).await).await;
    assert_eq!(credentials.len(), 1);
    let signed = &credentials[0];
    let mso = signed.verify(DOCTYPE).unwrap();
    assert_eq!(mso.doc_type, DOCTYPE);
    assert_eq!(
        mso.device_key,
        CoseKey::from_verifying_key(&holder.verifying_key()).unwrap()
    );

    let items = signed.items().unwrap();
    let elements: Vec<_> = items
        .iter()
        .map(|(ns, item)| {
            (
                ns.as_str(),
                item.element_identifier.as_str(),
                item.element_value.clone(),
            )
        })
        .collect();
    assert_eq!(
        elements,
        [
            (NS, "family_name", Value::from("Doe")),
            (NS, "given_name", Value::from("Alice"))
        ]
    );
    assert_eq!(mso.status, None);
    assert!(mso.device_key.kid().is_none());
}

/// A proof whose JWS header has no `kid` but whose embedded `jwk` has one.
fn proof_with_jwk_kid(key: &SigningKey) -> String {
    let mut jwk: serde_json::Map<String, Json> =
        serde_json::from_str(&key.verifying_key().to_jwk()).unwrap();
    jwk.insert("kid".to_owned(), json!("holder-1"));
    let header = json!({ "alg": "ES256", "typ": "openid4vci-proof+jwt", "jwk": jwk });
    let claims = json!({ "aud": ISSUER, "iat": NOW, "iss": "wallet", "nonce": nonces().issue(now()).unwrap() });
    let signing_input = format!(
        "{}.{}",
        B64.encode(serde_json::to_vec(&header).unwrap()),
        B64.encode(serde_json::to_vec(&claims).unwrap())
    );
    let signature = key.sign_message(signing_input.as_bytes()).unwrap();
    format!("{signing_input}.{}", B64.encode(signature))
}

#[tokio::test]
async fn device_key_has_no_kid_even_if_the_proof_jwk_has_one() {
    let ds = ds();
    let app = app_for(&ds, Box::new(mdl_data));
    let credentials =
        issued(send_proofs(&app, "mdl", vec![proof_with_jwk_kid(&holder())]).await).await;
    let mso = credentials[0].verify(DOCTYPE).unwrap();
    assert!(mso.device_key.kid().is_none());
}

async fn mso_of(app: &Router, configuration: &str) -> komainu_vci::mdoc::MobileSecurityObject {
    let credentials = issued(send(app, configuration, &[&holder()]).await).await;
    credentials[0].verify(DOCTYPE).unwrap()
}

fn with(f: impl Fn(CredentialData) -> CredentialData + Send + Sync + 'static) -> MakeData {
    Box::new(move || f(mdl_data()))
}

#[tokio::test]
async fn f14_validity_defaults() {
    let ds = ds();
    // Default 365 days, from now.
    let mso = mso_of(&app_for(&ds, Box::new(mdl_data)), "mdl").await;
    let v = mso.validity_info;
    assert_eq!(v.signed, now());
    assert_eq!(v.valid_from, now());
    // The DS certificate is valid until now + 365 days, so 365 days is exactly the limit.
    assert_eq!(v.valid_until, now() + Duration::days(365));

    // A configured shorter default.
    let signer = mdoc_signer(&ds);
    let short = app_with(
        |b| b.mdoc_signer(signer).mdoc_validity(Duration::days(30)),
        Box::new(mdl_data),
    );
    let v = mso_of(&short, "mdl").await.validity_info;
    assert_eq!(v.valid_until, now() + Duration::days(30));

    // A longer default is clipped to the certificate's notAfter.
    let signer = mdoc_signer(&ds);
    let long = app_with(
        |b| b.mdoc_signer(signer).mdoc_validity(Duration::days(900)),
        Box::new(mdl_data),
    );
    let v = mso_of(&long, "mdl").await.validity_info;
    assert_eq!(v.valid_until, ds.chain.not_after());
}

#[tokio::test]
async fn f14_explicit_validity() {
    let ds = ds();
    let until = now() + Duration::days(10);
    let from = now() + Duration::days(1);
    let app = app_for(&ds, with(move |d| d.expires_at(until).not_before(from)));
    let v = mso_of(&app, "mdl").await.validity_info;
    assert_eq!(
        (v.signed, v.valid_from, v.valid_until),
        (now(), from, until)
    );

    // `not_before` in the past is raised to now (validFrom >= signed).
    let past = now() - Duration::days(5);
    let app2 = app_for(&ds, with(move |d| d.not_before(past)));
    let v = mso_of(&app2, "mdl").await.validity_info;
    assert_eq!(v.valid_from, now());
}

#[tokio::test]
async fn f14_explicit_expiry_beyond_the_certificate_is_a_500() {
    let ds = ds();
    let beyond = ds.chain.not_after() + Duration::seconds(1);
    let app = app_for(&ds, with(move |d| d.expires_at(beyond)));
    assert_500(send(&app, "mdl", &[&holder()]).await).await;
    // Exactly notAfter is allowed.
    let limit = ds.chain.not_after();
    let app = app_for(&ds, with(move |d| d.expires_at(limit)));
    assert_eq!(
        send(&app, "mdl", &[&holder()]).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn f14_unordered_validity_is_a_500() {
    let ds = ds();
    // validUntil <= validFrom.
    let until = now() + Duration::days(1);
    let from = now() + Duration::days(2);
    let app = app_for(&ds, with(move |d| d.expires_at(until).not_before(from)));
    assert_500(send(&app, "mdl", &[&holder()]).await).await;
}

#[tokio::test]
async fn f14_certificate_not_valid_now_is_a_500() {
    let expired = ds_with(&DsOptions {
        validity: Some((now() - Duration::days(100), now() - Duration::days(50))),
        ..DsOptions::default()
    });
    let app = app_for(&expired, Box::new(mdl_data));
    assert_500(send(&app, "mdl", &[&holder()]).await).await;

    let future = ds_with(&DsOptions {
        validity: Some((now() + Duration::days(1), now() + Duration::days(50))),
        ..DsOptions::default()
    });
    let app = app_for(&future, Box::new(mdl_data));
    assert_500(send(&app, "mdl", &[&holder()]).await).await;
}

#[tokio::test]
async fn data_that_does_not_fit_the_format_is_a_500() {
    let ds = ds();
    let cases: Vec<(&str, MakeData)> = vec![
        (
            "claims",
            Box::new(|| {
                CredentialData::new(json!({ "a": 1 }).as_object().unwrap().clone())
                    .mdoc_namespace(NS, [("a".to_owned(), Value::from(1))])
            }),
        ),
        ("no elements", Box::new(CredentialData::mdoc)),
        (
            "empty namespace",
            Box::new(|| CredentialData::mdoc().mdoc_namespace(NS, [])),
        ),
        ("disclosable", with(|d| d.disclosable("/a"))),
        ("subject", with(|d| d.subject("x"))),
        ("status", with(|d| d.status(serde_json::Map::new()))),
        (
            "empty identifier",
            Box::new(|| {
                CredentialData::mdoc().mdoc_namespace(NS, [(String::new(), Value::from(1))])
            }),
        ),
        (
            "duplicate element",
            Box::new(|| {
                mdl_data().mdoc_namespace(NS, [("family_name".to_owned(), Value::from("x"))])
            }),
        ),
    ];
    for (name, data) in cases {
        let app = app_for(&ds, data);
        let res = send(&app, "mdl", &[&holder()]).await;
        assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR, "{name}");
    }

    // mdoc elements for a dc+sd-jwt configuration.
    let app = app_for(&ds, Box::new(mdl_data));
    assert_500(send(&app, "pid", &[&holder()]).await).await;
}

#[tokio::test]
async fn a_signer_without_a_chain_is_a_500() {
    let key = SigningKey::generate_es256().unwrap();
    let app = app_with(
        |b| b.mdoc_signer(Arc::new(KeySigner::new(key))),
        Box::new(mdl_data),
    );
    assert_500(send(&app, "mdl", &[&holder()]).await).await;
}

struct FailingSigning(CertificateChain);

impl MdocSigning for FailingSigning {
    fn certificate_chain(&self) -> &CertificateChain {
        &self.0
    }

    fn sign<'a>(&'a self, _: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        Box::pin(async { Err(SignerError::new("hsm down")) })
    }
}

struct FailingSigner(CertificateChain);

impl MdocSigner for FailingSigner {
    fn begin<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn MdocSigning>, SignerError>> {
        Box::pin(async { Ok(Box::new(FailingSigning(self.0.clone())) as Box<dyn MdocSigning>) })
    }
}

/// Signs with another key than the leaf's: `attach_signature` rejects it.
struct WrongKey(CertificateChain, SigningKey);

impl MdocSigning for WrongKey {
    fn certificate_chain(&self) -> &CertificateChain {
        &self.0
    }

    fn sign<'a>(&'a self, m: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        Box::pin(async move { self.1.sign_message(m).map_err(SignerError::new) })
    }
}

struct WrongKeySigner(CertificateChain);

impl MdocSigner for WrongKeySigner {
    fn begin<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn MdocSigning>, SignerError>> {
        Box::pin(async {
            Ok(Box::new(WrongKey(
                self.0.clone(),
                SigningKey::generate_es256().unwrap(),
            )) as Box<dyn MdocSigning>)
        })
    }
}

#[tokio::test]
async fn signing_failures_are_a_500() {
    let ds = ds();
    let chain = ds.chain.clone();
    let app = app_with(
        |b| b.mdoc_signer(Arc::new(FailingSigner(chain))),
        Box::new(mdl_data),
    );
    assert_500(send(&app, "mdl", &[&holder()]).await).await;

    let chain = ds.chain.clone();
    let app = app_with(
        |b| b.mdoc_signer(Arc::new(WrongKeySigner(chain))),
        Box::new(mdl_data),
    );
    assert_500(send(&app, "mdl", &[&holder()]).await).await;
}

#[tokio::test]
async fn batch_binds_each_credential_to_its_own_key() {
    let ds = ds();
    let app = app_for(&ds, Box::new(mdl_data));
    let (a, b) = (holder(), holder());
    let credentials = issued(send(&app, "mdl", &[&a, &b]).await).await;
    assert_eq!(credentials.len(), 2);
    let keys: Vec<_> = credentials
        .iter()
        .map(|c| c.verify(DOCTYPE).unwrap().device_key)
        .collect();
    assert_eq!(
        keys[0],
        CoseKey::from_verifying_key(&a.verifying_key()).unwrap()
    );
    assert_eq!(
        keys[1],
        CoseKey::from_verifying_key(&b.verifying_key()).unwrap()
    );
    assert_ne!(keys[0], keys[1]);
}

#[test]
fn f16_build_errors() {
    let ds = ds();
    let build = |metadata: &CredentialIssuerMetadata, signer: Option<Arc<KeySigner>>| {
        let mut b = CredentialEndpoint::builder(
            metadata,
            nonces(),
            sd_jwt_signer(),
            Arc::new(Data(Box::new(mdl_data))),
        );
        if let Some(signer) = signer {
            b = b.mdoc_signer(signer);
        }
        b.build().err()
    };
    let one = |c: CredentialConfiguration| {
        CredentialIssuerMetadata::builder(ISSUER)
            .credential_configuration("mdl", c)
            .build()
            .unwrap()
    };

    // No signer.
    let good = one(CredentialConfiguration::mso_mdoc(DOCTYPE).key_binding(["ES256"]));
    assert!(matches!(
        build(&good, None),
        Some(CredentialEndpointError::MdocSignerMissing(id)) if id == "mdl"
    ));
    assert!(build(&good, Some(mdoc_signer(&ds))).is_none());

    // No key binding.
    let plain = one(CredentialConfiguration::mso_mdoc(DOCTYPE));
    assert!(matches!(
        build(&plain, Some(mdoc_signer(&ds))),
        Some(CredentialEndpointError::MdocKeyBindingRequired(id)) if id == "mdl"
    ));

    // credential_signing_alg_values_supported without -7 and -9.
    let alg = |ids: &[i64]| {
        one(CredentialConfiguration::mso_mdoc(DOCTYPE)
            .credential_signing_algs(ids.iter().map(|i| CredentialSigningAlg::cose(*i)))
            .key_binding(["ES256"]))
    };
    assert!(matches!(
        build(&alg(&[-35]), Some(mdoc_signer(&ds))),
        Some(CredentialEndpointError::SigningAlgorithmNotSupported(id)) if id == "mdl"
    ));
    assert!(build(&alg(&[-9]), Some(mdoc_signer(&ds))).is_none());
    assert!(build(&alg(&[-35, -7]), Some(mdoc_signer(&ds))).is_none());

    // A proof algorithm other than ES256.
    let rs = one(CredentialConfiguration::mso_mdoc(DOCTYPE).key_binding(["ES256", "RS256"]));
    assert!(matches!(
        build(&rs, Some(mdoc_signer(&ds))),
        Some(CredentialEndpointError::MdocProofAlgorithmNotSupported(id)) if id == "mdl"
    ));

    // A signer without mso_mdoc configurations is not an error, and neither is a missing one.
    let sd = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration("pid", CredentialConfiguration::sd_jwt_vc("https://x/pid"))
        .build()
        .unwrap();
    assert!(build(&sd, None).is_none());
    assert!(build(&sd, Some(mdoc_signer(&ds))).is_none());

    // The default validity must be positive.
    let err = CredentialEndpoint::builder(
        &good,
        nonces(),
        sd_jwt_signer(),
        Arc::new(Data(Box::new(mdl_data))),
    )
    .mdoc_signer(mdoc_signer(&ds))
    .mdoc_validity(Duration::ZERO)
    .build()
    .err();
    assert!(matches!(
        err,
        Some(CredentialEndpointError::InvalidMdocValidity)
    ));
}

#[test]
fn credential_data_debug_hides_the_values() {
    let data = CredentialData::mdoc().mdoc_namespace(
        NS,
        [("family_name".to_owned(), Value::from("SECRET-VALUE"))],
    );
    let debug = format!("{data:?}");
    assert!(debug.contains("family_name"));
    assert!(!debug.contains("SECRET"));
}

#[tokio::test]
async fn key_signer_signs_with_the_leaf_key_only() {
    // The chain's leaf is the signing key: issuerAuth verifies, and a different key in the chain
    // makes the signature unverifiable, so issuance fails.
    let ds = ds();
    let other = ds_with(&DsOptions::default());
    let signer = Arc::new(KeySigner::new(ds.key.clone()).with_x5c(other.chain.clone()));
    let app = app_with(|b| b.mdoc_signer(signer), Box::new(mdl_data));
    assert_500(send(&app, "mdl", &[&holder()]).await).await;
}

#[cfg(feature = "status-list")]
#[tokio::test]
async fn f15_status_reference_is_in_the_mso() {
    use komainu_vci::status_list::{
        KeySigner as ListSigner, MemoryStore, StatusListConfig, StatusListManager,
    };
    let ds = ds();
    let manager = StatusListManager::builder(
        StatusListConfig::new(url::Url::parse(ISSUER).unwrap()),
        Arc::new(MemoryStore::new()),
        Arc::new(ListSigner::new(SigningKey::generate_es256().unwrap())),
    )
    .build()
    .unwrap();
    let signer = mdoc_signer(&ds);
    let app = app_with(
        |b| b.mdoc_signer(signer).status_list(manager),
        Box::new(mdl_data),
    );
    let credentials = issued(send(&app, "mdl", &[&holder(), &holder()]).await).await;
    let status: Vec<_> = credentials
        .iter()
        .map(|c| c.verify(DOCTYPE).unwrap().status.unwrap())
        .collect();
    let idx = |v: &Value| {
        let list = v.get(&Value::from("status_list")).unwrap();
        let uri = list
            .get(&Value::from("uri"))
            .unwrap()
            .as_text()
            .unwrap()
            .to_owned();
        assert!(uri.starts_with(ISSUER));
        list.get(&Value::from("idx"))
            .unwrap()
            .as_integer()
            .unwrap()
            .get()
    };
    assert_ne!(idx(&status[0]), idx(&status[1]));
}

#[tokio::test]
async fn data_with_status_is_a_500_without_a_status_list() {
    // `CredentialData::status` is JSON and never valid for an mdoc.
    let ds = ds();
    let app = app_for(&ds, with(|d| d.status(serde_json::Map::new())));
    assert_500(send(&app, "mdl", &[&holder()]).await).await;
}

/// A signer whose `begin` fails.
#[cfg(feature = "status-list")]
struct NoKey;

#[cfg(feature = "status-list")]
impl MdocSigner for NoKey {
    fn begin<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn MdocSigning>, SignerError>> {
        Box::pin(async { Err(SignerError::new("no active key")) })
    }
}

#[cfg(feature = "status-list")]
mod allocation {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use komainu_vci::status_list::{
        Allocation, Entry, EntryContext, EntryQuery, KeySigner as ListSigner, ListId, ListInfo,
        MemoryStore, NewList, SetOutcome, Snapshot, Status, StatusListConfig, StatusListManager,
        StatusListStore, StoreError,
    };

    use super::*;

    /// Counts the calls of `try_allocate`.
    struct Counting(MemoryStore, Arc<AtomicUsize>);

    impl StatusListStore for Counting {
        fn create_list<'a>(&'a self, l: &'a NewList) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.create_list(l)
        }
        fn lists(&self) -> BoxFuture<'_, Result<Vec<ListInfo>, StoreError>> {
            self.0.lists()
        }
        fn close_list<'a>(&'a self, id: &'a ListId) -> BoxFuture<'a, Result<(), StoreError>> {
            self.0.close_list(id)
        }
        fn try_allocate<'a>(
            &'a self,
            id: &'a ListId,
            idx: u32,
            c: &'a EntryContext,
        ) -> BoxFuture<'a, Result<Allocation, StoreError>> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.try_allocate(id, idx, c)
        }
        fn set_status<'a>(
            &'a self,
            id: &'a ListId,
            idx: u32,
            s: Status,
        ) -> BoxFuture<'a, Result<SetOutcome, StoreError>> {
            self.0.set_status(id, idx, s)
        }
        fn entry<'a>(
            &'a self,
            id: &'a ListId,
            idx: u32,
        ) -> BoxFuture<'a, Result<Option<Entry>, StoreError>> {
            self.0.entry(id, idx)
        }
        fn find<'a>(
            &'a self,
            q: &'a EntryQuery,
            limit: u32,
        ) -> BoxFuture<'a, Result<Vec<Entry>, StoreError>> {
            self.0.find(q, limit)
        }
        fn snapshot<'a>(
            &'a self,
            id: &'a ListId,
        ) -> BoxFuture<'a, Result<Option<Snapshot>, StoreError>> {
            self.0.snapshot(id)
        }
    }

    #[tokio::test]
    async fn failures_before_the_status_allocation_use_no_index() {
        let ds = ds();
        let expired = ds_with(&DsOptions {
            validity: Some((now() - Duration::days(100), now() - Duration::days(50))),
            ..DsOptions::default()
        });
        let beyond = ds.chain.not_after() + Duration::seconds(1);
        let cases: Vec<(&str, Arc<dyn MdocSigner>, MakeData)> = vec![
            ("expired", mdoc_signer(&expired), Box::new(mdl_data)),
            (
                "beyond",
                mdoc_signer(&ds),
                with(move |d| d.expires_at(beyond)),
            ),
            (
                "unordered",
                mdoc_signer(&ds),
                with(|d| {
                    d.expires_at(now() + Duration::days(1))
                        .not_before(now() + Duration::days(2))
                }),
            ),
            ("begin fails", Arc::new(NoKey), Box::new(mdl_data)),
        ];
        for (name, signer, data) in cases {
            let calls = Arc::new(AtomicUsize::new(0));
            let manager = StatusListManager::builder(
                StatusListConfig::new(url::Url::parse(ISSUER).unwrap()),
                Arc::new(Counting(MemoryStore::new(), calls.clone())),
                Arc::new(ListSigner::new(SigningKey::generate_es256().unwrap())),
            )
            .build()
            .unwrap();
            let app = app_with(|b| b.mdoc_signer(signer).status_list(manager), data);
            let res = send(&app, "mdl", &[&holder()]).await;
            assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR, "{name}");
            assert_eq!(calls.load(Ordering::SeqCst), 0, "{name}");
        }
    }
}

/// `mso_mdoc` through the 202 and the Deferred Credential Endpoint, with a Notification.
mod deferred {
    use std::sync::Mutex;

    use komainu_vci::{
        InMemoryIssuanceStore, Notification, NotificationError, NotificationHandler, Pending,
    };

    use super::*;

    /// Answers `Pending` once, then `Ready` with the mDL data.
    struct Later(Mutex<bool>);

    impl CredentialDataSource for Later {
        fn credential_data<'a>(
            &'a self,
            _request: &'a CredentialDataRequest<'a>,
        ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
            Box::pin(async move {
                let mut pending = self.0.lock().unwrap();
                if *pending {
                    *pending = false;
                    return Ok(Pending::new(std::time::Duration::from_secs(5)).into());
                }
                Ok(mdl_data().into())
            })
        }
    }

    #[derive(Default)]
    struct Handler(Mutex<Vec<Notification>>);

    impl NotificationHandler for Handler {
        fn notify<'a>(
            &'a self,
            notification: &'a Notification,
        ) -> BoxFuture<'a, Result<(), NotificationError>> {
            Box::pin(async move {
                self.0.lock().unwrap().push(notification.clone());
                Ok(())
            })
        }
    }

    async fn post(app: &Router, uri: &str, body: &Json) -> Response<Body> {
        let request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, "Bearer scope")
            .body(Body::from(serde_json::to_vec(body).unwrap()))
            .unwrap();
        app.clone().oneshot(request).await.unwrap()
    }

    #[tokio::test]
    async fn deferred_mdoc_is_bound_to_the_stored_key_and_notified() {
        let ds = ds();
        let metadata = CredentialIssuerMetadata::builder(ISSUER)
            .credential_configuration(
                "mdl",
                CredentialConfiguration::mso_mdoc(DOCTYPE)
                    .scope("mdl")
                    .key_binding(["ES256"]),
            )
            .batch_size(2)
            .deferred_credential_endpoint()
            .notification_endpoint()
            .build()
            .unwrap();
        let handler = Arc::new(Handler::default());
        #[cfg_attr(not(feature = "status-list"), allow(unused_mut))]
        let mut builder = CredentialEndpoint::builder(
            &metadata,
            nonces(),
            sd_jwt_signer(),
            Arc::new(Later(Mutex::new(true))),
        )
        .mdoc_signer(mdoc_signer(&ds))
        .clock(Arc::new(FixedClock))
        .issuance_store(Arc::new(InMemoryIssuanceStore::new()))
        .notification_handler(handler.clone());
        #[cfg(feature = "status-list")]
        {
            use komainu_vci::status_list::{
                KeySigner as ListSigner, MemoryStore, StatusListConfig, StatusListManager,
            };
            builder = builder.status_list(
                StatusListManager::builder(
                    StatusListConfig::new(url::Url::parse(ISSUER).unwrap()),
                    Arc::new(MemoryStore::new()),
                    Arc::new(ListSigner::new(SigningKey::generate_es256().unwrap())),
                )
                .build()
                .unwrap(),
            );
        }
        let app = router(&builder.build().unwrap());

        let holders = [holder(), holder()];
        let res = send(&app, "mdl", &[&holders[0], &holders[1]]).await;
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let pending: Json = serde_json::from_slice(&bytes).unwrap();

        let res = post(
            &app,
            "/deferred_credential",
            &json!({ "transaction_id": pending["transaction_id"] }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body: Json = serde_json::from_slice(&bytes).unwrap();
        let credentials: Vec<IssuerSigned> = body["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                IssuerSigned::from_slice(&B64.decode(c["credential"].as_str().unwrap()).unwrap())
                    .unwrap()
            })
            .collect();
        assert_eq!(credentials.len(), 2);
        let msos: Vec<_> = credentials
            .iter()
            .map(|c| c.verify(DOCTYPE).unwrap())
            .collect();
        for (mso, holder) in msos.iter().zip(&holders) {
            assert_eq!(
                mso.device_key,
                CoseKey::from_verifying_key(&holder.verifying_key()).unwrap()
            );
            assert!(mso.device_key.kid().is_none());
        }

        let notification = json!({
            "notification_id": body["notification_id"], "event": "credential_accepted",
        });
        let res = post(&app, "/notification", &notification).await;
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        let seen = handler.0.lock().unwrap();
        let statuses = &seen[0].issued.statuses;
        assert_eq!(statuses.len(), 2);
        for (mso, status) in msos.iter().zip(statuses) {
            #[cfg(feature = "status-list")]
            {
                // The JSON form of the reference in the MSO.
                let cbor = mso.status.as_ref().unwrap();
                let list = cbor.get(&Value::from("status_list")).unwrap();
                let idx = list
                    .get(&Value::from("idx"))
                    .unwrap()
                    .as_integer()
                    .unwrap()
                    .get();
                let uri = list.get(&Value::from("uri")).unwrap().as_text().unwrap();
                let status = status.as_ref().unwrap();
                assert_eq!(
                    Json::Object(status.clone()),
                    json!({ "status_list": { "idx": idx, "uri": uri } })
                );
            }
            #[cfg(not(feature = "status-list"))]
            {
                assert_eq!(mso.status, None);
                assert_eq!(status, &None);
            }
        }
    }
}

// Issuance time (design batch-issuance-time, F-5 and F-6).

async fn validities(app: &Router, n: usize) -> Vec<komainu_vci::mdoc::ValidityInfo> {
    let holders: Vec<_> = (0..n).map(|_| holder()).collect();
    let refs: Vec<_> = holders.iter().collect();
    issued(send(app, "mdl", &refs).await)
        .await
        .iter()
        .map(|c| c.verify(DOCTYPE).unwrap().validity_info)
        .collect()
}

#[tokio::test]
async fn issuance_time_f5_validity_moves_back_by_the_same_amount() {
    let ds = ds();
    let times = [
        IssuanceTime::Randomized {
            window: Duration::hours(12),
        },
        IssuanceTime::Rounded {
            unit: Duration::hours(1),
        },
    ];
    for time in times {
        // Explicit times, and the default validity.
        let from = now() + Duration::days(1);
        let until = now() + Duration::days(10);
        let signer = mdoc_signer(&ds);
        let explicit = app_timed(
            time,
            |b| b.mdoc_signer(signer),
            with(move |d| d.expires_at(until).not_before(from)),
        );
        let mut offsets = Vec::new();
        for v in validities(&explicit, 2).await {
            let d = now() - v.signed;
            offsets.push(d);
            assert!(d >= Duration::ZERO && d <= Duration::hours(12));
            assert_eq!(v.valid_from, from - d);
            assert_eq!(v.valid_until, until - d);
            assert!(v.signed <= v.valid_from && v.valid_from < v.valid_until);
        }
        if matches!(time, IssuanceTime::Rounded { .. }) {
            assert_eq!(offsets[0], offsets[1]);
        }

        let signer = mdoc_signer(&ds);
        let default = app_timed(time, |b| b.mdoc_signer(signer), Box::new(mdl_data));
        for v in validities(&default, 2).await {
            let d = now() - v.signed;
            assert_eq!(v.valid_from, now() - d);
            assert_eq!(
                v.valid_until,
                (v.valid_from + Duration::days(365)).min(ds.chain.not_after())
            );
        }
    }
}

#[tokio::test]
async fn issuance_time_f1_default_mdoc_times_differ_within_a_day() {
    let ds = ds();
    let signer = mdoc_signer(&ds);
    let app = app_timed(
        IssuanceTime::default(),
        |b| b.mdoc_signer(signer),
        Box::new(mdl_data),
    );
    let mut signed = Vec::new();
    for _ in 0..5 {
        signed.extend(validities(&app, 2).await.iter().map(|v| v.signed));
    }
    // The default DS certificate is valid from now - 1 day, which is the bound.
    assert!(
        signed
            .iter()
            .all(|s| *s >= now() - Duration::days(1) && *s <= now())
    );
    assert!(signed.iter().any(|s| *s != signed[0]));
}

#[tokio::test]
async fn issuance_time_f6_signed_is_not_before_the_certificate() {
    let ds = ds_with(&DsOptions {
        validity: Some((now() - Duration::hours(1), now() + Duration::days(365))),
        ..DsOptions::default()
    });
    let signer = mdoc_signer(&ds);
    let app = app_timed(
        IssuanceTime::Randomized {
            window: Duration::days(1),
        },
        |b| b.mdoc_signer(signer),
        Box::new(mdl_data),
    );
    let mut signed = Vec::new();
    for _ in 0..5 {
        signed.extend(validities(&app, 2).await.iter().map(|v| v.signed));
    }
    assert!(
        signed
            .iter()
            .all(|s| *s >= ds.chain.not_before() && *s <= now())
    );
    assert!(signed.contains(&ds.chain.not_before()));
}
