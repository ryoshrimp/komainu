#![cfg(feature = "credential-endpoint")]
//! Encryption of the Credential Request and Response (design vci-encryption.md).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, Response, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use http_body_util::BodyExt;
use komainu_jose::jwe::{
    self, CompressionAlgorithm, ContentEncryptionAlgorithm as Enc, DecryptOptions, DecryptionKey,
    EncryptOptions, KeyManagementAlgorithm as Alg,
};
use komainu_jose::jws::{self, SignOptions};
use komainu_jose::{Kid, RsaKeySize, Secret, SigningKey};
use komainu_resource_server::{BearerConfig, BearerToken, TokenVerifier, VerifyError};
use komainu_vci::{
    BearerLayer, BoxFuture, Clock, CredentialConfiguration, CredentialData, CredentialDataError,
    CredentialDataRequest, CredentialDataSource, CredentialEndpoint, CredentialIssuance,
    CredentialIssuerMetadata, CredentialIssuerMetadataBuilder, DecryptionKeyError,
    DecryptionKeySource, InMemoryIssuanceStore, KeySigner, MetadataError, NonceIssuer, NonceKey,
    Notification, NotificationError, NotificationHandler, Pending, RequestEncryption,
    ResponseEncryption, StaticDecryptionKeys, VerifiedToken,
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
                    BTreeSet::from(["pid".to_owned()]),
                    vec![format!("{ISSUER}/credential")],
                    at(NOW + 100_000),
                )
                .with_subject("user-1")
            }))
        })
    }
}

/// Issues at once, or answers `Pending` when `pending` is set.
struct Data {
    pending: AtomicBool,
}

impl CredentialDataSource for Data {
    fn credential_data<'a>(
        &'a self,
        _request: &'a CredentialDataRequest<'a>,
    ) -> BoxFuture<'a, Result<CredentialIssuance, CredentialDataError>> {
        Box::pin(async move {
            if self.pending.load(Ordering::SeqCst) {
                return Ok(Pending::new(Duration::from_secs(5)).into());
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

fn kid(s: &str) -> Kid {
    Kid::try_new(s.to_owned()).unwrap()
}

fn rsa_key() -> DecryptionKey {
    let der = SigningKey::generate_rsa(RsaKeySize::Bits2048)
        .unwrap()
        .to_pkcs8_der()
        .unwrap();
    DecryptionKey::from_pkcs8_der(&der, Alg::RsaOaep256).unwrap()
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

struct Ignore;

impl NotificationHandler for Ignore {
    fn notify<'a>(
        &'a self,
        _notification: &'a Notification,
    ) -> BoxFuture<'a, Result<(), NotificationError>> {
        Box::pin(async { Ok(()) })
    }
}

struct Harness {
    app: Router,
    data: Arc<Data>,
}

fn harness_for(meta: &CredentialIssuerMetadata) -> Harness {
    let data = Arc::new(Data {
        pending: AtomicBool::new(false),
    });
    let endpoint = CredentialEndpoint::builder(
        meta,
        nonces(),
        Arc::new(KeySigner::new(
            SigningKey::from_pkcs8_pem(&Secret::new(KEY.to_owned())).unwrap(),
        )),
        data.clone(),
    )
    .clock(Arc::new(FixedClock));
    let endpoint = if meta.deferred_credential_endpoint().is_some() {
        endpoint.issuance_store(Arc::new(InMemoryIssuanceStore::default()))
    } else {
        endpoint
    };
    let endpoint = if meta.notification_endpoint().is_some() {
        endpoint
            .issuance_store(Arc::new(InMemoryIssuanceStore::default()))
            .notification_handler(Arc::new(Ignore))
    } else {
        endpoint
    };
    let endpoint = endpoint.build().unwrap();
    let bearer = BearerLayer::new(
        BearerConfig::new(format!("{ISSUER}/credential")).unwrap(),
        Arc::new(Tokens),
    );
    Harness {
        app: endpoint.router(bearer),
        data,
    }
}

fn harness(server: &DecryptionKey) -> (Harness, CredentialIssuerMetadata) {
    let meta = base(vec![server.clone()])
        .credential_response_encryption(ResponseEncryption::new())
        .build()
        .unwrap();
    (harness_for(&meta), meta)
}

fn proof() -> String {
    let claims = json!({ "aud": ISSUER, "iat": NOW, "iss": "wallet", "nonce": nonces().issue(at(NOW)).unwrap() });
    let options = SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk();
    jws::sign(
        &serde_json::to_vec(&claims).unwrap(),
        &SigningKey::generate_es256().unwrap(),
        &options,
    )
    .unwrap()
}

fn credential_request(extra: Value) -> Value {
    let mut v = json!({
        "credential_configuration_id": "pid",
        "proofs": { "jwt": [proof()] },
    });
    for (k, val) in extra.as_object().unwrap() {
        v[k] = val.clone();
    }
    v
}

fn wallet_key(alg: Alg) -> DecryptionKey {
    match alg {
        Alg::RsaOaep256 => rsa_key(),
        alg => DecryptionKey::generate_p256(alg).unwrap(),
    }
    .with_kid(kid("wallet-1"))
}

fn response_encryption(wallet: &DecryptionKey, enc: &str) -> Value {
    json!({ "jwk": wallet.public_jwk(), "enc": enc })
}

fn seal(server: &DecryptionKey, body: &Value) -> Vec<u8> {
    jwe::encrypt(
        &serde_json::to_vec(body).unwrap(),
        &server.encryption_key(),
        Enc::A256Gcm,
        &EncryptOptions::default(),
    )
    .unwrap()
    .into_bytes()
}

async fn post(h: &Harness, uri: &str, content_type: &str, body: Vec<u8>) -> Response<Body> {
    let request = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::AUTHORIZATION, "Bearer scope")
        .body(Body::from(body))
        .unwrap();
    h.app.clone().oneshot(request).await.unwrap()
}

async fn encrypted(h: &Harness, uri: &str, server: &DecryptionKey, body: &Value) -> Response<Body> {
    post(h, uri, "application/jwt", seal(server, body)).await
}

async fn plain(h: &Harness, uri: &str, body: &Value) -> Response<Body> {
    post(
        h,
        uri,
        "application/json",
        serde_json::to_vec(body).unwrap(),
    )
    .await
}

async fn bytes(res: Response<Body>) -> Vec<u8> {
    res.into_body().collect().await.unwrap().to_bytes().to_vec()
}

async fn json_body(res: Response<Body>) -> Value {
    serde_json::from_slice(&bytes(res).await).unwrap()
}

/// Decrypts the `application/jwt` answer with the wallet key.
async fn open(res: Response<Body>, status: StatusCode, wallet: &DecryptionKey) -> Value {
    assert_eq!(res.status(), status);
    assert_eq!(res.headers()[header::CONTENT_TYPE], "application/jwt");
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    let text = String::from_utf8(bytes(res).await).unwrap();
    let decrypted = jwe::decrypt(&text, wallet, &Enc::ALL).unwrap();
    serde_json::from_slice(&decrypted.plaintext).unwrap()
}

async fn assert_error(res: Response<Body>, error: &str) {
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(res).await["error"], error);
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
async fn document_has_the_public_jwk_and_the_settings() {
    let key = server_key();
    let (_, meta) = harness(&key);
    let doc = meta.document().await.unwrap();
    let request = &doc["credential_request_encryption"];
    let jwk = &request["jwks"]["keys"][0];
    assert_eq!(jwk["use"], "enc");
    assert_eq!(jwk["alg"], "ECDH-ES");
    assert_eq!(jwk["kid"], "srv-1");
    assert!(jwk.get("d").is_none());
    assert_eq!(
        request["enc_values_supported"],
        json!(["A128GCM", "A256GCM"])
    );
    assert_eq!(request["encryption_required"], false);
    let response = &doc["credential_response_encryption"];
    assert_eq!(
        response["alg_values_supported"],
        json!([
            "ECDH-ES",
            "ECDH-ES+A128KW",
            "ECDH-ES+A256KW",
            "RSA-OAEP-256"
        ])
    );
    assert_eq!(response["encryption_required"], false);
    // `credential_request_encryption` comes before the configurations.
    let text = serde_json::to_string(&meta).unwrap();
    assert!(text.find("credential_request_encryption") < text.find("credential_configurations"));
    // `Serialize` has no keys.
    assert!(
        serde_json::to_value(&meta).unwrap()["credential_request_encryption"]
            .get("jwks")
            .is_none()
    );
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

struct Failing;

impl DecryptionKeySource for Failing {
    fn keys(&self) -> BoxFuture<'_, Result<Vec<DecryptionKey>, DecryptionKeyError>> {
        Box::pin(async { Err(DecryptionKeyError::Unavailable("down".into())) })
    }
}

#[tokio::test]
async fn a_failing_key_source_is_a_500() {
    let meta = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://x.example"),
        )
        .credential_request_encryption(RequestEncryption::new(Arc::new(Failing)))
        .build()
        .unwrap();
    assert!(meta.document().await.is_err());
    let res = meta
        .router::<()>()
        .oneshot(
            Request::builder()
                .uri("/.well-known/openid-credential-issuer")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn a_failing_key_source_is_a_500_at_the_credential_endpoint() {
    let meta = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid")
                .scope("pid")
                .key_binding(["ES256"]),
        )
        .credential_request_encryption(RequestEncryption::new(Arc::new(Failing)))
        .build()
        .unwrap();
    let h = harness_for(&meta);
    let jwe = seal(&server_key(), &credential_request(json!({})));
    let res = post(&h, "/credential", "application/jwt", jwe).await;
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    // A plaintext request is not affected by the failure of the key source.
    let res = plain(&h, "/credential", &credential_request(json!({}))).await;
    assert_eq!(res.status(), StatusCode::OK);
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

#[tokio::test]
async fn an_encrypted_request_issues_the_credential() {
    let server = server_key();
    let (h, _) = harness(&server);
    let plain_res = plain(&h, "/credential", &credential_request(json!({}))).await;
    assert_eq!(plain_res.status(), StatusCode::OK);
    assert_eq!(
        plain_res.headers()[header::CONTENT_TYPE],
        "application/json;charset=UTF-8"
    );
    let res = encrypted(&h, "/credential", &server, &credential_request(json!({}))).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()[header::CONTENT_TYPE],
        "application/json;charset=UTF-8"
    );
    assert!(json_body(res).await["credentials"][0]["credential"].is_string());
}

#[tokio::test]
async fn the_response_is_encrypted_for_every_alg_and_enc() {
    let server = server_key();
    let (h, _) = harness(&server);
    for alg in Alg::ALL {
        let wallet = wallet_key(alg);
        for enc in ["A128GCM", "A256GCM"] {
            let body = credential_request(json!({
                "credential_response_encryption": response_encryption(&wallet, enc),
            }));
            let res = encrypted(&h, "/credential", &server, &body).await;
            let out = open(res, StatusCode::OK, &wallet).await;
            assert!(
                out["credentials"][0]["credential"].is_string(),
                "{alg} {enc}"
            );
        }
    }
}

#[tokio::test]
async fn a_202_is_encrypted_and_a_deferred_request_without_a_key_is_plaintext() {
    let server = server_key();
    let (h, _) = harness(&server);
    h.data.pending.store(true, Ordering::SeqCst);
    let wallet = wallet_key(Alg::EcdhEs);
    let body = credential_request(json!({
        "credential_response_encryption": response_encryption(&wallet, "A128GCM"),
    }));
    let res = encrypted(&h, "/credential", &server, &body).await;
    let out = open(res, StatusCode::ACCEPTED, &wallet).await;
    let id = out["transaction_id"].as_str().unwrap().to_owned();
    assert_eq!(out["interval"], 5);

    // The deferred request does not inherit the first request's key: plaintext without one.
    h.data.pending.store(false, Ordering::SeqCst);
    let res = encrypted(
        &h,
        "/deferred_credential",
        &server,
        &json!({ "transaction_id": id }),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()[header::CONTENT_TYPE],
        "application/json;charset=UTF-8"
    );
    assert!(json_body(res).await["credentials"][0]["credential"].is_string());
}

#[tokio::test]
async fn a_deferred_response_is_encrypted_to_the_key_of_its_own_request() {
    let server = server_key();
    let (h, _) = harness(&server);
    h.data.pending.store(true, Ordering::SeqCst);
    let key_a = wallet_key(Alg::EcdhEs);
    let body = credential_request(json!({
        "credential_response_encryption": response_encryption(&key_a, "A128GCM"),
    }));
    let res = encrypted(&h, "/credential", &server, &body).await;
    let out = open(res, StatusCode::ACCEPTED, &key_a).await;
    let id = out["transaction_id"].as_str().unwrap().to_owned();

    let key_b = wallet_key(Alg::EcdhEsA256Kw);
    let deferred = json!({
        "transaction_id": id,
        "credential_response_encryption": response_encryption(&key_b, "A256GCM"),
    });
    // Still pending: the 202 is encrypted to key B.
    let res = encrypted(&h, "/deferred_credential", &server, &deferred).await;
    let out = open(res, StatusCode::ACCEPTED, &key_b).await;
    assert_eq!(out["transaction_id"], id.as_str());

    h.data.pending.store(false, Ordering::SeqCst);
    let res = encrypted(&h, "/deferred_credential", &server, &deferred).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CONTENT_TYPE], "application/jwt");
    let text = String::from_utf8(bytes(res).await).unwrap();
    assert!(jwe::decrypt(&text, &key_a, &Enc::ALL).is_err());
    let decrypted = jwe::decrypt(&text, &key_b, &Enc::ALL).unwrap();
    let out: Value = serde_json::from_slice(&decrypted.plaintext).unwrap();
    assert!(out["credentials"][0]["credential"].is_string());
}

#[tokio::test]
async fn a_rsa_server_key_works() {
    let server = rsa_key().with_kid(kid("rsa-1"));
    let (h, _) = harness(&server);
    let res = encrypted(&h, "/credential", &server, &credential_request(json!({}))).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_response_encryption_rules() {
    let server = server_key();
    let (h, _) = harness(&server);
    let wallet = wallet_key(Alg::EcdhEs);
    let good = response_encryption(&wallet, "A128GCM");

    // Plain request with credential_response_encryption.
    let body = credential_request(json!({ "credential_response_encryption": good }));
    assert_error(
        plain(&h, "/credential", &body).await,
        "invalid_encryption_parameters",
    )
    .await;

    let mut no_alg = good.clone();
    no_alg["jwk"].as_object_mut().unwrap().remove("alg");
    let mut zip = good.clone();
    zip["zip"] = json!("DEF");
    let mut other_enc = good.clone();
    other_enc["enc"] = json!("A192GCM");
    for bad in [
        no_alg,
        zip,
        other_enc,
        json!("x"),
        json!({ "enc": "A128GCM" }),
    ] {
        let body = credential_request(json!({ "credential_response_encryption": bad }));
        assert_error(
            encrypted(&h, "/credential", &server, &body).await,
            "invalid_encryption_parameters",
        )
        .await;
    }
    // Unknown members are ignored.
    let mut extra = good.clone();
    extra["x"] = json!(1);
    let body = credential_request(json!({ "credential_response_encryption": extra }));
    let res = encrypted(&h, "/credential", &server, &body).await;
    open(res, StatusCode::OK, &wallet).await;
}

#[tokio::test]
async fn alg_and_enc_must_be_in_the_metadata() {
    let server = server_key();
    let meta = base(vec![server.clone()])
        .credential_response_encryption(
            ResponseEncryption::new()
                .alg_values([Alg::EcdhEs])
                .enc_values([Enc::A128Gcm]),
        )
        .build()
        .unwrap();
    let h = harness_for(&meta);
    for (alg, enc) in [(Alg::EcdhEsA128Kw, "A128GCM"), (Alg::EcdhEs, "A256GCM")] {
        let wallet = wallet_key(alg);
        let body = credential_request(json!({
            "credential_response_encryption": response_encryption(&wallet, enc),
        }));
        assert_error(
            encrypted(&h, "/credential", &server, &body).await,
            "invalid_encryption_parameters",
        )
        .await;
    }
}

#[tokio::test]
async fn required_flags() {
    let server = server_key();
    let meta = base(vec![server.clone()]).build().unwrap();
    let h = harness_for(&meta);
    let meta = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid")
                .scope("pid")
                .key_binding(["ES256"]),
        )
        .credential_request_encryption(
            RequestEncryption::new(Arc::new(StaticDecryptionKeys::new(vec![server.clone()])))
                .required(true),
        )
        .credential_response_encryption(ResponseEncryption::new().required(true))
        .build()
        .unwrap();
    let required = harness_for(&meta);
    // Not required: both work.
    assert_eq!(
        plain(&h, "/credential", &credential_request(json!({})))
            .await
            .status(),
        StatusCode::OK
    );
    // Required request encryption: plaintext is refused.
    assert_error(
        plain(&required, "/credential", &credential_request(json!({}))).await,
        "invalid_encryption_parameters",
    )
    .await;
    // Required response encryption: an encrypted request without the member is refused.
    assert_error(
        encrypted(
            &required,
            "/credential",
            &server,
            &credential_request(json!({})),
        )
        .await,
        "invalid_encryption_parameters",
    )
    .await;
    let wallet = wallet_key(Alg::EcdhEs);
    let body = credential_request(json!({
        "credential_response_encryption": response_encryption(&wallet, "A128GCM"),
    }));
    let res = encrypted(&required, "/credential", &server, &body).await;
    open(res, StatusCode::OK, &wallet).await;
}

#[tokio::test]
async fn bad_jwes_are_invalid_encryption_parameters() {
    let server = server_key();
    let (h, _) = harness(&server);
    let body = credential_request(json!({}));
    let good = String::from_utf8(seal(&server, &body)).unwrap();
    let edit = |f: &dyn Fn(&mut serde_json::Map<String, Value>)| {
        let mut parts: Vec<String> = good.split('.').map(str::to_owned).collect();
        let mut header: Value = serde_json::from_slice(&B64.decode(&parts[0]).unwrap()).unwrap();
        f(header.as_object_mut().unwrap());
        parts[0] = B64.encode(serde_json::to_vec(&header).unwrap());
        parts.join(".").into_bytes()
    };
    let other_key = server_key();
    let cases: Vec<Vec<u8>> = vec![
        // No kid.
        edit(&|h| {
            h.remove("kid");
        }),
        // A kid no key has.
        edit(&|h| {
            h.insert("kid".into(), json!("nobody"));
        }),
        // zip, crit.
        edit(&|h| {
            h.insert("zip".into(), json!("DEF"));
        }),
        edit(&|h| {
            h.insert("crit".into(), json!(["x"]));
        }),
        // A key the server does not have.
        seal(&other_key, &body),
        // Not a JWE, not UTF-8.
        b"abc".to_vec(),
        vec![0xff, 0xfe],
    ];
    for case in cases {
        assert_error(
            post(&h, "/credential", "application/jwt", case).await,
            "invalid_encryption_parameters",
        )
        .await;
    }
    // An enc outside enc_values.
    let only_128 = {
        let meta = CredentialIssuerMetadata::builder(ISSUER)
            .credential_configuration(
                "pid",
                CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid")
                    .scope("pid")
                    .key_binding(["ES256"]),
            )
            .credential_request_encryption(
                RequestEncryption::new(Arc::new(StaticDecryptionKeys::new(vec![server.clone()])))
                    .enc_values([Enc::A128Gcm]),
            )
            .build()
            .unwrap();
        harness_for(&meta)
    };
    assert_error(
        post(
            &only_128,
            "/credential",
            "application/jwt",
            good.clone().into_bytes(),
        )
        .await,
        "invalid_encryption_parameters",
    )
    .await;
}

#[tokio::test]
async fn application_jwt_without_settings_is_an_invalid_request() {
    let meta = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid")
                .scope("pid")
                .key_binding(["ES256"]),
        )
        .build()
        .unwrap();
    let h = harness_for(&meta);
    assert_error(
        post(&h, "/credential", "application/jwt", b"a.b.c.d.e".to_vec()).await,
        "invalid_credential_request",
    )
    .await;
    let (h, _) = harness(&server_key());
    assert_error(
        post(&h, "/credential", "text/plain", b"x".to_vec()).await,
        "invalid_credential_request",
    )
    .await;
}

#[tokio::test]
async fn errors_are_plaintext_even_when_the_request_was_encrypted() {
    let server = server_key();
    let (h, _) = harness(&server);
    let wallet = wallet_key(Alg::EcdhEs);
    let mut body = credential_request(json!({
        "credential_response_encryption": response_encryption(&wallet, "A128GCM"),
    }));
    body["proofs"] = json!({ "jwt": ["not-a-jwt"] });
    assert_error(
        encrypted(&h, "/credential", &server, &body).await,
        "invalid_proof",
    )
    .await;
}

#[tokio::test]
async fn the_content_type_parameters_and_case_are_ignored() {
    let server = server_key();
    let (h, _) = harness(&server);
    let res = post(
        &h,
        "/credential",
        "Application/JWT; charset=utf-8",
        seal(&server, &credential_request(json!({}))),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_notification_endpoint_stays_json_only() {
    let server = server_key();
    let meta = base(vec![server.clone()])
        .notification_endpoint()
        .build()
        .unwrap();
    let h = harness_for(&meta);
    let res = post(
        &h,
        "/notification",
        "application/jwt",
        b"a.b.c.d.e".to_vec(),
    )
    .await;
    assert_error(res, "invalid_notification_request").await;
}

// zip=DEF (design jwe-zip, F-7 to F-11).

const DEF: [CompressionAlgorithm; 1] = [CompressionAlgorithm::Deflate];

/// Both directions allow `zip=DEF`.
fn zip_harness(server: &DecryptionKey) -> (Harness, CredentialIssuerMetadata) {
    let meta = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "pid",
            CredentialConfiguration::sd_jwt_vc("https://issuer.example/pid")
                .scope("pid")
                .key_binding(["ES256"]),
        )
        .deferred_credential_endpoint()
        .credential_request_encryption(
            RequestEncryption::new(Arc::new(StaticDecryptionKeys::new(vec![server.clone()])))
                .zip_values(DEF),
        )
        .credential_response_encryption(ResponseEncryption::new().zip_values(DEF))
        .build()
        .unwrap();
    (harness_for(&meta), meta)
}

/// A request JWE whose plaintext is deflated, with the `zip` header.
fn seal_zip(server: &DecryptionKey, plaintext: &[u8]) -> Vec<u8> {
    jwe::encrypt(
        plaintext,
        &server.encryption_key(),
        Enc::A256Gcm,
        &EncryptOptions {
            zip: Some(CompressionAlgorithm::Deflate),
            ..EncryptOptions::default()
        },
    )
    .unwrap()
    .into_bytes()
}

/// Like `open`, but allows `zip` and returns the `zip` of the header too.
async fn open_zip(
    res: Response<Body>,
    status: StatusCode,
    wallet: &DecryptionKey,
) -> (Value, Option<CompressionAlgorithm>) {
    assert_eq!(res.status(), status);
    assert_eq!(res.headers()[header::CONTENT_TYPE], "application/jwt");
    let text = String::from_utf8(bytes(res).await).unwrap();
    let options = DecryptOptions::new(&Enc::ALL).allowed_zip(&DEF);
    let decrypted = jwe::decrypt_with_options(&text, wallet, &options).unwrap();
    (
        serde_json::from_slice(&decrypted.plaintext).unwrap(),
        decrypted.header.zip,
    )
}

#[tokio::test]
async fn zip_values_supported_is_in_the_metadata_only_when_set() {
    let server = server_key();
    let (_, meta) = zip_harness(&server);
    let doc = meta.document().await.unwrap();
    assert_eq!(
        doc["credential_request_encryption"]["zip_values_supported"],
        json!(["DEF"])
    );
    assert_eq!(
        doc["credential_response_encryption"]["zip_values_supported"],
        json!(["DEF"])
    );
    let (_, plain_meta) = harness(&server);
    let doc = plain_meta.document().await.unwrap();
    assert!(
        doc["credential_request_encryption"]
            .get("zip_values_supported")
            .is_none()
    );
    assert!(
        doc["credential_response_encryption"]
            .get("zip_values_supported")
            .is_none()
    );
    // An empty list is the same as none.
    let meta = base(vec![server.clone()])
        .credential_response_encryption(ResponseEncryption::new().zip_values([]))
        .build()
        .unwrap();
    let doc = meta.document().await.unwrap();
    assert!(
        doc["credential_response_encryption"]
            .get("zip_values_supported")
            .is_none()
    );
}

#[tokio::test]
async fn the_response_is_compressed_when_asked() {
    let server = server_key();
    let (h, _) = zip_harness(&server);
    let wallet = wallet_key(Alg::EcdhEs);
    let asked = |zip: bool| {
        let mut e = response_encryption(&wallet, "A128GCM");
        if zip {
            e["zip"] = json!("DEF");
        }
        credential_request(json!({ "credential_response_encryption": e }))
    };
    // 200 of the Credential Endpoint.
    let res = encrypted(&h, "/credential", &server, &asked(true)).await;
    let (out, zip) = open_zip(res, StatusCode::OK, &wallet).await;
    assert_eq!(zip, Some(CompressionAlgorithm::Deflate));
    assert!(out["credentials"][0]["credential"].is_string());
    // Without `zip`: not compressed.
    let res = encrypted(&h, "/credential", &server, &asked(false)).await;
    let (out, zip) = open_zip(res, StatusCode::OK, &wallet).await;
    assert_eq!(zip, None);
    assert!(out["credentials"][0]["credential"].is_string());

    // 202 of the Credential Endpoint, then the Deferred Credential Endpoint.
    h.data.pending.store(true, Ordering::SeqCst);
    let res = encrypted(&h, "/credential", &server, &asked(true)).await;
    let (out, zip) = open_zip(res, StatusCode::ACCEPTED, &wallet).await;
    assert_eq!(zip, Some(CompressionAlgorithm::Deflate));
    let id = out["transaction_id"].as_str().unwrap().to_owned();
    let deferred = json!({
        "transaction_id": id,
        "credential_response_encryption": {
            "jwk": wallet.public_jwk(), "enc": "A256GCM", "zip": "DEF",
        },
    });
    let res = encrypted(&h, "/deferred_credential", &server, &deferred).await;
    let (out, zip) = open_zip(res, StatusCode::ACCEPTED, &wallet).await;
    assert_eq!(zip, Some(CompressionAlgorithm::Deflate));
    assert_eq!(out["transaction_id"], id.as_str());
    h.data.pending.store(false, Ordering::SeqCst);
    let res = encrypted(&h, "/deferred_credential", &server, &deferred).await;
    let (out, zip) = open_zip(res, StatusCode::OK, &wallet).await;
    assert_eq!(zip, Some(CompressionAlgorithm::Deflate));
    assert!(out["credentials"][0]["credential"].is_string());
}

#[tokio::test]
async fn a_bad_response_zip_is_invalid_encryption_parameters() {
    let server = server_key();
    let wallet = wallet_key(Alg::EcdhEs);
    let (allowing, _) = zip_harness(&server);
    let (default, _) = harness(&server);
    for zip in [json!("def"), json!("GZ"), json!(1), json!(null)] {
        let mut e = response_encryption(&wallet, "A128GCM");
        e["zip"] = zip.clone();
        let body = credential_request(json!({ "credential_response_encryption": e }));
        for h in [&allowing, &default] {
            assert_error(
                encrypted(h, "/credential", &server, &body).await,
                "invalid_encryption_parameters",
            )
            .await;
        }
    }
    // A known `zip` that the settings do not list, on both endpoints.
    let mut e = response_encryption(&wallet, "A128GCM");
    e["zip"] = json!("DEF");
    let body = credential_request(json!({ "credential_response_encryption": e.clone() }));
    assert_error(
        encrypted(&default, "/credential", &server, &body).await,
        "invalid_encryption_parameters",
    )
    .await;
    let deferred = json!({ "transaction_id": "x", "credential_response_encryption": e });
    assert_error(
        encrypted(&default, "/deferred_credential", &server, &deferred).await,
        "invalid_encryption_parameters",
    )
    .await;
}

#[tokio::test]
async fn a_compressed_request_is_accepted() {
    let server = server_key();
    let (h, _) = zip_harness(&server);
    let body = serde_json::to_vec(&credential_request(json!({}))).unwrap();
    let res = post(
        &h,
        "/credential",
        "application/jwt",
        seal_zip(&server, &body),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(json_body(res).await["credentials"][0]["credential"].is_string());

    // The Deferred Credential Endpoint: a compressed request for an unknown transaction gets
    // `invalid_transaction_id`, not an encryption error.
    let body = serde_json::to_vec(&json!({ "transaction_id": "unknown" })).unwrap();
    let res = post(
        &h,
        "/deferred_credential",
        "application/jwt",
        seal_zip(&server, &body),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json_body(res).await["error"], "invalid_transaction_id");

    // Compressed in both directions.
    let wallet = wallet_key(Alg::EcdhEs);
    let mut e = response_encryption(&wallet, "A128GCM");
    e["zip"] = json!("DEF");
    let body = serde_json::to_vec(&credential_request(
        json!({ "credential_response_encryption": e }),
    ))
    .unwrap();
    let res = post(
        &h,
        "/credential",
        "application/jwt",
        seal_zip(&server, &body),
    )
    .await;
    let (out, zip) = open_zip(res, StatusCode::OK, &wallet).await;
    assert_eq!(zip, Some(CompressionAlgorithm::Deflate));
    assert!(out["credentials"][0]["credential"].is_string());
}

#[tokio::test]
async fn a_bad_request_zip_is_invalid_encryption_parameters() {
    let server = server_key();
    let (allowing, _) = zip_harness(&server);
    let (default, _) = harness(&server);
    let body = serde_json::to_vec(&credential_request(json!({}))).unwrap();
    let compressed = seal_zip(&server, &body);
    // Not in `zip_values` (the default is empty), on both endpoints.
    for uri in ["/credential", "/deferred_credential"] {
        assert_error(
            post(&default, uri, "application/jwt", compressed.clone()).await,
            "invalid_encryption_parameters",
        )
        .await;
    }
    // Not "DEF".
    let good = String::from_utf8(compressed.clone()).unwrap();
    for zip in [json!("GZ"), json!("def"), json!(1)] {
        let mut parts: Vec<String> = good.split('.').map(str::to_owned).collect();
        let mut header: Value = serde_json::from_slice(&B64.decode(&parts[0]).unwrap()).unwrap();
        header["zip"] = zip;
        parts[0] = B64.encode(serde_json::to_vec(&header).unwrap());
        assert_error(
            post(
                &allowing,
                "/credential",
                "application/jwt",
                parts.join(".").into_bytes(),
            )
            .await,
            "invalid_encryption_parameters",
        )
        .await;
    }
    // Longer than MAX_REQUEST_BYTES (65536) once decompressed, though the JWE is small.
    let mut big = body.clone();
    big.resize(65537, b' ');
    let jwe = seal_zip(&server, &big);
    assert!(jwe.len() < 65536);
    assert_error(
        post(&allowing, "/credential", "application/jwt", jwe).await,
        "invalid_encryption_parameters",
    )
    .await;
    // Exactly the limit passes.
    let mut at_limit = body;
    at_limit.resize(65536, b' ');
    let res = post(
        &allowing,
        "/credential",
        "application/jwt",
        seal_zip(&server, &at_limit),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
}
