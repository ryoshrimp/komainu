#![cfg(feature = "credential-endpoint")]

use std::sync::{Arc, Mutex};

use komainu_jose::jws::{self, SignOptions};
use komainu_jose::{Kid, Secret};
use komainu_vci::{
    AccessToken, BoxFuture, Clock, CredentialConfiguration, CredentialData, CredentialDataError,
    CredentialDataRequest, CredentialDataSource, CredentialEndpoint, CredentialEndpointError,
    CredentialIssuance, CredentialIssuerMetadata, CredentialSigningAlg, EndpointRequest,
    EndpointResponse, IssuanceTime, KeySigner, MAX_REQUEST_BYTES, NonceIssuer, NonceKey,
    ResponseBody, SigningKey,
};
use serde_json::{Value, json};
use time::OffsetDateTime;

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

#[derive(Clone, Copy)]
enum Mode {
    Ok,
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
            }
        })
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

fn proof_with(key: &SigningKey, nonce: &str) -> String {
    let claims = json!({ "aud": ISSUER, "iat": NOW, "iss": "wallet", "nonce": nonce });
    let options = SignOptions::new().typ("openid4vci-proof+jwt").embed_jwk();
    jws::sign(&serde_json::to_vec(&claims).unwrap(), key, &options).unwrap()
}

fn proof(key: &SigningKey) -> String {
    proof_with(key, &nonces().issue(at(NOW)).unwrap())
}

fn holder() -> SigningKey {
    SigningKey::generate_es256().unwrap()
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
