//! Attestation-Based Client Authentication through the facade: `/token`, `/par`, `/challenge`,
//! the metadata and the build errors (wallet-attestation wiring.md).

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use komainu::application::ApplicationConfig;
use komainu::application::{
    AttestationChallengeConfig, AttestationStatusCheck, AttestationStatusError,
    AttestationStatusOutcome, BoxFuture, ChallengeSecret, DpopNonceSecret, DpopPolicy,
    RegisterClient, RequestContext, ScopeDefinition, StatusListReference, WalletAttestationConfig,
};
use komainu::domain::{
    AccessTokenFormat, AccessTokenSettings, AuthorizationSettings, ClientId, ClientName,
    ClientType, GrantType, IntrospectionSettings, RedirectUri, ScopeSet, ScopeToken,
    SigningAlgorithm, TokenEndpointAuthMethod,
};
use komainu::http::HttpConfig;
use komainu::jose::SigningKey;
use komainu::jose::jws::{self, SignOptions};
use komainu::jose::x509::TrustAnchors;
use komainu::jose::x509::test_util::{DsOptions, TestCa, TestCurve};
use komainu::{BuildError, Komainu};
use komainu_testkit::{FixedClock, InMemoryUnitOfWorkFactory, PlainPasswordHasher, SequenceRandom};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tower::ServiceExt;

const BASE: &str = "https://auth.example.com";
const WALLET: &str = "https://wallet.example/product";
const NOW: i64 = 1_800_000_000;

fn application_config() -> ApplicationConfig {
    ApplicationConfig::new(BASE).with_scopes(vec![ScopeDefinition {
        name: ScopeToken::try_new("read".to_owned()).unwrap(),
        description: "Read".to_owned(),
    }])
}

fn clock() -> Arc<FixedClock> {
    Arc::new(FixedClock::new(
        OffsetDateTime::from_unix_timestamp(NOW).unwrap(),
    ))
}

fn builder(
    config: ApplicationConfig,
    attestation: WalletAttestationConfig,
) -> komainu::KomainuBuilder {
    Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .application_config(config)
        .clock(clock())
        .random(Arc::new(SequenceRandom::default()))
        .password_hasher(Arc::new(PlainPasswordHasher))
        .http_config(HttpConfig::new(BASE).unwrap())
        .wallet_attestation(attestation)
}

fn challenge_config(required: bool) -> AttestationChallengeConfig {
    AttestationChallengeConfig::new(
        ChallengeSecret::new(vec![5; 32]).unwrap(),
        Duration::from_secs(300),
    )
    .unwrap()
    .required(required)
}

fn nonce_policy() -> DpopPolicy {
    DpopPolicy::new()
        .with_nonce(
            DpopNonceSecret::new(vec![7; 32]).unwrap(),
            Duration::from_secs(300),
        )
        .unwrap()
}

struct Wallet {
    komainu: Komainu,
    ca: TestCa,
    instance: SigningKey,
}

async fn wallet(
    config: ApplicationConfig,
    configure: impl FnOnce(WalletAttestationConfig) -> WalletAttestationConfig,
    method: TokenEndpointAuthMethod,
) -> Wallet {
    let ca = TestCa::iaca(
        TestCurve::P256,
        OffsetDateTime::from_unix_timestamp(NOW).unwrap(),
    );
    let attestation = configure(WalletAttestationConfig::new().trust(WALLET, ca.trust_anchors()));
    let komainu = builder(config, attestation).build().unwrap();
    register_wallet(&komainu, method).await;
    Wallet {
        komainu,
        ca,
        instance: SigningKey::generate_es256().unwrap(),
    }
}

async fn register_wallet(komainu: &Komainu, method: TokenEndpointAuthMethod) {
    komainu
        .admin()
        .register_client(
            &RequestContext {
                request_id: "t".to_owned(),
                client_ip: None,
                client_certificate: None,
            },
            RegisterClient {
                client_id: Some(ClientId::try_new(WALLET.to_owned()).unwrap()),
                name: ClientName::try_new("Wallet".to_owned()).unwrap(),
                client_type: ClientType::Confidential,
                auth_method: method,
                redirect_uris: vec![
                    RedirectUri::try_new("https://app.example/cb".to_owned()).unwrap(),
                ],
                grant_types: [GrantType::ClientCredentials, GrantType::AuthorizationCode]
                    .into_iter()
                    .collect(),
                allowed_scopes: ScopeSet::parse("read").unwrap(),
                default_scopes: ScopeSet::parse("read").unwrap(),
                skip_consent: true,
                keys: None,
                allowed_origins: Vec::new(),
                frame_ancestors: Vec::new(),
                authorization_details_types: Vec::new(),
                tls_client_auth_subject: None,
                security_profile: None,
                access_token: AccessTokenSettings {
                    tls_client_certificate_bound: false,
                    format: AccessTokenFormat::Opaque,
                    audiences: Vec::new(),
                    signing_alg: SigningAlgorithm::Rs256,
                    dpop_bound: false,
                },
                introspection: IntrospectionSettings {
                    allowed: false,
                    signed_response_alg: SigningAlgorithm::Rs256,
                    encryption: None,
                    resources: Vec::new(),
                },
                authorization: AuthorizationSettings {
                    require_pushed_requests: false,
                    require_signed_request_object: false,
                    response_modes: None,
                    signed_response_alg: SigningAlgorithm::Es256,
                },
            },
        )
        .await
        .unwrap();
}

impl Wallet {
    fn attestation(&self, cnf: &SigningKey) -> String {
        self.attestation_with(cnf, json!({}))
    }

    fn attestation_with(&self, cnf: &SigningKey, extra: Value) -> String {
        let attester = SigningKey::generate_es256().unwrap();
        let chain = self.ca.issue(
            &attester.verifying_key(),
            &DsOptions {
                basic: true,
                ..DsOptions::default()
            },
            OffsetDateTime::from_unix_timestamp(NOW).unwrap(),
        );
        let mut claims = json!({
            "sub": WALLET,
            "iat": NOW,
            "exp": NOW + 3600,
            "cnf": {"jwk": serde_json::from_str::<Value>(&cnf.verifying_key().to_jwk()).unwrap()},
        });
        for (name, value) in extra.as_object().unwrap() {
            claims[name] = value.clone();
        }
        jws::sign(
            claims.to_string().as_bytes(),
            &attester,
            &SignOptions::new()
                .typ("oauth-client-attestation+jwt")
                .x5c(chain),
        )
        .unwrap()
    }

    fn pop(&self, jti: &str, challenge: Option<&str>) -> String {
        let mut claims = json!({"aud": BASE, "jti": jti, "iat": NOW});
        if let Some(challenge) = challenge {
            claims["challenge"] = json!(challenge);
        }
        jws::sign(
            claims.to_string().as_bytes(),
            &self.instance,
            &SignOptions::new().typ("oauth-client-attestation-pop+jwt"),
        )
        .unwrap()
    }

    fn dpop(&self, jti: &str, nonce: Option<&str>) -> String {
        let mut claims = json!({
            "jti": jti, "htm": "POST", "htu": format!("{BASE}/token"), "iat": NOW,
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        jws::sign(
            claims.to_string().as_bytes(),
            &self.instance,
            &SignOptions::new().typ("dpop+jwt").embed_jwk(),
        )
        .unwrap()
    }

    async fn send(&self, request: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
        let response = self.komainu.router().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        (
            parts.status,
            parts.headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    fn post(&self, uri: &str, body: &str, headers: &[(&str, &str)]) -> Request<Body> {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("content-type", "application/x-www-form-urlencoded");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.body(Body::from(body.to_owned())).unwrap()
    }
}

const CC: &str = "grant_type=client_credentials&scope=read";
const PAR: &str = "response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=read&state=xyz&code_challenge=ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA&code_challenge_method=S256";

async fn challenge_of(w: &Wallet) -> String {
    let request = Request::builder()
        .method(Method::POST)
        .uri("/challenge")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = w.send(request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    serde_json::from_str::<Value>(&body).unwrap()["attestation_challenge"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn token_and_par_accept_an_attestation_with_a_pop() {
    let w = wallet(
        application_config(),
        |c| c,
        "attest_jwt_client_auth".parse().unwrap(),
    )
    .await;
    let attestation = w.attestation(&w.instance);
    let (status, _, body) = w
        .send(w.post(
            "/token",
            CC,
            &[
                ("OAuth-Client-Attestation", &attestation),
                ("OAuth-Client-Attestation-PoP", &w.pop("p1", None)),
            ],
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(token["token_type"], "Bearer");
    let (status, _, body) = w
        .send(w.post(
            "/par",
            PAR,
            &[
                ("OAuth-Client-Attestation", &attestation),
                ("OAuth-Client-Attestation-PoP", &w.pop("p2", None)),
            ],
        ))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    // The same PoP twice is a replay.
    let (status, _, _) = w
        .send(w.post(
            "/token",
            CC,
            &[
                ("OAuth-Client-Attestation", &attestation),
                ("OAuth-Client-Attestation-PoP", &w.pop("p1", None)),
            ],
        ))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // No credentials at all.
    let (status, _, _) = w.send(w.post("/token", CC, &[])).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn combined_mode_issues_a_dpop_bound_token() {
    let w = wallet(
        application_config(),
        |c| c,
        "attest_jwt_client_auth_dpop".parse().unwrap(),
    )
    .await;
    let attestation = w.attestation(&w.instance);
    let (status, _, body) = w
        .send(w.post(
            "/token",
            CC,
            &[
                ("OAuth-Client-Attestation", &attestation),
                ("DPoP", &w.dpop("d1", None)),
            ],
        ))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["token_type"],
        "DPoP"
    );
}

#[tokio::test]
async fn challenges_are_served_and_can_be_required() {
    let w = wallet(
        application_config().with_dpop(nonce_policy()),
        |c| c.challenges(challenge_config(true)),
        "attest_jwt_client_auth".parse().unwrap(),
    )
    .await;
    let attestation = w.attestation(&w.instance);
    // Without a challenge: 400 and a fresh challenge in the header.
    let (status, headers, body) = w
        .send(w.post(
            "/token",
            CC,
            &[
                ("OAuth-Client-Attestation", &attestation),
                ("OAuth-Client-Attestation-PoP", &w.pop("c1", None)),
            ],
        ))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["error"],
        "use_attestation_challenge"
    );
    let issued = headers
        .get("OAuth-Client-Attestation-Challenge")
        .expect("challenge header")
        .to_str()
        .unwrap()
        .to_owned();
    // The challenge from the header and the one from the endpoint both work.
    for (jti, challenge) in [("c2", issued), ("c3", challenge_of(&w).await)] {
        let (status, _, body) = w
            .send(w.post(
                "/token",
                CC,
                &[
                    ("OAuth-Client-Attestation", &attestation),
                    (
                        "OAuth-Client-Attestation-PoP",
                        &w.pop(jti, Some(&challenge)),
                    ),
                ],
            ))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}

#[tokio::test]
async fn the_metadata_names_the_methods_and_the_challenge_endpoint() {
    let w = wallet(
        application_config(),
        |c| c.challenges(challenge_config(false)),
        "attest_jwt_client_auth".parse().unwrap(),
    )
    .await;
    let request = Request::builder()
        .uri("/.well-known/oauth-authorization-server")
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = w.send(request).await;
    assert_eq!(status, StatusCode::OK);
    let metadata: Value = serde_json::from_str(&body).unwrap();
    let methods = metadata["token_endpoint_auth_methods_supported"]
        .as_array()
        .unwrap();
    for method in ["attest_jwt_client_auth", "attest_jwt_client_auth_dpop"] {
        assert!(methods.iter().any(|m| m == method), "{methods:?}");
    }
    assert_eq!(metadata["challenge_endpoint"], format!("{BASE}/challenge"));
    for name in [
        "client_attestation_signing_alg_values_supported",
        "client_attestation_pop_signing_alg_values_supported",
    ] {
        assert!(
            metadata[name].as_array().is_some_and(|a| !a.is_empty()),
            "{name}"
        );
    }
    // The PoP methods are advertised only on request.
    assert!(
        metadata
            .get("client_attestation_pop_methods_supported")
            .is_none()
    );
}

#[tokio::test]
async fn the_pop_methods_are_advertised_on_request() {
    let w = wallet(
        application_config(),
        |c| c.advertise_pop_methods(true),
        "attest_jwt_client_auth".parse().unwrap(),
    )
    .await;
    let request = Request::builder()
        .uri("/.well-known/oauth-authorization-server")
        .body(Body::empty())
        .unwrap();
    let (_, _, body) = w.send(request).await;
    let metadata: Value = serde_json::from_str(&body).unwrap();
    assert!(
        metadata["client_attestation_pop_methods_supported"]
            .as_array()
            .is_some_and(|a| !a.is_empty())
    );
}

struct CountingCheck(std::sync::atomic::AtomicUsize);

impl AttestationStatusCheck for CountingCheck {
    fn check<'a>(
        &'a self,
        _client_id: &'a str,
        _reference: &'a StatusListReference,
        _anchors: &'a TrustAnchors,
        _now: OffsetDateTime,
    ) -> BoxFuture<'a, Result<AttestationStatusOutcome, AttestationStatusError>> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Err(AttestationStatusError::Unavailable) })
    }
}

#[tokio::test]
async fn the_given_attestation_status_check_is_used() {
    let check = Arc::new(CountingCheck(std::sync::atomic::AtomicUsize::new(0)));
    let ca = TestCa::iaca(
        TestCurve::P256,
        OffsetDateTime::from_unix_timestamp(NOW).unwrap(),
    );
    let config = WalletAttestationConfig::new()
        .trust(WALLET, ca.trust_anchors())
        .status_checking(Duration::from_secs(300));
    let komainu = builder(application_config(), config)
        .attestation_status_check(check.clone())
        .build()
        .unwrap();
    let w = Wallet {
        komainu,
        ca,
        instance: SigningKey::generate_es256().unwrap(),
    };
    register_wallet(&w.komainu, "attest_jwt_client_auth".parse().unwrap()).await;
    let attestation = w.attestation_with(
        &w.instance,
        json!({"status": {"status_list": {"idx": 1, "uri": "https://status.example/list"}}}),
    );
    let (status, _, _) = w
        .send(w.post(
            "/token",
            CC,
            &[
                ("OAuth-Client-Attestation", &attestation),
                ("OAuth-Client-Attestation-PoP", &w.pop("s1", None)),
            ],
        ))
        .await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(check.0.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn a_missing_status_check_is_reported_without_the_reqwest_feature() {
    let config = WalletAttestationConfig::new()
        .trust(
            WALLET,
            TestCa::iaca(
                TestCurve::P256,
                OffsetDateTime::from_unix_timestamp(NOW).unwrap(),
            )
            .trust_anchors(),
        )
        .status_checking(Duration::from_secs(300));
    let result = builder(application_config(), config).build();
    if cfg!(feature = "reqwest") {
        assert!(result.is_ok());
    } else {
        assert!(matches!(
            result,
            Err(BuildError::MissingAttestationStatusCheck)
        ));
    }
}

#[test]
fn required_challenges_with_combined_mode_need_dpop_nonces() {
    let ca = TestCa::iaca(
        TestCurve::P256,
        OffsetDateTime::from_unix_timestamp(NOW).unwrap(),
    );
    let config = || {
        WalletAttestationConfig::new()
            .trust(WALLET, ca.trust_anchors())
            .challenges(challenge_config(true))
    };
    assert!(matches!(
        builder(application_config(), config()).build(),
        Err(BuildError::AttestationChallengeWithoutDpopNonce)
    ));
    builder(application_config().with_dpop(nonce_policy()), config())
        .build()
        .unwrap();
    builder(application_config(), config().combined_mode(false))
        .build()
        .unwrap();
}

#[test]
fn an_empty_configuration_is_reported() {
    assert!(matches!(
        builder(application_config(), WalletAttestationConfig::new()).build(),
        Err(BuildError::WalletAttestation(_))
    ));
}
