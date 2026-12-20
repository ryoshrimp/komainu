//! A certificate-bound access token issued by komainu, checked by the `BearerLayer` of
//! `komainu-resource-server` (feature `mtls`) with each verifier (mtls-bound-tokens design §5.5).

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use axum::routing::get as route_get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use komainu_application::{SigningConfig, TokenService};
use komainu_domain::{
    AccessTokenFormat, GrantType, ResourceUri, SigningAlgorithm, SigningPolicy,
    TlsClientAuthSubject, TokenEndpointAuthMethod,
};
use komainu_http::{ClientIpHeader, HttpConfig, TokenServiceVerifier, TrustedProxies};
use komainu_jose::SigningKey;
use komainu_jose::x509::test_util::{ClientCertOptions, TestCa, TestCurve};
use komainu_resource_server::introspection::{
    Algorithm as IntrospectionAlgorithm, ClientCredentials, IntrospectionEndpoint,
    IntrospectionVerifier, KeySource as IntrospectionKeySource, SignedResponse,
};
use komainu_resource_server::jwt::{Algorithm, JwtVerifier, KeySource};
use komainu_resource_server::{
    BearerConfig, BearerLayer, Clock, MtlsConfig, MtlsMode, TokenVerifier,
};
use komainu_testkit::{FixedClock, TestEnv};
use serde_json::Value;
use time::OffsetDateTime;
use tower::ServiceExt;

const RESOURCE: &str = "https://api.example";
const DNS: &str = "client.example.com";
const PROXY: &str = "10.0.0.5:4000";

/// Lends the test environment's fixed clock to the verifiers.
struct EnvClock(FixedClock);

impl Clock for EnvClock {
    fn now(&self) -> OffsetDateTime {
        komainu_application::Clock::now(&self.0)
    }
}

struct Setup {
    h: Harness,
    client_id: String,
    /// The certificate of the client, and another one, as `Client-Cert` values.
    cert: String,
    other: String,
}

/// A `tls_client_auth` client (flag off, so the token is bound by the mTLS authentication) whose
/// tokens have the format `format`.
async fn setup(format: AccessTokenFormat) -> Setup {
    setup_with(format, format == AccessTokenFormat::Jwt).await
}

/// Like [`setup`]; `signing` makes the server able to sign (JWT access tokens, and signed
/// introspection responses).
async fn setup_with(format: AccessTokenFormat, signing: bool) -> Setup {
    let now = komainu_application::Clock::now(&TestEnv::new(app_config()).clock);
    let ca = TestCa::iaca(TestCurve::P256, now);
    let mut env = TestEnv::new(
        app_config()
            .with_client_certificates(true)
            .with_tls_client_auth_trust_anchors(Some(ca.trust_anchors())),
    );
    let signing = signing.then(|| {
        SigningConfig::new(vec![SigningAlgorithm::Rs256], SigningPolicy::default()).unwrap()
    });
    if let Some(config) = signing {
        env = env.with_signing(config);
    }
    let service = env.deps.signing_keys.clone();
    let proxies = TrustedProxies::new(["10.0.0.0/8"], ClientIpHeader::default())
        .unwrap()
        .with_client_certificates(true);
    let harness = Harness::from_config(
        env,
        HttpConfig::new(BASE).unwrap().with_trusted_proxies(proxies),
    );
    let h = match &service {
        Some(service) => {
            let state = harness.state.clone().with_signing_keys(service.clone());
            Harness {
                router: komainu_http::router(state.clone()),
                state,
                ..harness
            }
        }
        None => harness,
    };
    if let Some(service) = &service {
        service.rotate_due(&ctx()).await.unwrap();
    }

    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    input.auth_method = TokenEndpointAuthMethod::TlsClientAuth;
    input.tls_client_auth_subject = Some(TlsClientAuthSubject::SanDns(DNS.to_owned()));
    input.access_token.format = format;
    input.access_token.audiences = vec![ResourceUri::try_new(RESOURCE).unwrap()];
    let client_id = h.register(input).await.id();

    let issue = || {
        let key = SigningKey::generate_es256().unwrap();
        let options = ClientCertOptions {
            dns_names: vec![DNS.to_owned()],
            ..ClientCertOptions::new("CN=client-1")
        };
        let chain = ca.issue_client(
            &key.verifying_key(),
            &options,
            komainu_application::Clock::now(&h.env.clock),
        );
        format!(":{}:", STANDARD.encode(&chain.certificates()[0]))
    };
    let (cert, other) = (issue(), issue());
    Setup {
        h,
        client_id,
        cert,
        other,
    }
}

impl Setup {
    /// The access token that `/token` issues for the certificate.
    async fn token(&self) -> String {
        let mut request = Request::post("/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("client-cert", &self.cert)
            .body(Body::from(format!(
                "grant_type=client_credentials&scope=read&client_id={}",
                self.client_id
            )))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(PROXY.parse::<SocketAddr>().unwrap()));
        let reply = self.h.send(request).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        let json: Value = serde_json::from_str(&reply.body).unwrap();
        assert_eq!(json["token_type"], "Bearer");
        json["access_token"].as_str().unwrap().to_owned()
    }

    /// `/items` behind a layer that trusts the proxy.
    fn api(&self, verifier: impl TokenVerifier + 'static) -> Router {
        let mtls = MtlsConfig::new(MtlsMode::Required, ["10.0.0.0/8"]).unwrap();
        Router::new()
            .route("/items", route_get(|| async { "ok" }))
            .route_layer(BearerLayer::new(
                BearerConfig::new(RESOURCE).unwrap().with_mtls(mtls),
                Arc::new(verifier),
            ))
    }

    /// The right certificate passes and another one, or none, does not.
    async fn expect_bound_to_the_certificate(&self, api: &Router, token: &str) {
        let call = |cert: Option<&str>| {
            let mut builder =
                Request::get("/items").header(header::AUTHORIZATION, format!("Bearer {token}"));
            if let Some(cert) = cert {
                builder = builder.header("client-cert", cert);
            }
            let mut request = builder.body(Body::empty()).unwrap();
            request
                .extensions_mut()
                .insert(ConnectInfo(PROXY.parse::<SocketAddr>().unwrap()));
            api.clone().oneshot(request)
        };
        assert_eq!(
            call(Some(&self.cert)).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(
            call(Some(&self.other)).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(call(None).await.unwrap().status(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn a_token_service_verifier_checks_the_certificate() {
    let s = setup(AccessTokenFormat::Opaque).await;
    let token = s.token().await;
    let verifier = TokenServiceVerifier::new(TokenService::new(s.h.env.deps.clone()));
    let api = s.api(verifier);
    s.expect_bound_to_the_certificate(&api, &token).await;
}

#[tokio::test]
async fn an_introspection_verifier_checks_the_certificate() {
    let s = setup(AccessTokenFormat::Opaque).await;
    let token = s.token().await;

    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    input.introspection.allowed = true;
    input.introspection.resources = vec![ResourceUri::try_new(RESOURCE).unwrap()];
    let rs = s.h.register(input).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = s.h.router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let verifier = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(format!("http://127.0.0.1:{port}/introspect")),
        ClientCredentials::new(rs.id(), rs.secret()),
    )
    .clock(Arc::new(EnvClock(s.h.env.clock.clone())))
    .build()
    .unwrap();
    let api = s.api(verifier);
    s.expect_bound_to_the_certificate(&api, &token).await;
}

#[tokio::test]
async fn a_jwt_verifier_checks_the_certificate() {
    let s = setup(AccessTokenFormat::Jwt).await;
    let token = s.token().await;

    let jwks = s.h.send(get("/jwks", "")).await;
    assert_eq!(jwks.status, StatusCode::OK);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let body = jwks.body;
    let served = Router::new().route(
        "/jwks",
        route_get(move || {
            let body = body.clone();
            async move { ([(header::CONTENT_TYPE, "application/json")], body) }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, served).await.unwrap() });
    let verifier = JwtVerifier::builder(
        BASE,
        RESOURCE,
        KeySource::JwksUri(format!("http://{addr}/jwks")),
    )
    .algorithms([Algorithm::Rs256])
    .clock(Arc::new(EnvClock(s.h.env.clock.clone())))
    .build()
    .unwrap();
    let api = s.api(verifier);
    s.expect_bound_to_the_certificate(&api, &token).await;
}

/// F-6 (certificate): a signed introspection answer for a certificate-bound token.
#[tokio::test]
async fn a_signed_introspection_verifier_checks_the_certificate() {
    let s = setup_with(AccessTokenFormat::Opaque, true).await;
    let token = s.token().await;

    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    input.introspection.allowed = true;
    input.introspection.resources = vec![ResourceUri::try_new(RESOURCE).unwrap()];
    let rs = s.h.register(input).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = s.h.router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let verifier = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(format!("http://{addr}/introspect")),
        ClientCredentials::new(rs.id(), rs.secret()),
    )
    .clock(Arc::new(EnvClock(s.h.env.clock.clone())))
    .signed_response(SignedResponse::new(
        BASE,
        IntrospectionKeySource::JwksUri(format!("http://{addr}/jwks")),
        [IntrospectionAlgorithm::Rs256],
    ))
    .build()
    .unwrap();
    let api = s.api(verifier);
    s.expect_bound_to_the_certificate(&api, &token).await;
}
