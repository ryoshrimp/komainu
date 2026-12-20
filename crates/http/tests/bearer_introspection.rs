//! A komainu-issued opaque access token, verified by `komainu-resource-server` (features
//! `introspection` and `introspection-jwt`) through `/introspect`: with a JSON answer and with a
//! signed JWT answer (RFC 9701).

mod common;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::routing::get as route_get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use http_body_util::BodyExt;
use komainu_application::{RegisterClient, SigningConfig};
use komainu_domain::{GrantType, ResourceUri, SigningAlgorithm, SigningPolicy};
use komainu_http::HttpConfig;
use komainu_resource_server::introspection::{
    Algorithm, ClientCredentials, IntrospectionEndpoint, IntrospectionVerifier, KeySource,
    SignedResponse,
};
use komainu_resource_server::{
    Authenticated, BearerConfig, BearerLayer, Clock, Confirmation, DpopConfig, DpopMode,
    InMemoryDpopReplayCache, TokenVerifier,
};
use komainu_testkit::{FixedClock, TestEnv};
use serde_json::Value;
use time::OffsetDateTime;
use tower::ServiceExt;
use url::Url;

const RESOURCE: &str = "https://api.example";

/// Lends the test environment's fixed clock to the verifier.
struct EnvClock(FixedClock);

impl Clock for EnvClock {
    fn now(&self) -> OffsetDateTime {
        komainu_application::Clock::now(&self.0)
    }
}

fn form(uri: &str, auth: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::AUTHORIZATION, auth)
        .body(Body::from(body.to_owned()))
        .unwrap()
}

fn client(introspector: bool) -> RegisterClient {
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    let resource = vec![ResourceUri::try_new(RESOURCE).unwrap()];
    if introspector {
        input.introspection.allowed = true;
        input.introspection.resources = resource;
    } else {
        input.access_token.audiences = resource;
    }
    input
}

#[tokio::test]
async fn komainu_opaque_token_is_accepted_and_revocation_takes_effect() {
    let h = Harness::new();
    let app = h.register(client(false)).await;
    let rs = h.register(client(true)).await;
    let auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", app.id(), app.secret()))
    );

    let reply = h
        .send(form("/token", &auth, "grant_type=client_credentials"))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    let token = json["access_token"].as_str().unwrap().to_owned();

    // Serve the authorization server's router from a real socket.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let router = h.router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    let verifier = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(format!("http://127.0.0.1:{port}/introspect")),
        ClientCredentials::new(rs.id(), rs.secret()),
    )
    .clock(Arc::new(EnvClock(h.env.clock.clone())))
    .build()
    .unwrap();
    let api = Router::new()
        .route(
            "/items",
            route_get(|auth: Authenticated| async move {
                let t = auth.token();
                format!("{}|{}", t.client_id, t.subject.is_none())
            }),
        )
        .route_layer(BearerLayer::new(
            BearerConfig::new(RESOURCE).unwrap(),
            Arc::new(verifier),
        ));

    let call_items = || async {
        let request = Request::builder()
            .uri("/items")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let response = api.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned())
    };

    assert_eq!(
        call_items().await,
        (StatusCode::OK, format!("{}|true", app.id()))
    );

    let reply = h
        .send(form("/revoke", &auth, &format!("token={token}")))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);

    // The authorization server itself reports the token as inactive.
    let rs_auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", rs.id(), rs.secret()))
    );
    let reply = h
        .send(form("/introspect", &rs_auth, &format!("token={token}")))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    assert_eq!(json["active"], false);

    assert_eq!(call_items().await.0, StatusCode::UNAUTHORIZED);
}

/// An authorization server that signs introspection responses with RS256.
async fn signing_harness() -> Harness {
    let config =
        SigningConfig::new(vec![SigningAlgorithm::Rs256], SigningPolicy::default()).unwrap();
    let env = TestEnv::new(app_config()).with_signing(config);
    let service = env.deps.signing_keys.clone().unwrap();
    let harness = Harness::from_config(env, HttpConfig::new(BASE).unwrap());
    let state = harness.state.clone().with_signing_keys(service.clone());
    let h = Harness {
        router: komainu_http::router(state.clone()),
        state,
        ..harness
    };
    service.rotate_due(&ctx()).await.unwrap();
    h
}

fn basic(client: &Registered) -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", client.id(), client.secret()))
    )
}

/// Serves the router of `h` from a real socket and returns its address.
async fn serve(h: &Harness) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = h.router.clone();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    addr
}

/// A verifier that asks for signed answers and takes the keys from the same server.
fn signed_verifier(
    h: &Harness,
    addr: std::net::SocketAddr,
    rs: &Registered,
) -> IntrospectionVerifier {
    IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(format!("http://{addr}/introspect")),
        ClientCredentials::new(rs.id(), rs.secret()),
    )
    .clock(Arc::new(EnvClock(h.env.clock.clone())))
    .signed_response(SignedResponse::new(
        BASE,
        KeySource::JwksUri(format!("http://{addr}/jwks")),
        [Algorithm::Rs256],
    ))
    .build()
    .unwrap()
}

/// F-6 (DPoP) and F-7: a signed answer for a DPoP-bound token is checked against the key of
/// the proof, and a revoked token is rejected on the next request.
#[tokio::test]
async fn signed_answer_for_a_dpop_token_checks_the_key_and_revocation() {
    let h = signing_harness().await;
    let app = h.register(client(false)).await;
    let rs = h.register(client(true)).await;
    let key = DpopKey::new();
    let app_auth = basic(&app);

    let request = Request::builder()
        .method("POST")
        .uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::AUTHORIZATION, &app_auth)
        .header("dpop", key.proof(&h, "token-1", None))
        .body(Body::from("grant_type=client_credentials"))
        .unwrap();
    let reply = h.send(request).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    assert_eq!(json["token_type"], "DPoP");
    let token = json["access_token"].as_str().unwrap().to_owned();

    let addr = serve(&h).await;
    let verifier = signed_verifier(&h, addr, &rs);

    // The verifier itself reads `cnf.jkt` from the signed answer.
    let verified = verifier
        .verify(&komainu_resource_server::BearerToken::new(token.clone()).unwrap())
        .await
        .unwrap()
        .expect("active");
    assert_eq!(
        verified.confirmation,
        Some(Confirmation::Jkt(key.jkt.clone()))
    );

    let dpop = DpopConfig::new(
        DpopMode::Required,
        Url::parse(RESOURCE).unwrap(),
        Arc::new(InMemoryDpopReplayCache::new()),
    )
    .unwrap();
    let api = Router::new()
        .route("/items", route_get(|| async { "ok" }))
        .route_layer(BearerLayer::new(
            BearerConfig::new(RESOURCE).unwrap().with_dpop(dpop),
            Arc::new(verifier),
        ));
    let call = |key: &DpopKey, jti: &str| {
        let request = Request::builder()
            .uri("/items")
            .header(header::AUTHORIZATION, format!("DPoP {token}"))
            .header(
                "dpop",
                key.resource_proof("GET", &format!("{RESOURCE}/items"), &token, jti),
            )
            .body(Body::empty())
            .unwrap();
        let api = api.clone();
        async move { api.oneshot(request).await.unwrap().status() }
    };

    assert_eq!(call(&key, "call-1").await, StatusCode::OK);
    assert_eq!(
        call(&DpopKey::new(), "call-2").await,
        StatusCode::UNAUTHORIZED
    );

    let reply = h
        .send(form("/revoke", &app_auth, &format!("token={token}")))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(call(&key, "call-3").await, StatusCode::UNAUTHORIZED);
}

/// F-7 with a Bearer token, and the signed answer for an inactive token.
#[tokio::test]
async fn signed_answer_follows_revocation_of_a_bearer_token() {
    let h = signing_harness().await;
    let app = h.register(client(false)).await;
    let rs = h.register(client(true)).await;
    let app_auth = basic(&app);
    let reply = h
        .send(form("/token", &app_auth, "grant_type=client_credentials"))
        .await;
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    let token = json["access_token"].as_str().unwrap().to_owned();

    let addr = serve(&h).await;
    let verifier = signed_verifier(&h, addr, &rs);
    let bearer = komainu_resource_server::BearerToken::new(token.clone()).unwrap();
    assert!(verifier.verify(&bearer).await.unwrap().is_some());

    let reply = h
        .send(form("/revoke", &app_auth, &format!("token={token}")))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(verifier.verify(&bearer).await.unwrap(), None);
}
