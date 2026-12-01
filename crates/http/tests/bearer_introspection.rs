//! A komainu-issued opaque access token, verified by `komainu-resource-server` (feature `introspection`) through `/introspect`.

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
use komainu_application::RegisterClient;
use komainu_domain::{GrantType, ResourceUri};
use komainu_resource_server::introspection::{
    ClientCredentials, IntrospectionEndpoint, IntrospectionVerifier,
};
use komainu_resource_server::{Authenticated, BearerConfig, BearerLayer, Clock};
use komainu_testkit::FixedClock;
use serde_json::Value;
use time::OffsetDateTime;
use tower::ServiceExt;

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
        input.introspection_allowed = true;
        input.introspection_resources = resource;
    } else {
        input.access_token_audiences = resource;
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
