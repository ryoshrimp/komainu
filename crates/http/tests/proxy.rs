//! Acceptance tests for the client address behind trusted proxies (design F-1, F-2, F-3, F-5).

mod common;

use std::net::{IpAddr, SocketAddr};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use komainu_domain::GrantType;
use komainu_http::{ClientIpHeader, HttpConfig, TrustedProxies};
use komainu_testkit::TestEnv;

fn basic(id: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
}

fn token_request(auth: &str, forwarding: Option<(&str, &str)>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::AUTHORIZATION, auth);
    if let Some((name, value)) = forwarding {
        builder = builder.header(name, value);
    }
    builder
        .body(Body::from("grant_type=client_credentials&scope=read"))
        .unwrap()
}

fn harness(proxies: Option<TrustedProxies>) -> Harness {
    let mut config = HttpConfig::new(BASE).unwrap();
    if let Some(proxies) = proxies {
        config = config.with_trusted_proxies(proxies);
    }
    Harness::from_config(TestEnv::new(app_config()), config)
}

/// Sends a client-credentials request and returns the `client_ip` of the audit events.
async fn audited_ip(
    h: &Harness,
    peer: Option<&str>,
    forwarding: Option<(&str, &str)>,
) -> Option<IpAddr> {
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    let c = h.register(input).await;
    let before = h.env.store.audit_events().len();
    let mut request = token_request(&basic(&c.id(), &c.secret()), forwarding);
    if let Some(peer) = peer {
        request
            .extensions_mut()
            .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    }
    let reply = h.send(request).await;
    assert_eq!(reply.status, StatusCode::OK);
    let events = h.env.store.audit_events();
    let event = events.get(before..).unwrap().last().expect("audit event");
    event.client_ip
}

fn trusted(header: ClientIpHeader) -> Option<TrustedProxies> {
    Some(TrustedProxies::new(["10.0.0.0/8"], header).unwrap())
}

fn ip(text: &str) -> Option<IpAddr> {
    Some(text.parse().unwrap())
}

#[tokio::test]
async fn default_uses_the_peer_address() {
    let h = harness(None);
    let got = audited_ip(
        &h,
        Some("198.51.100.7:50000"),
        Some(("x-forwarded-for", "203.0.113.9")),
    )
    .await;
    assert_eq!(got, ip("198.51.100.7"));
}

#[tokio::test]
async fn trusted_peer_gives_the_forwarded_address() {
    let h = harness(trusted(ClientIpHeader::XForwardedFor));
    let got = audited_ip(
        &h,
        Some("10.0.0.5:50000"),
        Some(("x-forwarded-for", "203.0.113.9")),
    )
    .await;
    assert_eq!(got, ip("203.0.113.9"));
}

#[tokio::test]
async fn untrusted_peer_is_not_believed() {
    let h = harness(trusted(ClientIpHeader::XForwardedFor));
    let got = audited_ip(
        &h,
        Some("198.51.100.7:50000"),
        Some(("x-forwarded-for", "203.0.113.9")),
    )
    .await;
    assert_eq!(got, ip("198.51.100.7"));
}

#[tokio::test]
async fn forwarded_header_is_read_when_chosen() {
    let h = harness(trusted(ClientIpHeader::Forwarded));
    let got = audited_ip(
        &h,
        Some("10.0.0.5:50000"),
        Some(("forwarded", "for=\"[2001:db8::1]:4711\"")),
    )
    .await;
    assert_eq!(got, ip("2001:db8::1"));
}

#[tokio::test]
async fn without_connect_info_there_is_no_client_ip() {
    let h = harness(trusted(ClientIpHeader::XForwardedFor));
    let got = audited_ip(&h, None, Some(("x-forwarded-for", "203.0.113.9"))).await;
    assert_eq!(got, None);
}
