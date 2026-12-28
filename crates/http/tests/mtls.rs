//! Acceptance tests for client certificates behind trusted proxies (mtls design F-1, F-5, F-6).

mod common;

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use komainu_application::port::Clock;
use komainu_domain::{GrantType, TlsClientAuthSubject, TokenEndpointAuthMethod};
use komainu_http::{ClientIpHeader, HttpConfig, TrustedProxies};
use komainu_jose::SigningKey;
use komainu_jose::x509::test_util::{ClientCertOptions, TestCa, TestCurve};
use komainu_testkit::TestEnv;

const DNS: &str = "client.example.com";

struct Setup {
    h: Harness,
    client_id: String,
    cert_line: String,
}

/// A `tls_client_auth` client and a certificate that matches it. `proxy_certs` is the switch
/// of the `HttpConfig`; the application side is always on.
async fn setup(proxy_certs: bool) -> Setup {
    // `TestEnv` starts its clock at this time, and the certificates must be valid then.
    let ca = TestCa::iaca(
        TestCurve::P256,
        time::macros::datetime!(2026-01-01 0:00 UTC),
    );
    let env = TestEnv::new(
        app_config()
            .with_client_certificates(true)
            .with_tls_client_auth_trust_anchors(Some(ca.trust_anchors())),
    );
    let proxies = TrustedProxies::new(["10.0.0.0/8"], ClientIpHeader::default())
        .unwrap()
        .with_client_certificates(proxy_certs);
    let config = HttpConfig::new(BASE).unwrap().with_trusted_proxies(proxies);
    let h = Harness::from_config(env, config);
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    input.auth_method = TokenEndpointAuthMethod::TlsClientAuth;
    input.tls_client_auth_subject = Some(TlsClientAuthSubject::SanDns(DNS.to_owned()));
    let client_id = h.register(input).await.id();
    let key = SigningKey::generate_es256().unwrap();
    let options = ClientCertOptions {
        dns_names: vec![DNS.to_owned()],
        ..ClientCertOptions::new("CN=client-1")
    };
    let chain = ca.issue_client(&key.verifying_key(), &options, h.env.clock.now());
    let cert_line = format!(":{}:", STANDARD.encode(&chain.certificates()[0]));
    Setup {
        h,
        client_id,
        cert_line,
    }
}

fn token_request(client_id: &str, peer: &str, cert: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(cert) = cert {
        builder = builder.header("client-cert", cert);
    }
    let mut request = builder
        .body(Body::from(format!(
            "grant_type=client_credentials&scope=read&client_id={client_id}"
        )))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    request
}

#[tokio::test]
async fn a_trusted_proxy_forwards_the_certificate() {
    let s = setup(true).await;
    let request = token_request(&s.client_id, "10.0.0.5:4000", Some(&s.cert_line));
    assert_eq!(s.h.send(request).await.status, StatusCode::OK);
}

#[tokio::test]
async fn an_untrusted_peer_is_not_believed() {
    let s = setup(true).await;
    let request = token_request(&s.client_id, "198.51.100.7:4000", Some(&s.cert_line));
    assert_eq!(s.h.send(request).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_http_switch_off_ignores_the_certificate() {
    let s = setup(false).await;
    let request = token_request(&s.client_id, "10.0.0.5:4000", Some(&s.cert_line));
    assert_eq!(s.h.send(request).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_malformed_header_is_no_certificate_not_a_server_error() {
    let s = setup(true).await;
    let request = token_request(&s.client_id, "10.0.0.5:4000", Some(":!!:"));
    let reply = s.h.send(request).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert!(reply.body.contains("invalid_client"));
}

#[tokio::test]
async fn the_metadata_lists_the_mutual_tls_methods() {
    let s = setup(true).await;
    let reply =
        s.h.send(get("/.well-known/oauth-authorization-server", ""))
            .await;
    assert_eq!(reply.status, StatusCode::OK);
    let body: serde_json::Value = serde_json::from_str(&reply.body).unwrap();
    let methods = body["token_endpoint_auth_methods_supported"]
        .as_array()
        .unwrap();
    for name in ["tls_client_auth", "self_signed_tls_client_auth"] {
        assert!(methods.iter().any(|m| m == name), "{name}");
    }
}
