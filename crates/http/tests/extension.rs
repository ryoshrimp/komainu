//! Extension grants and extension client authentication over HTTP (design F-11 to F-13).

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::*;
use komainu_application::port::BoxFuture;
use komainu_application::{
    ClientAuthEndpoint, ClientAuthRejection, ClientAuthRequest, ClientAuthVerified,
    CredentialNames, DeviceAuthorizationConfig, ExtensionClientAuth, ExtensionGrant,
    ExtensionGrantRequest, GrantDecision, GrantRejection, PresentedClientCredentials,
};
use komainu_domain::{GrantType, ScopeSet, TokenEndpointAuthMethod};
use komainu_http::HttpConfig;
use komainu_testkit::TestEnv;
use serde_json::Value;

const URN: &str = "urn:example:grant:echo";

/// Succeeds only when the grant sees `echo=1` and does not see the credential parameter.
struct Echo;

impl ExtensionGrant for Echo {
    fn grant_type(&self) -> &str {
        URN
    }
    fn handle<'a>(
        &'a self,
        request: ExtensionGrantRequest<'a>,
    ) -> BoxFuture<'a, Result<GrantDecision, GrantRejection>> {
        Box::pin(async move {
            let names: Vec<&str> = request.parameters.iter().map(|(n, _)| n.as_str()).collect();
            if names == ["echo"] {
                Ok(GrantDecision::new(None, ScopeSet::parse("read").unwrap()))
            } else {
                Err(GrantRejection::InvalidRequest)
            }
        })
    }
}

/// The endpoint and URL of every `verify` call.
static SEEN: std::sync::Mutex<Vec<(ClientAuthEndpoint, String)>> =
    std::sync::Mutex::new(Vec::new());

/// `X-Attest: <client_id>[:bad]`; verifies unless the value ends with `:bad`.
struct Attest;

impl ExtensionClientAuth for Attest {
    fn method(&self) -> &str {
        "attest_jwt"
    }
    fn credential_names(&self) -> CredentialNames {
        CredentialNames::new(vec!["X-Attest".to_owned()], vec!["attestation".to_owned()])
    }
    fn signing_alg_values(&self) -> Vec<String> {
        vec!["EdDSA".to_owned()]
    }
    fn identify(&self, presented: &PresentedClientCredentials) -> Option<String> {
        presented
            .header("x-attest")
            .or_else(|| presented.parameter("attestation"))
            .and_then(|v| v.split(':').next())
            .map(str::to_owned)
    }
    fn verify<'a>(
        &'a self,
        request: ClientAuthRequest<'a>,
    ) -> BoxFuture<'a, Result<ClientAuthVerified, ClientAuthRejection>> {
        SEEN.lock()
            .unwrap()
            .push((request.endpoint, request.endpoint_url.to_owned()));
        let mode = request
            .presented
            .header("x-attest")
            .and_then(|v| v.split_once(':'))
            .map(|(_, mode)| mode.to_owned());
        Box::pin(async move {
            match mode.as_deref() {
                Some("bad") => Err(ClientAuthRejection::Invalid { reason: "bad" }),
                Some("challenge") => Err(ClientAuthRejection::UseChallenge {
                    challenge: "chal-1".to_owned(),
                }),
                Some("fresh") => Err(ClientAuthRejection::UseFreshAttestation),
                Some("unavailable") => Err(ClientAuthRejection::Unavailable { reason: "status" }),
                _ => Ok(ClientAuthVerified::new()),
            }
        })
    }
}

fn harness() -> Harness {
    let mut config = app_config();
    config.device_authorization = Some(DeviceAuthorizationConfig::new());
    let env = TestEnv::new(config)
        .with_extension_grant(Arc::new(Echo))
        .with_extension_client_auth(Arc::new(Attest));
    Harness::from_config(env, HttpConfig::new(BASE).unwrap())
}

async fn client(h: &Harness) -> Registered {
    let mut input = confidential(&[
        URN.parse().unwrap(),
        GrantType::ClientCredentials,
        GrantType::DeviceCode,
    ]);
    input.redirect_uris.clear();
    input.auth_method = "attest_jwt".parse().unwrap();
    input.introspection.allowed = true;
    input.introspection.resources =
        vec![komainu_domain::ResourceUri::try_new("https://api.example.com").unwrap()];
    h.register(input).await
}

fn token(header_value: Option<&str>, body: &str) -> Request<Body> {
    let mut b = Request::builder()
        .method("POST")
        .uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(v) = header_value {
        b = b.header("X-Attest", v);
    }
    b.body(Body::from(body.to_owned())).unwrap()
}

#[tokio::test]
async fn extension_grant_and_header_authentication() {
    let h = harness();
    let c = client(&h).await;
    let body = format!("grant_type={URN}&echo=1");
    let reply = h.send(token(Some(&c.id()), &body)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
}

#[tokio::test]
async fn credential_parameters_and_client_id_do_not_reach_the_grant() {
    let h = harness();
    let c = client(&h).await;
    let body = format!(
        "grant_type={URN}&echo=1&attestation={}&client_id={}",
        c.id(),
        c.id()
    );
    let reply = h.send(token(None, &body)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let other = format!("grant_type={URN}&echo=1&surprise=1");
    let reply = h.send(token(Some(&c.id()), &other)).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn mixing_with_builtin_credentials_is_invalid_request() {
    let h = harness();
    let c = client(&h).await;
    let body = "grant_type=client_credentials&client_secret=x".to_string();
    let reply = h.send(token(Some(&c.id()), &body)).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(reply.body.contains("invalid_request"));
}

#[tokio::test]
async fn unknown_extension_grant_is_unsupported() {
    let h = Harness::new();
    let reply = h
        .send(token(None, "grant_type=urn:example:grant:echo"))
        .await;
    assert_ne!(reply.status, StatusCode::OK);
}

#[tokio::test]
async fn metadata_lists_the_extensions() {
    let h = harness();
    let json: Value = serde_json::from_str(
        &h.send(get("/.well-known/oauth-authorization-server", ""))
            .await
            .body,
    )
    .unwrap();
    assert!(
        json["grant_types_supported"]
            .as_array()
            .unwrap()
            .contains(&URN.into())
    );
    for key in [
        "token_endpoint_auth_methods_supported",
        "revocation_endpoint_auth_methods_supported",
        "introspection_endpoint_auth_methods_supported",
    ] {
        assert!(
            json[key].as_array().unwrap().contains(&"attest_jwt".into()),
            "{key}"
        );
    }
    for key in [
        "token_endpoint_auth_signing_alg_values_supported",
        "revocation_endpoint_auth_signing_alg_values_supported",
        "introspection_endpoint_auth_signing_alg_values_supported",
    ] {
        assert!(
            json[key].as_array().unwrap().contains(&"EdDSA".into()),
            "{key}"
        );
    }
    let _ = TokenEndpointAuthMethod::None;
}

fn endpoint_request(uri: &str, header_value: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("X-Attest", header_value)
        .body(Body::from(body.to_owned()))
        .unwrap()
}

/// Success and `invalid_client` at `/revoke`, `/introspect`, `/par` and
/// `/device_authorization` (F-12).
#[tokio::test]
async fn extension_authentication_works_at_every_endpoint() {
    let cases = [
        ("/revoke", "token=abc", ClientAuthEndpoint::Revocation),
        (
            "/introspect",
            "token=abc",
            ClientAuthEndpoint::Introspection,
        ),
        (
            "/par",
            "response_type=code",
            ClientAuthEndpoint::PushedAuthorization,
        ),
        (
            "/device_authorization",
            "scope=read",
            ClientAuthEndpoint::DeviceAuthorization,
        ),
    ];
    for (uri, body, endpoint) in cases {
        let h = harness();
        let c = client(&h).await;
        SEEN.lock().unwrap().clear();
        let ok = h.send(endpoint_request(uri, &c.id(), body)).await;
        assert_ne!(ok.status, StatusCode::UNAUTHORIZED, "{uri}: {}", ok.body);
        assert!(!ok.body.contains("invalid_client"), "{uri}: {}", ok.body);
        assert!(
            SEEN.lock()
                .unwrap()
                .contains(&(endpoint, format!("{BASE}{uri}"))),
            "{uri}"
        );
        let bad = h
            .send(endpoint_request(uri, &format!("{}:bad", c.id()), body))
            .await;
        assert_eq!(bad.status, StatusCode::UNAUTHORIZED, "{uri}: {}", bad.body);
        assert!(bad.body.contains("invalid_client"), "{uri}: {}", bad.body);
    }
}

/// `use_attestation_challenge`, `use_fresh_attestation` and `temporarily_unavailable` at every
/// endpoint, with the challenge header and `no-store`.
#[tokio::test]
async fn the_new_rejections_are_answered_at_every_endpoint() {
    for (uri, body) in [
        ("/token", "grant_type=client_credentials"),
        ("/revoke", "token=abc"),
        ("/introspect", "token=abc"),
        ("/par", "response_type=code"),
        ("/device_authorization", "scope=read"),
    ] {
        let h = harness();
        let c = client(&h).await;
        let send = |mode: &str| h.send(endpoint_request(uri, &format!("{}:{mode}", c.id()), body));

        let reply = send("challenge").await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{uri}");
        assert!(
            reply.body.contains("\"use_attestation_challenge\""),
            "{uri}"
        );
        assert_eq!(
            reply.headers["oauth-client-attestation-challenge"], "chal-1",
            "{uri}"
        );
        assert_eq!(reply.headers[header::CACHE_CONTROL], "no-store", "{uri}");

        let reply = send("fresh").await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{uri}");
        assert!(reply.body.contains("\"use_fresh_attestation\""), "{uri}");
        assert!(
            !reply
                .headers
                .contains_key("oauth-client-attestation-challenge"),
            "{uri}"
        );

        let reply = send("unavailable").await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        assert!(reply.body.contains("temporarily_unavailable"), "{uri}");
        assert!(
            reply
                .body
                .contains("The server is temporarily unable to authenticate the client."),
            "{uri}"
        );
    }
}

#[tokio::test]
async fn a_repeated_credential_header_is_invalid_request() {
    let h = harness();
    let c = client(&h).await;
    let request = Request::builder()
        .method("POST")
        .uri("/token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("X-Attest", c.id())
        .header("X-Attest", c.id())
        .body(Body::from("grant_type=client_credentials"))
        .unwrap();
    let reply = h.send(request).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    assert!(reply.body.contains("invalid_request"));
}
