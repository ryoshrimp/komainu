//! Extension grants (authorization-server.md §2.2, F-11).

mod common;

use std::sync::Arc;

use common::*;
use komainu_application::port::BoxFuture;
use komainu_application::{
    ExtensionGrant, ExtensionGrantRequest, GrantDecision, GrantRejection, TokenError,
};
use komainu_domain::{GrantType, Subject};
use komainu_testkit::TestEnv;

const URN: &str = "urn:example:grant:magic";

/// Issues a token for `sub` when the `magic` parameter says `open`; refuses otherwise.
struct Magic;

impl ExtensionGrant for Magic {
    fn grant_type(&self) -> &str {
        URN
    }

    fn handle<'a>(
        &'a self,
        request: ExtensionGrantRequest<'a>,
    ) -> BoxFuture<'a, Result<GrantDecision, GrantRejection>> {
        Box::pin(async move {
            let value = request
                .parameters
                .iter()
                .find(|(n, _)| n == "magic")
                .map(|(_, v)| v.as_str());
            match value {
                Some("open") => Ok(GrantDecision::new(
                    Some(Subject::try_new("alice".to_owned()).unwrap()),
                    scopes("read"),
                )
                .with_refresh_token(true)),
                Some("scope") => Ok(GrantDecision::new(None, scopes("admin"))),
                Some("boom") => Err(GrantRejection::Failed("down".into())),
                Some("request") => Err(GrantRejection::InvalidRequest),
                Some(_) => Err(GrantRejection::InvalidGrant),
                None => Err(GrantRejection::InvalidScope),
            }
        })
    }
}

fn ext_client(grants: &[GrantType]) -> komainu_application::RegisterClient {
    let mut input = confidential(grants);
    input.redirect_uris.clear();
    input
}

fn fixture() -> Fixture {
    Fixture::with_env(TestEnv::new(config()).with_extension_grant(Arc::new(Magic)))
}

fn ext_grant() -> GrantType {
    URN.parse().unwrap()
}

fn request(magic: Option<&str>) -> komainu_application::TokenRequest {
    let mut pairs = vec![("grant_type".to_owned(), URN.to_owned())];
    if let Some(m) = magic {
        pairs.push(("magic".to_owned(), m.to_owned()));
    }
    komainu_application::TokenRequest::from_pairs(pairs)
}

#[test]
fn issues_tokens_as_decided() {
    let fx = fixture();
    let client = register(
        &fx,
        confidential(&[
            ext_grant(),
            GrantType::AuthorizationCode,
            GrantType::RefreshToken,
        ]),
    );
    let response = exchange(&fx, client.basic(), request(Some("open"))).unwrap();
    assert_eq!(response.scope.to_string(), "read");
    assert!(response.refresh_token.is_some());
}

#[test]
fn no_refresh_token_unless_decided_and_allowed() {
    let fx = fixture();
    let client = register(&fx, ext_client(&[ext_grant()]));
    let response = exchange(&fx, client.basic(), request(Some("open"))).unwrap();
    assert!(response.refresh_token.is_none());
}

#[test]
fn rejections_map_to_oauth_errors() {
    let fx = fixture();
    let client = register(&fx, ext_client(&[ext_grant()]));
    let err = exchange(&fx, client.basic(), request(Some("nope"))).unwrap_err();
    assert!(matches!(err, TokenError::InvalidGrant));
    let err = exchange(&fx, client.basic(), request(Some("request"))).unwrap_err();
    assert!(matches!(err, TokenError::InvalidRequest));
    let err = exchange(&fx, client.basic(), request(None)).unwrap_err();
    assert!(matches!(err, TokenError::InvalidScope));
    let err = exchange(&fx, client.basic(), request(Some("boom"))).unwrap_err();
    assert!(matches!(err, TokenError::Server(_)));
}

#[test]
fn scope_outside_the_client_is_invalid_scope() {
    let fx = fixture();
    let client = register(&fx, ext_client(&[ext_grant()]));
    let err = exchange(&fx, client.basic(), request(Some("scope"))).unwrap_err();
    assert!(matches!(err, TokenError::InvalidScope));
}

#[test]
fn client_must_be_allowed_the_grant() {
    let fx = fixture();
    let client = register(&fx, ext_client(&[GrantType::ClientCredentials]));
    let err = exchange(&fx, client.basic(), request(Some("open"))).unwrap_err();
    assert!(matches!(err, TokenError::UnauthorizedClient));
}

#[test]
fn unregistered_grant_is_unsupported() {
    let fx = Fixture::new();
    let client = register(&fx, ext_client(&[GrantType::ClientCredentials]));
    let err = exchange(&fx, client.basic(), request(Some("open"))).unwrap_err();
    assert!(matches!(err, TokenError::UnsupportedGrantType));
}

#[test]
fn capabilities_list_the_extension() {
    let fx = fixture();
    assert!(
        fx.token
            .server_capabilities()
            .grant_types
            .contains(&ext_grant())
    );
}

#[test]
fn admin_accepts_only_registered_extensions() {
    let fx = fixture();
    block_on(fx.admin.register_client(&ctx(), ext_client(&[ext_grant()]))).unwrap();
    let other: GrantType = "urn:example:grant:other".parse().unwrap();
    assert!(block_on(fx.admin.register_client(&ctx(), ext_client(&[other]))).is_err());
    assert!(
        block_on(
            fx.admin
                .register_client(&ctx(), ext_client(&[GrantType::PreAuthorizedCode]))
        )
        .is_err()
    );
}
