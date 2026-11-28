//! Acceptance tests of the issuer check of `AppState::new`.

use komainu_application::{ApplicationConfig, AuthorizationService, TokenService};
use komainu_http::{AppState, AppStateError, HttpConfig};
use komainu_testkit::TestEnv;

fn state(issuer: &str, public_base_url: &str) -> Result<AppState, AppStateError> {
    let env = TestEnv::new(ApplicationConfig::new(issuer));
    AppState::new(
        AuthorizationService::new(env.deps.clone()),
        TokenService::new(env.deps.clone()),
        HttpConfig::new(public_base_url).unwrap(),
    )
}

#[test]
fn different_issuer_and_public_base_url_are_rejected() {
    assert_eq!(
        state("https://a.example.com", "https://b.example.com").err(),
        Some(AppStateError::IssuerMismatch {
            issuer: "https://a.example.com".into(),
            public_base_url: "https://b.example.com".into(),
        })
    );
}

#[test]
fn trailing_slash_of_public_base_url_is_dropped_by_http_config() {
    assert!(state("https://a.example.com", "https://a.example.com/").is_ok());
}

#[test]
fn trailing_slash_of_issuer_is_not_normalized() {
    assert!(matches!(
        state("https://a.example.com/", "https://a.example.com"),
        Err(AppStateError::IssuerMismatch { .. })
    ));
}
