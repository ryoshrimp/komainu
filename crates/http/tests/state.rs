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

// ---- HttpConfig::with_mtls_base_url (RFC 8705 §5) ----

mod mtls_base_url {
    use komainu_http::{HttpConfig, HttpConfigError};

    fn reason(config: Result<HttpConfig, HttpConfigError>, url: &str) -> String {
        match config.unwrap().with_mtls_base_url(url) {
            Err(HttpConfigError::InvalidMtlsBaseUrl(reason)) => reason,
            other => panic!("{url}: {other:?}"),
        }
    }

    fn https() -> Result<HttpConfig, HttpConfigError> {
        HttpConfig::new("https://auth.example.com")
    }

    #[test]
    fn none_by_default_and_a_trailing_slash_is_dropped() {
        assert_eq!(https().unwrap().mtls_base_url(), None);
        let config = https()
            .unwrap()
            .with_mtls_base_url("https://mtls.auth.example.com/")
            .unwrap();
        assert_eq!(
            config.mtls_base_url(),
            Some("https://mtls.auth.example.com")
        );
        let path = https()
            .unwrap()
            .with_mtls_base_url("https://example.com/mtls")
            .unwrap();
        assert_eq!(path.mtls_base_url(), Some("https://example.com/mtls"));
    }

    #[test]
    fn invalid_urls_give_the_reason() {
        assert!(reason(https(), "mtls").starts_with("is not an absolute URL: "));
        assert_eq!(
            reason(https(), "https://mtls.example.com?a=b"),
            "must not have a query or a fragment"
        );
        assert_eq!(
            reason(https(), "https://mtls.example.com#f"),
            "must not have a query or a fragment"
        );
        assert_eq!(reason(https(), "http://mtls.example.com"), "must use https");
        assert_eq!(
            reason(https(), "ftp://mtls.example.com"),
            "has an unsupported scheme: ftp"
        );
        // The same as `public_base_url`, up to a trailing '/', the case of the host and the
        // default port.
        for same in [
            "https://auth.example.com",
            "https://auth.example.com/",
            "https://AUTH.example.com",
            "https://auth.example.com:443",
        ] {
            assert_eq!(
                reason(https(), same),
                "must differ from public_base_url",
                "{same}"
            );
        }
        assert_eq!(
            HttpConfigError::InvalidMtlsBaseUrl("must use https".into()).to_string(),
            "mtls_base_url must use https"
        );
    }

    #[test]
    fn http_is_accepted_only_with_an_http_public_base_url() {
        let insecure = HttpConfig::new_insecure("http://localhost:8080").unwrap();
        let config = insecure
            .with_mtls_base_url("http://localhost:8443")
            .unwrap();
        assert_eq!(config.mtls_base_url(), Some("http://localhost:8443"));
        // An https alias of an http server is fine too.
        let insecure = HttpConfig::new_insecure("http://localhost:8080").unwrap();
        assert!(
            insecure
                .with_mtls_base_url("https://localhost:8443")
                .is_ok()
        );
        // The scheme of `public_base_url` is compared after parsing: `HTTP://` is `http`.
        let upper = HttpConfig::new_insecure("HTTP://localhost:8080").unwrap();
        assert!(upper.with_mtls_base_url("http://localhost:8443").is_ok());
        // An https public URL (also with `new_insecure`) does not accept `http`.
        assert_eq!(
            reason(
                HttpConfig::new_insecure("https://auth.example.com"),
                "http://mtls.example.com"
            ),
            "must use https"
        );
    }
}
