//! Tests of the settings checks and of `Debug`.

use std::time::Duration;

use komainu_resource_server::introspection::{
    BuildError, ClientCredentials, IntrospectionEndpoint, IntrospectionVerifier,
    IntrospectionVerifierBuilder,
};

fn url(u: &str) -> IntrospectionVerifierBuilder {
    IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url(u.to_owned()),
        ClientCredentials::new("rs", "secret"),
    )
}

fn ok() -> IntrospectionVerifierBuilder {
    url("https://a.example/introspect")
}

fn discover(issuer: &str) -> IntrospectionVerifierBuilder {
    IntrospectionVerifier::builder(
        IntrospectionEndpoint::Discover {
            issuer: issuer.to_owned(),
        },
        ClientCredentials::new("rs", "secret"),
    )
}

fn setting(name: &'static str) -> BuildError {
    BuildError::InvalidSetting { name }
}

#[test]
fn defaults_build() {
    assert!(ok().build().is_ok());
}

#[test]
fn empty_credentials() {
    let b = |id, secret| {
        IntrospectionVerifier::builder(
            IntrospectionEndpoint::Url("https://a.example/i".to_owned()),
            ClientCredentials::new(id, secret),
        )
        .build()
        .unwrap_err()
    };
    assert_eq!(b("", "s"), BuildError::EmptyClientId);
    assert_eq!(b("", ""), BuildError::EmptyClientId);
    assert_eq!(b("c", ""), BuildError::EmptyClientSecret);
}

#[test]
fn settings_out_of_range() {
    let secs = Duration::from_secs;
    let cases = [
        (ok().leeway(secs(3601)), "leeway"),
        (ok().max_token_len(0), "max_token_len"),
        (ok().cache_ttl(Duration::MAX), "cache_ttl"),
        (ok().cache_ttl(Duration::from_millis(999)), "cache_ttl"),
        (
            ok().min_refetch_interval(Duration::from_millis(999)),
            "min_refetch_interval",
        ),
        (
            ok().cache_ttl(secs(10)).min_refetch_interval(secs(11)),
            "min_refetch_interval",
        ),
        (ok().http_timeout(Duration::ZERO), "http_timeout"),
        (ok().max_body_bytes(0), "max_body_bytes"),
    ];
    for (b, name) in cases {
        assert_eq!(b.build().unwrap_err(), setting(name), "{name}");
    }
    // The boundaries are fine.
    assert!(ok().leeway(secs(3600)).build().is_ok());
    assert!(ok().max_token_len(1).max_body_bytes(1).build().is_ok());
    assert!(
        ok().cache_ttl(secs(1))
            .min_refetch_interval(secs(1))
            .build()
            .is_ok()
    );
    // Checked for `Url` too, and the first failure in table order wins.
    assert_eq!(
        ok().max_token_len(0)
            .http_timeout(Duration::ZERO)
            .build()
            .unwrap_err(),
        setting("max_token_len")
    );
}

#[test]
fn endpoint_url_rules() {
    for good in [
        "https://a.example/introspect",
        "http://localhost:1/introspect",
        "http://127.0.0.2/introspect",
        "http://[::1]:1/introspect",
    ] {
        assert!(url(good).build().is_ok(), "{good}");
    }
    for (bad, reason) in [
        (
            "http://example.com/introspect",
            "must be https (http only for loopback)",
        ),
        ("https://u:p@a.example/introspect", "must not have userinfo"),
        ("https://a.example/introspect#x", "must not have a fragment"),
        ("", "not a URL"),
    ] {
        assert_eq!(
            url(bad).build().unwrap_err(),
            BuildError::InvalidUrl {
                field: "introspection_endpoint",
                reason
            },
            "{bad}"
        );
    }
}

#[test]
fn issuer_rules() {
    assert!(discover("https://a.example").build().is_ok());
    assert!(discover("http://127.0.0.1:1/tenant/a/").build().is_ok());
    for (bad, reason) in [
        ("https://a.example?x=1", "must not have a query"),
        ("", "not a URL"),
        (
            "http://example.com",
            "must be https (http only for loopback)",
        ),
    ] {
        assert_eq!(
            discover(bad).build().unwrap_err(),
            BuildError::InvalidUrl {
                field: "issuer",
                reason
            },
            "{bad}"
        );
    }
}

#[test]
fn debug_hides_secrets() {
    let creds = ClientCredentials::new("rs", "s3cr3t-value");
    let debug = format!("{creds:?}");
    assert!(
        debug.contains("rs") && debug.contains("<redacted>"),
        "{debug}"
    );
    assert!(!debug.contains("s3cr3t-value"));

    let builder = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url("https://a.example/introspect".to_owned()),
        creds,
    );
    assert!(!format!("{builder:?}").contains("s3cr3t-value"));
    let verifier = builder.build().unwrap();
    let debug = format!("{verifier:?}");
    assert!(debug.contains("https://a.example/introspect"), "{debug}");
    assert!(!debug.contains("s3cr3t-value"));

    for e in [
        BuildError::EmptyClientId,
        BuildError::EmptyClientSecret,
        setting("leeway"),
        BuildError::HttpClient("x".to_owned()),
    ] {
        let text = format!("{e} {e:?}");
        assert!(!text.contains("s3cr3t-value"), "{text}");
    }
}
