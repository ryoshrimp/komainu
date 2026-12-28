use super::*;

#[test]
fn extension_name_rules() {
    assert!(ExtensionName::new("a").is_ok());
    assert!(ExtensionName::new("a".repeat(255)).is_ok());
    assert!(ExtensionName::new("").is_err());
    assert!(ExtensionName::new("a".repeat(256)).is_err());
    assert!(ExtensionName::new("a b").is_err());
    assert!(ExtensionName::new("a\u{7f}").is_err());
    assert!(ExtensionName::new("caf\u{e9}").is_err());
    assert_eq!(ExtensionName::new("x").unwrap().as_str(), "x");
}

#[test]
fn enums_round_trip_and_reject_unknown() {
    for g in [
        GrantType::AuthorizationCode,
        GrantType::ClientCredentials,
        GrantType::RefreshToken,
        GrantType::JwtBearer,
        GrantType::PreAuthorizedCode,
        GrantType::DeviceCode,
        GrantType::Extension(ExtensionName::new("urn:example:grant").unwrap()),
    ] {
        assert_eq!(g.as_str().parse::<GrantType>(), Ok(g));
    }
    for m in [
        TokenEndpointAuthMethod::ClientSecretBasic,
        TokenEndpointAuthMethod::ClientSecretPost,
        TokenEndpointAuthMethod::None,
        TokenEndpointAuthMethod::PrivateKeyJwt,
        TokenEndpointAuthMethod::Extension(ExtensionName::new("attest_jwt").unwrap()),
    ] {
        assert_eq!(m.as_str().parse::<TokenEndpointAuthMethod>(), Ok(m));
    }
    for t in [ClientType::Confidential, ClientType::Public] {
        assert_eq!(t.as_str().parse::<ClientType>(), Ok(t));
    }
    assert_eq!(
        "x".parse::<ClientType>(),
        Err(DomainError::InvalidValue {
            field: "client_type",
            reason: "unknown value"
        })
    );
}

#[test]
fn access_token_format_round_trip() {
    for f in [AccessTokenFormat::Opaque, AccessTokenFormat::Jwt] {
        assert_eq!(f.as_str().parse(), Ok(f));
    }
    assert!("JWT".parse::<AccessTokenFormat>().is_err());
    assert!("".parse::<AccessTokenFormat>().is_err());
}

#[test]
fn response_mode_round_trips_and_rejects_unknown() {
    for (mode, text, jwt) in [
        (ResponseMode::Query, "query", false),
        (ResponseMode::QueryJwt, "query.jwt", true),
        (ResponseMode::Jwt, "jwt", true),
    ] {
        assert_eq!(mode.as_str(), text);
        assert_eq!(text.parse(), Ok(mode));
        assert_eq!(mode.is_jwt(), jwt);
    }
    for bad in [
        "fragment",
        "form_post",
        "fragment.jwt",
        "form_post.jwt",
        "",
        "JWT",
    ] {
        assert!(bad.parse::<ResponseMode>().is_err(), "{bad}");
    }
}
