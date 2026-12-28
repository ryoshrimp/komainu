use super::*;

#[test]
fn unknown_names_fall_back_to_extension_and_invalid_ones_fail() {
    assert_eq!(
        "foo".parse::<GrantType>(),
        Ok(GrantType::Extension(ExtensionName::new("foo").unwrap()))
    );
    assert!("".parse::<GrantType>().is_err());
    assert!("a b".parse::<GrantType>().is_err());
    assert_eq!(
        "foo".parse::<TokenEndpointAuthMethod>(),
        Ok(TokenEndpointAuthMethod::Extension(
            ExtensionName::new("foo").unwrap()
        ))
    );
    assert!("a b".parse::<TokenEndpointAuthMethod>().is_err());
}

#[test]
fn parse_builtin_rejects_extension_names() {
    assert_eq!(
        GrantType::parse_builtin("refresh_token"),
        Ok(GrantType::RefreshToken)
    );
    assert_eq!(
        GrantType::parse_builtin("urn:ietf:params:oauth:grant-type:device_code"),
        Ok(GrantType::DeviceCode)
    );
    for bad in [
        "urn:example:grant",
        "urn:ietf:params:oauth:grant-type:pre-authorized_code",
        "",
    ] {
        assert!(GrantType::parse_builtin(bad).is_err(), "{bad}");
    }
    assert_eq!(
        TokenEndpointAuthMethod::parse_builtin("private_key_jwt"),
        Ok(TokenEndpointAuthMethod::PrivateKeyJwt)
    );
    assert!(TokenEndpointAuthMethod::parse_builtin("attest_jwt").is_err());
}

#[test]
fn tls_client_auth_subject_values() {
    let ok = [
        ("tls_client_auth_subject_dn", "CN=a,O=b"),
        ("tls_client_auth_san_dns", "app.example.com"),
        ("tls_client_auth_san_uri", "spiffe://example.org/app"),
        ("tls_client_auth_san_ip", "2001:db8::1"),
        ("tls_client_auth_san_email", "app@example.com"),
    ];
    for (member, value) in ok {
        let subject = TlsClientAuthSubject::new(member, value).unwrap();
        assert_eq!(subject.member(), member);
        assert_eq!(subject.value(), value);
        assert_eq!(
            TlsClientAuthSubject::from_stored(subject.kind(), &subject.value()),
            Ok(subject)
        );
    }
    let bad = [
        ("tls_client_auth_subject_dn", ""),
        ("tls_client_auth_subject_dn", "CN=a\nb"),
        ("tls_client_auth_san_dns", "*.example.com"),
        ("tls_client_auth_san_dns", "example.com."),
        ("tls_client_auth_san_dns", "-a.example.com"),
        ("tls_client_auth_san_dns", "a_b.example.com"),
        ("tls_client_auth_san_uri", "no-scheme"),
        ("tls_client_auth_san_uri", "1x://a"),
        ("tls_client_auth_san_ip", "999.1.1.1"),
        ("tls_client_auth_san_email", "a@@b"),
        ("tls_client_auth_san_email", "@b"),
        ("tls_client_auth_san_email", "a@"),
        ("unknown", "x"),
    ];
    for (member, value) in bad {
        assert!(
            TlsClientAuthSubject::new(member, value).is_err(),
            "{member} {value}"
        );
    }
    assert!(TlsClientAuthSubject::new("tls_client_auth_subject_dn", &"a".repeat(1025)).is_err());
    assert!(TlsClientAuthSubject::from_stored("nope", "x").is_err());
}

#[test]
fn mutual_tls_method_names_parse() {
    assert_eq!(
        "tls_client_auth".parse::<TokenEndpointAuthMethod>(),
        Ok(TokenEndpointAuthMethod::TlsClientAuth)
    );
    assert_eq!(
        TokenEndpointAuthMethod::parse_builtin("self_signed_tls_client_auth"),
        Ok(TokenEndpointAuthMethod::SelfSignedTlsClientAuth)
    );
}
