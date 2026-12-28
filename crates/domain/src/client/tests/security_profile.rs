use super::*;

#[test]
fn security_profile_round_trips_and_rejects_unknown() {
    assert_eq!(SecurityProfile::Fapi2.as_str(), "fapi2");
    assert_eq!("fapi2".parse(), Ok(SecurityProfile::Fapi2));
    assert!("FAPI2".parse::<SecurityProfile>().is_err());
    assert!("".parse::<SecurityProfile>().is_err());
    let client = fapi2_client();
    assert_eq!(client.security_profile(), Some(SecurityProfile::Fapi2));
    assert_eq!(
        Client::from_record(client.to_record()).security_profile(),
        Some(SecurityProfile::Fapi2)
    );
    assert_eq!(confidential().security_profile(), None);
}

#[test]
fn fapi2_sender_constraint_fills_the_omitted_values() {
    let cases = [
        (None, None, (true, false), (false, true)),
        (Some(true), None, (true, false), (true, false)),
        (None, Some(true), (false, true), (false, true)),
        (Some(false), None, (false, false), (false, true)),
        (None, Some(false), (true, false), (false, false)),
        (Some(true), Some(true), (true, true), (true, true)),
        (Some(false), Some(false), (false, false), (false, false)),
    ];
    for (dpop, cert, jwt, mtls) in cases {
        assert_eq!(
            SecurityProfile::fapi2_sender_constraint(
                &TokenEndpointAuthMethod::PrivateKeyJwt,
                dpop,
                cert
            ),
            jwt,
            "private_key_jwt {dpop:?} {cert:?}"
        );
        assert_eq!(
            SecurityProfile::fapi2_sender_constraint(
                &TokenEndpointAuthMethod::TlsClientAuth,
                dpop,
                cert
            ),
            mtls,
            "tls_client_auth {dpop:?} {cert:?}"
        );
    }
}

#[test]
fn fapi2_accepts_the_mutual_tls_methods() {
    for method in [
        TokenEndpointAuthMethod::TlsClientAuth,
        TokenEndpointAuthMethod::SelfSignedTlsClientAuth,
    ] {
        let mut new = fapi2_input();
        new.tls_client_auth_subject = (method == TokenEndpointAuthMethod::TlsClientAuth).then(dn);
        new.auth_method = method;
        assert!(Client::register(new, None, now()).is_ok());
    }
}
