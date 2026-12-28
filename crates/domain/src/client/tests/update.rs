use super::*;

#[test]
fn update_keeps_state_on_violation() {
    let mut client = confidential();
    client.pull_events();
    let before = client.to_record();
    let bad = ClientUpdate {
        grant_types: Some(BTreeSet::new()),
        ..Default::default()
    };
    assert!(matches!(
        client.update(bad, now()),
        Err(DomainError::ClientInvariant(_))
    ));
    assert_eq!(client.to_record(), before);
    assert!(client.pull_events().is_empty());

    let good = ClientUpdate {
        skip_consent: Some(true),
        ..Default::default()
    };
    client.update(good, now()).unwrap();
    assert!(client.skip_consent());
    assert!(matches!(
        client.pull_events().as_slice(),
        [ClientEvent::Updated { .. }]
    ));
}

#[test]
fn stored_confidential_loopback_client_cannot_update_until_uri_is_fixed() {
    let mut client = legacy_loopback_confidential();
    let before = client.to_record();
    let rename = ClientUpdate {
        skip_consent: Some(true),
        ..Default::default()
    };
    assert_eq!(
        client.update(rename, now()).unwrap_err(),
        DomainError::ClientInvariant("redirect_uri scheme or host is not allowed")
    );
    assert_eq!(client.to_record(), before);
    let fix = ClientUpdate {
        redirect_uris: Some(vec![uri("https://127.0.0.1:9000/cb")]),
        ..Default::default()
    };
    client.update(fix, now()).unwrap();
}

#[test]
fn update_to_http_loopback_is_rejected_for_confidential_clients() {
    let mut client = confidential();
    let update = ClientUpdate {
        redirect_uris: Some(vec![uri("http://127.0.0.1/cb")]),
        ..Default::default()
    };
    assert_eq!(
        client.update(update, now()).unwrap_err(),
        DomainError::ClientInvariant("redirect_uri scheme or host is not allowed")
    );
}

#[test]
fn extension_auth_client_updates() {
    let mut client = Client::register(ext_new(), None, now()).unwrap();
    // Extension to another extension keeps keys; keys may be replaced.
    let other = TokenEndpointAuthMethod::Extension(ExtensionName::new("other").unwrap());
    client
        .update(
            ClientUpdate {
                auth_method: Some(other.clone()),
                keys: Some(jwks()),
                ..Default::default()
            },
            now(),
        )
        .unwrap();
    assert_eq!(client.auth_method(), other);
    assert!(client.keys().is_some());
    // Between extension and built-in methods, in both directions: refused.
    for to in [
        TokenEndpointAuthMethod::ClientSecretBasic,
        TokenEndpointAuthMethod::None,
        TokenEndpointAuthMethod::PrivateKeyJwt,
    ] {
        let up = ClientUpdate {
            auth_method: Some(to),
            ..Default::default()
        };
        assert!(client.update(up, now()).is_err());
    }
    let mut basic = confidential();
    let up = ClientUpdate {
        auth_method: Some(ext_method()),
        ..Default::default()
    };
    assert!(basic.update(up, now()).is_err());
    // No secret to rotate.
    assert!(client.rotate_secret(secret("n").hash(), now()).is_err());
}

#[test]
fn update_auth_method_switching() {
    let mut basic = confidential();
    let to_jwt = ClientUpdate {
        auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
        ..Default::default()
    };
    assert_eq!(
        basic.update(to_jwt, now()),
        Err(DomainError::InvalidValue {
            field: "auth_method",
            reason: "cannot switch between secret and private_key_jwt"
        })
    );
    let to_post = ClientUpdate {
        auth_method: Some(TokenEndpointAuthMethod::ClientSecretPost),
        ..Default::default()
    };
    basic.update(to_post, now()).unwrap();
    assert_eq!(
        basic.auth_method(),
        TokenEndpointAuthMethod::ClientSecretPost
    );

    let mut jwt = Client::register(jwt_client_input(), None, now()).unwrap();
    let to_basic = ClientUpdate {
        auth_method: Some(TokenEndpointAuthMethod::ClientSecretBasic),
        ..Default::default()
    };
    assert!(jwt.update(to_basic, now()).is_err());
}

#[test]
fn update_none_to_secret_is_an_invariant_error_not_a_jwt_switch_error() {
    let mut public = Client::register(new_client(ClientType::Public), None, now()).unwrap();
    let update = ClientUpdate {
        auth_method: Some(TokenEndpointAuthMethod::ClientSecretBasic),
        ..Default::default()
    };
    let err = public.update(update, now()).unwrap_err();
    assert!(matches!(err, DomainError::ClientInvariant(_)), "{err:?}");
}

#[test]
fn update_keys_only_for_private_key_jwt() {
    let mut basic = confidential();
    let set_keys = ClientUpdate {
        keys: Some(jwks()),
        ..Default::default()
    };
    assert!(matches!(
        basic.update(set_keys, now()),
        Err(DomainError::InvalidValue { field: "keys", .. })
    ));

    let mut jwt = Client::register(jwt_client_input(), None, now()).unwrap();
    let uri =
        ClientKeys::JwksUri(crate::JwksUri::try_new("https://c.example/jwks".to_owned()).unwrap());
    let update = ClientUpdate {
        keys: Some(uri.clone()),
        ..Default::default()
    };
    jwt.update(update, now()).unwrap();
    assert_eq!(jwt.keys(), Some(&uri));
}

#[test]
fn update_replaces_clears_and_keeps_frame_ancestors() {
    let mut client = admin_with_frame_ancestors(&["https://a.example"]).unwrap();
    client.pull_events();
    let update = |v| ClientUpdate {
        frame_ancestors: v,
        ..Default::default()
    };
    client
        .update(update(Some(vec![origin("https://b.example")])), now())
        .unwrap();
    assert_eq!(client.frame_ancestors(), [origin("https://b.example")]);
    client.update(update(None), now()).unwrap();
    assert_eq!(client.frame_ancestors(), [origin("https://b.example")]);
    let before = client.to_record();
    let dup = vec![origin("https://c.example"), origin("https://c.example")];
    assert!(matches!(
        client.update(update(Some(dup)), now()),
        Err(DomainError::ClientInvariant(_))
    ));
    assert_eq!(client.to_record(), before);
    client.update(update(Some(Vec::new())), now()).unwrap();
    assert!(client.frame_ancestors().is_empty());
}

#[test]
fn update_replaces_allowed_origins_and_keeps_state_on_violation() {
    let mut client = public_with_origins(&["https://a.example"]).unwrap();
    client.pull_events();
    let before = client.to_record();
    let dup = ClientUpdate {
        allowed_origins: Some(vec![
            origin("https://b.example"),
            origin("https://b.example"),
        ]),
        ..Default::default()
    };
    assert!(client.update(dup, now()).is_err());
    assert_eq!(client.to_record(), before);

    let good = ClientUpdate {
        allowed_origins: Some(vec![origin("https://b.example")]),
        ..Default::default()
    };
    client.update(good, now()).unwrap();
    assert_eq!(client.allowed_origins(), [origin("https://b.example")]);
}

#[test]
fn introspection_signed_response_alg_registers_updates_and_round_trips() {
    let mut new = new_client(ClientType::Public);
    new.introspection.signed_response_alg = SigningAlgorithm::Es256;
    let mut client = Client::register(new, None, now()).unwrap();
    assert_eq!(
        client.introspection_signed_response_alg(),
        SigningAlgorithm::Es256
    );
    let restored = Client::from_record(client.to_record());
    assert_eq!(
        restored.introspection_signed_response_alg(),
        SigningAlgorithm::Es256
    );

    let to_rs256 = ClientUpdate {
        introspection: IntrospectionUpdate {
            signed_response_alg: Some(SigningAlgorithm::Rs256),
            ..Default::default()
        },
        ..Default::default()
    };
    client.update(to_rs256, now()).unwrap();
    assert_eq!(
        client.introspection_signed_response_alg(),
        SigningAlgorithm::Rs256
    );
    client.update(ClientUpdate::default(), now()).unwrap();
    assert_eq!(
        client.introspection_signed_response_alg(),
        SigningAlgorithm::Rs256
    );
}

#[test]
fn introspection_encryption_update_requires_keys() {
    let settings = JweSettings {
        alg: crate::JweAlgorithm::RsaOaep256,
        enc: crate::JweEncryption::A128Gcm,
    };
    let mut client = Client::register(
        new_client(ClientType::Confidential),
        Some(secret("s3cret").hash()),
        now(),
    )
    .unwrap();
    let enable = ClientUpdate {
        introspection: IntrospectionUpdate {
            encryption: Some(Some(settings)),
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(matches!(
        client.update(enable, now()),
        Err(DomainError::InvalidValue { field: "keys", .. })
    ));
    let enable_with_keys = ClientUpdate {
        keys: Some(jwks()),
        introspection: IntrospectionUpdate {
            encryption: Some(Some(settings)),
            ..Default::default()
        },
        ..Default::default()
    };
    client.update(enable_with_keys, now()).unwrap();
    assert_eq!(client.introspection_encryption(), Some(settings));
}

#[test]
fn dropping_introspection_encryption_cannot_drop_the_keys_of_a_signed_request_client() {
    let settings = JweSettings {
        alg: crate::JweAlgorithm::EcdhEs,
        enc: crate::JweEncryption::A256Gcm,
    };
    let mut new = new_client(ClientType::Confidential);
    new.keys = Some(jwks());
    new.introspection.encryption = Some(settings);
    new.authorization.require_signed_request_object = true;
    let mut client = Client::register(new, Some(secret("s3cret").hash()), now()).unwrap();

    let remove = || ClientUpdate {
        introspection: IntrospectionUpdate {
            encryption: Some(None),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        client.update(remove(), now()),
        Err(DomainError::ClientInvariant(
            "require_signed_request_object requires keys"
        ))
    );
    assert_eq!(client.introspection_encryption(), Some(settings));

    let both = ClientUpdate {
        authorization: AuthorizationUpdate {
            require_signed_request_object: Some(false),
            ..Default::default()
        },
        ..remove()
    };
    client.update(both, now()).unwrap();
    assert_eq!(client.introspection_encryption(), None);
    assert!(!client.require_signed_request_object());
}

#[test]
fn introspection_resources_updates() {
    let mut client = register_confidential(introspection_input(true, audiences(1))).unwrap();
    let replace = ClientUpdate {
        introspection: IntrospectionUpdate {
            resources: Some(audiences(2)),
            ..Default::default()
        },
        ..Default::default()
    };
    client.update(replace, now()).unwrap();
    assert_eq!(client.introspection_resources(), audiences(2));
    client.update(ClientUpdate::default(), now()).unwrap();
    assert_eq!(client.introspection_resources(), audiences(2));

    // Clearing while introspection_allowed stays true is a violation that keeps the state.
    let clear = ClientUpdate {
        introspection: IntrospectionUpdate {
            resources: Some(Vec::new()),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        client.update(clear, now()),
        Err(DomainError::ClientInvariant(
            "introspection_resources must contain 1 to 10 entries"
        ))
    );
    assert_eq!(client.introspection_resources(), audiences(2));
    // Turning introspection_allowed off does not clear the resources by itself.
    let off = ClientUpdate {
        introspection: IntrospectionUpdate {
            allowed: Some(false),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        client.update(off, now()),
        Err(DomainError::ClientInvariant(
            "introspection_resources require introspection_allowed"
        ))
    );
    assert!(client.introspection_allowed());
    let off_and_clear = ClientUpdate {
        introspection: IntrospectionUpdate {
            allowed: Some(false),
            resources: Some(Vec::new()),
            ..Default::default()
        },
        ..Default::default()
    };
    client.update(off_and_clear, now()).unwrap();
    assert!(client.introspection_resources().is_empty());
    let too_many = ClientUpdate {
        introspection: IntrospectionUpdate {
            allowed: Some(true),
            resources: Some(audiences(11)),
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(client.update(too_many, now()).is_err());
}

#[test]
fn existing_introspection_client_without_resources_cannot_update_alone() {
    // A record restored from storage skips the invariants (a pre-feature client).
    let mut record = register_confidential(introspection_input(true, audiences(1)))
        .unwrap()
        .to_record();
    record.introspection.resources = Vec::new();
    let mut client = Client::from_record(record);
    let rename = ClientUpdate {
        name: Some(ClientName::try_new("renamed".to_owned()).unwrap()),
        ..Default::default()
    };
    assert_eq!(
        client.update(rename.clone(), now()),
        Err(DomainError::ClientInvariant(
            "introspection_resources must contain 1 to 10 entries"
        ))
    );
    let with_resources = ClientUpdate {
        introspection: IntrospectionUpdate {
            resources: Some(audiences(1)),
            ..Default::default()
        },
        ..rename
    };
    client.update(with_resources, now()).unwrap();
}

#[test]
fn access_token_format_updates() {
    let mut client = Client::register(new_client(ClientType::Public), None, now()).unwrap();
    // Switching to jwt without audiences fails and keeps the state.
    let only_format = ClientUpdate {
        access_token: AccessTokenUpdate {
            format: Some(AccessTokenFormat::Jwt),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        client.update(only_format, now()),
        Err(DomainError::ClientInvariant(
            "access_token_audiences must contain 1 to 10 entries"
        ))
    );
    assert_eq!(client.access_token_format(), AccessTokenFormat::Opaque);

    let to_jwt = ClientUpdate {
        access_token: AccessTokenUpdate {
            format: Some(AccessTokenFormat::Jwt),
            audiences: Some(audiences(1)),
            signing_alg: Some(SigningAlgorithm::Es256),
            ..Default::default()
        },
        ..Default::default()
    };
    client.update(to_jwt, now()).unwrap();
    assert_eq!(client.access_token_format(), AccessTokenFormat::Jwt);
    assert_eq!(client.access_token_audiences(), audiences(1));
    assert_eq!(client.access_token_signing_alg(), SigningAlgorithm::Es256);

    // Too many audiences, audiences left on an opaque target, and duplicates are
    // violations that keep the state.
    let too_many = ClientUpdate {
        access_token: AccessTokenUpdate {
            audiences: Some(audiences(11)),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        client.update(too_many, now()),
        Err(DomainError::ClientInvariant(
            "access_token_audiences must contain at most 10 entries"
        ))
    );
    assert_eq!(client.access_token_audiences(), audiences(1));
    // An opaque client may keep its audiences as an allow list.
    let keep_audiences = ClientUpdate {
        access_token: AccessTokenUpdate {
            format: Some(AccessTokenFormat::Opaque),
            ..Default::default()
        },
        ..Default::default()
    };
    client.update(keep_audiences, now()).unwrap();
    assert_eq!(client.access_token_format(), AccessTokenFormat::Opaque);
    assert_eq!(client.access_token_audiences(), audiences(1));
    let back_to_jwt = ClientUpdate {
        access_token: AccessTokenUpdate {
            format: Some(AccessTokenFormat::Jwt),
            ..Default::default()
        },
        ..Default::default()
    };
    client.update(back_to_jwt, now()).unwrap();

    let dup = ClientUpdate {
        access_token: AccessTokenUpdate {
            audiences: Some(vec![
                resource("https://a.example"),
                resource("https://a.example"),
            ]),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        client.update(dup, now()),
        Err(DomainError::ClientInvariant(
            "access_token_audiences must not contain duplicates"
        ))
    );
    assert_eq!(client.access_token_audiences(), audiences(1));

    let to_opaque = ClientUpdate {
        access_token: AccessTokenUpdate {
            format: Some(AccessTokenFormat::Opaque),
            audiences: Some(Vec::new()),
            ..Default::default()
        },
        ..Default::default()
    };
    client.update(to_opaque, now()).unwrap();
    assert_eq!(client.access_token_format(), AccessTokenFormat::Opaque);
    assert!(client.access_token_audiences().is_empty());
}

#[test]
fn metadata_document_client_is_not_updatable() {
    let mut client = md_client();
    assert!(
        client
            .update(
                ClientUpdate {
                    skip_consent: Some(false),
                    ..Default::default()
                },
                now()
            )
            .is_err()
    );
    assert!(client.rotate_secret(secret("x").hash(), now()).is_err());
    client.disable(now()).unwrap();
    client.enable(now()).unwrap();
    client.delete(now()).unwrap();
}

#[test]
fn response_modes_and_alg_update() {
    let mut client = with_modes(Some(vec![ResponseMode::Jwt])).unwrap();
    client.update(ClientUpdate::default(), now()).unwrap();
    assert_eq!(client.response_modes(), Some(&[ResponseMode::Jwt][..]));
    client
        .update(
            ClientUpdate {
                authorization: AuthorizationUpdate {
                    response_modes: Some(None),
                    signed_response_alg: Some(SigningAlgorithm::Rs256),
                    ..Default::default()
                },
                ..Default::default()
            },
            now(),
        )
        .unwrap();
    assert!(client.response_modes().is_none());
    assert_eq!(
        client.authorization_signed_response_alg(),
        SigningAlgorithm::Rs256
    );
}

#[test]
fn fapi2_update_handles_the_sender_constraint() {
    let mut client = fapi2_client();
    let off = |dpop, cert| ClientUpdate {
        access_token: AccessTokenUpdate {
            dpop_bound: dpop,
            tls_client_certificate_bound: cert,
            ..Default::default()
        },
        ..Default::default()
    };
    // Both false violates the invariant and leaves the client as it was.
    let before = client.to_record();
    assert!(matches!(
        client.update(off(Some(false), Some(false)), now()),
        Err(DomainError::ClientInvariant(_))
    ));
    assert_eq!(client.to_record(), before);
    // Omitting both keeps the values.
    client.update(off(None, None), now()).unwrap();
    assert_eq!(client.to_record(), before);
    // A FAPI client may use the certificate alone.
    client.update(off(Some(false), Some(true)), now()).unwrap();
    assert!(!client.dpop_bound_access_tokens());
    assert!(client.tls_client_certificate_bound_access_tokens());

    // Setting the profile fills the sender constraint from the authentication method.
    for (method, expected) in [
        (TokenEndpointAuthMethod::PrivateKeyJwt, (true, false)),
        (TokenEndpointAuthMethod::TlsClientAuth, (false, true)),
    ] {
        let mut new = fapi2_input();
        new.security_profile = None;
        new.tls_client_auth_subject = (method == TokenEndpointAuthMethod::TlsClientAuth).then(dn);
        new.auth_method = method;
        new.access_token.dpop_bound = false;
        new.access_token.tls_client_certificate_bound = false;
        new.authorization.require_pushed_requests = false;
        new.access_token.signing_alg = SigningAlgorithm::Rs256;
        new.introspection.signed_response_alg = SigningAlgorithm::Rs256;
        new.authorization.signed_response_alg = SigningAlgorithm::Rs256;
        let mut plain = Client::register(new, None, now()).unwrap();
        plain
            .update(
                ClientUpdate {
                    security_profile: Some(Some(SecurityProfile::Fapi2)),
                    ..Default::default()
                },
                now(),
            )
            .unwrap();
        assert_eq!(
            (
                plain.dpop_bound_access_tokens(),
                plain.tls_client_certificate_bound_access_tokens()
            ),
            expected
        );
    }
}

#[test]
fn fapi2_update_keeps_the_profile_and_fills_omitted_values() {
    let mut client = fapi2_client();
    let before = client.to_record();
    client.update(ClientUpdate::default(), now()).unwrap();
    assert_eq!(client.to_record(), before);
    let off = ClientUpdate {
        access_token: AccessTokenUpdate {
            dpop_bound: Some(false),
            ..Default::default()
        },
        ..Default::default()
    };
    assert!(matches!(
        client.update(off, now()),
        Err(DomainError::ClientInvariant(_))
    ));
    assert_eq!(client.to_record(), before);

    // Setting the profile on a client without one fills the omitted values.
    let mut plain_new = fapi2_input();
    plain_new.security_profile = None;
    plain_new.access_token.dpop_bound = false;
    plain_new.authorization.require_pushed_requests = false;
    plain_new.access_token.signing_alg = SigningAlgorithm::Rs256;
    plain_new.introspection.signed_response_alg = SigningAlgorithm::Rs256;
    plain_new.authorization.signed_response_alg = SigningAlgorithm::Rs256;
    let mut plain = Client::register(plain_new, None, now()).unwrap();
    let set = || ClientUpdate {
        security_profile: Some(Some(SecurityProfile::Fapi2)),
        ..Default::default()
    };
    plain.update(set(), now()).unwrap();
    assert_eq!(plain.security_profile(), Some(SecurityProfile::Fapi2));
    assert!(plain.dpop_bound_access_tokens());
    assert!(plain.require_pushed_authorization_requests());
    assert_eq!(plain.access_token_signing_alg(), SigningAlgorithm::Es256);
    assert_eq!(
        plain.introspection_signed_response_alg(),
        SigningAlgorithm::Es256
    );
    assert_eq!(
        plain.authorization_signed_response_alg(),
        SigningAlgorithm::Es256
    );

    // An explicit value that violates the profile fails.
    let mut plain = Client::register(
        {
            let mut n = fapi2_input();
            n.security_profile = None;
            n
        },
        None,
        now(),
    )
    .unwrap();
    let explicit = ClientUpdate {
        access_token: AccessTokenUpdate {
            signing_alg: Some(SigningAlgorithm::Rs256),
            ..Default::default()
        },
        ..set()
    };
    assert!(plain.update(explicit, now()).is_err());

    // A secret-authenticated client cannot get the profile.
    let mut secret_client = confidential();
    assert_eq!(
        secret_client.update(set(), now()),
        Err(DomainError::ClientInvariant(
            "fapi2 client must use private_key_jwt, tls_client_auth or self_signed_tls_client_auth"
        ))
    );
    assert_eq!(secret_client.security_profile(), None);
}

#[test]
fn fapi2_can_be_removed_by_update_and_the_values_stay() {
    let mut client = fapi2_client();
    let remove = ClientUpdate {
        security_profile: Some(None),
        ..Default::default()
    };
    client.update(remove, now()).unwrap();
    assert_eq!(client.security_profile(), None);
    assert!(client.dpop_bound_access_tokens());
    assert!(client.require_pushed_authorization_requests());
    assert_eq!(client.access_token_signing_alg(), SigningAlgorithm::Es256);
    assert_eq!(
        client.introspection_signed_response_alg(),
        SigningAlgorithm::Es256
    );
}

#[test]
fn update_to_and_from_tls_client_auth() {
    let mut client = Client::register(jwt_client_input(), None, now()).unwrap();
    client
        .update(
            ClientUpdate {
                auth_method: Some(TokenEndpointAuthMethod::TlsClientAuth),
                tls_client_auth_subject: Some(dn()),
                ..Default::default()
            },
            now(),
        )
        .unwrap();
    assert_eq!(client.tls_client_auth_subject(), Some(&dn()));
    // Unrelated updates keep the subject.
    client
        .update(
            ClientUpdate {
                skip_consent: Some(true),
                ..Default::default()
            },
            now(),
        )
        .unwrap();
    assert_eq!(client.tls_client_auth_subject(), Some(&dn()));
    client
        .update(
            ClientUpdate {
                auth_method: Some(TokenEndpointAuthMethod::PrivateKeyJwt),
                ..Default::default()
            },
            now(),
        )
        .unwrap();
    assert_eq!(client.tls_client_auth_subject(), None);

    let mut basic = confidential();
    let err = basic
        .update(
            ClientUpdate {
                auth_method: Some(TokenEndpointAuthMethod::TlsClientAuth),
                tls_client_auth_subject: Some(dn()),
                ..Default::default()
            },
            now(),
        )
        .unwrap_err();
    assert_eq!(
        err,
        DomainError::invalid(
            "auth_method",
            "cannot switch between secret and mutual TLS methods"
        )
    );
    let mut mtls = Client::register(
        mtls_input(TokenEndpointAuthMethod::SelfSignedTlsClientAuth),
        None,
        now(),
    )
    .unwrap();
    let to = |method| ClientUpdate {
        auth_method: Some(method),
        ..Default::default()
    };
    assert_eq!(
        mtls.update(to(TokenEndpointAuthMethod::ClientSecretBasic), now())
            .unwrap_err(),
        DomainError::invalid(
            "auth_method",
            "cannot switch between secret and mutual TLS methods"
        )
    );
    // none <-> mtls is an invariant violation (public clients use none only).
    assert!(matches!(
        mtls.update(to(TokenEndpointAuthMethod::None), now()),
        Err(DomainError::ClientInvariant(_))
    ));
    let mut public = Client::register(new_client(ClientType::Public), None, now()).unwrap();
    assert!(matches!(
        public.update(to(TokenEndpointAuthMethod::SelfSignedTlsClientAuth), now()),
        Err(DomainError::ClientInvariant(_))
    ));
    // pkjwt <-> self_signed and tls_client_auth <-> self_signed pass.
    mtls.update(to(TokenEndpointAuthMethod::PrivateKeyJwt), now())
        .unwrap();
    mtls.update(to(TokenEndpointAuthMethod::SelfSignedTlsClientAuth), now())
        .unwrap();
    mtls.update(
        ClientUpdate {
            tls_client_auth_subject: Some(dn()),
            ..to(TokenEndpointAuthMethod::TlsClientAuth)
        },
        now(),
    )
    .unwrap();
    mtls.update(to(TokenEndpointAuthMethod::SelfSignedTlsClientAuth), now())
        .unwrap();
    assert_eq!(mtls.tls_client_auth_subject(), None);
}
