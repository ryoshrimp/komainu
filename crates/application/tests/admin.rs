//! AdminService acceptance tests (application.md).

mod common;

use common::*;
use komainu_application::{
    AdminError, AuditActor, AuditKind, ClientAuthentication, ListPage, SigningConfig, TokenError,
    UnitOfWorkFactory,
};
use komainu_domain::{
    AccessTokenFormat, AccessTokenUpdate, AuthorizationUpdate, Client, ClientId, ClientName,
    ClientType, ClientUpdate, DomainError, GrantType, IntrospectionUpdate, NewPassword, Origin,
    RedirectUri, ResourceUri, ScopeSet, Secret, SigningAlgorithm, SigningPolicy,
    TokenEndpointAuthMethod, Username,
};
use komainu_testkit::TestEnv;

fn user(name: &str) -> Username {
    Username::try_new(name.to_owned()).unwrap()
}

#[test]
fn register_confidential_client_returns_a_working_secret() {
    let fx = Fixture::new();
    let registered = block_on(fx.admin.register_client(&ctx(), confidential(&ALL_GRANTS))).unwrap();
    let secret = registered.secret.expect("secret is returned once");
    let auth = ClientAuthentication::Basic {
        client_id: registered.client.id.as_inner().to_string(),
        secret: Secret::new(secret.expose().to_owned()),
    };
    assert!(exchange(&fx, auth, grant_request("client_credentials", None)).is_ok());
    // The stored record holds a hash, never the plaintext.
    let dump = format!("{:?}", fx.env.store.state().clients);
    assert!(!dump.contains(secret.expose()));
    let event = &fx.env.store.audit_events()[0];
    assert_eq!(event.kind, AuditKind::ClientRegistered);
    assert_eq!(event.actor, AuditActor::Admin);
    assert_eq!(event.details["client_type"], "confidential");
}

fn payment_config() -> komainu_application::ApplicationConfig {
    config().with_authorization_details_types(vec![
        komainu_application::AuthorizationDetailTypeDefinition {
            detail_type: komainu_domain::AuthorizationDetailType::try_new("payment").unwrap(),
            description: "Pay".to_owned(),
        },
    ])
}

#[test]
fn unsupported_authorization_details_type_is_rejected_on_register_and_update() {
    let fx = Fixture::with_config(payment_config());
    let kind = |t: &str| komainu_domain::AuthorizationDetailType::try_new(t).unwrap();

    let mut input = confidential(&ALL_GRANTS);
    input.authorization_details_types = vec![kind("other")];
    let err = block_on(fx.admin.register_client(&ctx(), input)).unwrap_err();
    assert!(matches!(
        err,
        AdminError::UnsupportedAuthorizationDetailsType(t) if t == "other"
    ));
    assert!(fx.env.store.state().clients.is_empty());

    let mut input = confidential(&ALL_GRANTS);
    input.authorization_details_types = vec![kind("payment")];
    let registered = block_on(fx.admin.register_client(&ctx(), input))
        .unwrap()
        .client;
    let view = block_on(fx.admin.get_client(&ctx(), &registered.id)).unwrap();
    assert_eq!(view.authorization_details_types, vec![kind("payment")]);

    let err = block_on(fx.admin.update_client(
        &ctx(),
        &registered.id,
        ClientUpdate {
            authorization_details_types: Some(vec![kind("other")]),
            ..ClientUpdate::default()
        },
    ))
    .unwrap_err();
    assert!(matches!(
        err,
        AdminError::UnsupportedAuthorizationDetailsType(_)
    ));
    let cleared = block_on(fx.admin.update_client(
        &ctx(),
        &registered.id,
        ClientUpdate {
            authorization_details_types: Some(Vec::new()),
            ..ClientUpdate::default()
        },
    ))
    .unwrap();
    assert!(cleared.authorization_details_types.is_empty());
}

#[test]
fn unknown_scope_is_rejected() {
    let mut cfg = config();
    cfg.scopes.clear();
    let fx = Fixture::with_config(cfg);
    let mut input = confidential(&ALL_GRANTS);
    input.allowed_scopes = ScopeSet::parse("read").unwrap();
    let err = block_on(fx.admin.register_client(&ctx(), input)).unwrap_err();
    assert!(matches!(err, AdminError::UnknownScope(s) if s == "read"));
    assert!(fx.env.store.state().clients.is_empty());
}

#[test]
fn public_client_is_rejected_when_disabled() {
    let fx = Fixture::new();
    let mut input = confidential(&[GrantType::AuthorizationCode]);
    input.client_type = ClientType::Public;
    input.auth_method = TokenEndpointAuthMethod::None;
    let err = block_on(fx.admin.register_client(&ctx(), input)).unwrap_err();
    assert!(matches!(err, AdminError::PublicClientsDisabled));
}

#[test]
fn rotate_secret_invalidates_the_old_one() {
    let fx = Fixture::new();
    let client = register(&fx, confidential(&ALL_GRANTS));
    let new = block_on(fx.admin.rotate_client_secret(&ctx(), &client.id)).unwrap();
    let request = || grant_request("client_credentials", None);
    assert!(matches!(
        exchange(&fx, client.basic(), request()),
        Err(TokenError::InvalidClient { .. })
    ));
    let auth = ClientAuthentication::Basic {
        client_id: client.id.as_inner().to_string(),
        secret: Secret::new(new.expose().to_owned()),
    };
    assert!(exchange(&fx, auth, request()).is_ok());
    let kinds: Vec<_> = fx.env.store.audit_events().iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&AuditKind::ClientSecretRotated));
}

#[test]
fn disable_client_revokes_issued_access_tokens() {
    let fx = Fixture::new();
    let client = register(&fx, confidential(&ALL_GRANTS));
    let res = exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", None),
    )
    .unwrap();
    let token = res.access_token.expose().to_owned();
    assert!(
        block_on(fx.token.verify_access_token(&token))
            .unwrap()
            .is_some()
    );
    let view = block_on(fx.admin.disable_client(&ctx(), &client.id)).unwrap();
    assert!(!view.active);
    assert!(
        block_on(fx.token.verify_access_token(&token))
            .unwrap()
            .is_none()
    );
    let revoked = fx
        .env
        .store
        .audit_events()
        .into_iter()
        .find(|e| e.kind == AuditKind::GrantRevoked)
        .unwrap();
    assert_eq!(revoked.actor, AuditActor::Admin);
    assert_eq!(revoked.details["reason"], "client_disabled");
    // Disabling again is idempotent and enabling restores authentication.
    let before = fx.env.store.audit_events().len();
    block_on(fx.admin.disable_client(&ctx(), &client.id)).unwrap();
    let after = fx.env.store.audit_events().len();
    assert!(after <= before + 1);
    let view = block_on(fx.admin.enable_client(&ctx(), &client.id)).unwrap();
    assert!(view.active);
}

#[test]
fn duplicate_username_is_a_conflict() {
    let fx = Fixture::new();
    create_user(&fx, "alice");
    let err = block_on(fx.admin.create_user(
        &ctx(),
        user("ALICE"),
        NewPassword::try_new(Secret::new(PASSWORD.to_owned())).unwrap(),
    ))
    .unwrap_err();
    assert!(matches!(err, AdminError::Conflict));
}

#[test]
fn disable_user_deletes_sessions_and_invalidates_tokens() {
    let fx = Fixture::new();
    let client = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    let code = obtain_code(&fx, &client.id, "alice", &[]);
    let res = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    let token = res.access_token.expose().to_owned();
    assert!(
        block_on(fx.token.verify_access_token(&token))
            .unwrap()
            .is_some()
    );
    assert_eq!(fx.env.store.state().login_sessions.len(), 1);
    let view = block_on(fx.admin.disable_user(&ctx(), &user("alice"))).unwrap();
    assert!(!view.active);
    assert!(fx.env.store.state().login_sessions.is_empty());
    assert!(
        block_on(fx.token.verify_access_token(&token))
            .unwrap()
            .is_none()
    );
    let revoked = fx
        .env
        .store
        .audit_events()
        .into_iter()
        .find(|e| e.kind == AuditKind::GrantRevoked)
        .unwrap();
    assert_eq!(revoked.details["reason"], "user_disabled");
}

fn origin(value: &str) -> Origin {
    Origin::try_new(value).unwrap()
}

fn public_input(origins: Vec<Origin>) -> komainu_application::RegisterClient {
    let mut input = confidential(&[GrantType::AuthorizationCode]);
    input.client_type = ClientType::Public;
    input.auth_method = TokenEndpointAuthMethod::None;
    input.allowed_origins = origins;
    input
}

#[test]
fn allowed_origins_are_registered_read_back_replaced_and_cleared() {
    let fx = Fixture::with_config(config().with_allow_public_clients(true));
    let origins = vec![
        origin("https://app.example"),
        origin("https://b.example:8443"),
    ];
    let id = block_on(
        fx.admin
            .register_client(&ctx(), public_input(origins.clone())),
    )
    .unwrap()
    .client
    .id;
    let view = block_on(fx.admin.get_client(&ctx(), &id)).unwrap();
    assert_eq!(view.allowed_origins, origins);
    let update = |allowed_origins| ClientUpdate {
        allowed_origins: Some(allowed_origins),
        ..ClientUpdate::default()
    };
    let next = vec![origin("https://c.example")];
    let view = block_on(fx.admin.update_client(&ctx(), &id, update(next.clone()))).unwrap();
    assert_eq!(view.allowed_origins, next);
    let view = block_on(fx.admin.update_client(&ctx(), &id, update(Vec::new()))).unwrap();
    assert!(view.allowed_origins.is_empty());
}

#[test]
fn frame_ancestors_are_registered_read_back_replaced_cleared_and_kept() {
    let fx = Fixture::new();
    let ancestors = vec![origin("https://b.example"), origin("https://a.example")];
    let mut input = confidential(&[GrantType::AuthorizationCode]);
    input.frame_ancestors = ancestors.clone();
    let id = block_on(fx.admin.register_client(&ctx(), input))
        .unwrap()
        .client
        .id;
    let view = block_on(fx.admin.get_client(&ctx(), &id)).unwrap();
    assert_eq!(view.frame_ancestors, ancestors);
    let update = |frame_ancestors| ClientUpdate {
        frame_ancestors,
        ..ClientUpdate::default()
    };
    let next = vec![origin("https://c.example")];
    let view = block_on(
        fx.admin
            .update_client(&ctx(), &id, update(Some(next.clone()))),
    )
    .unwrap();
    assert_eq!(view.frame_ancestors, next);
    let view = block_on(fx.admin.update_client(&ctx(), &id, update(None))).unwrap();
    assert_eq!(view.frame_ancestors, next);
    let view = block_on(
        fx.admin
            .update_client(&ctx(), &id, update(Some(Vec::new()))),
    )
    .unwrap();
    assert!(view.frame_ancestors.is_empty());
}

#[test]
fn too_many_or_duplicate_frame_ancestors_are_rejected() {
    let fx = Fixture::new();
    let eleven = (0..11)
        .map(|i| origin(&format!("https://a{i}.example")))
        .collect();
    let duplicate = vec![origin("https://a.example"), origin("https://a.example")];
    for frame_ancestors in [eleven, duplicate] {
        let mut input = confidential(&[GrantType::AuthorizationCode]);
        input.frame_ancestors = frame_ancestors;
        let err = block_on(fx.admin.register_client(&ctx(), input)).unwrap_err();
        assert!(matches!(err, AdminError::Invalid(_)), "{err:?}");
    }
    let clients = block_on(fx.admin.list_clients(
        &ctx(),
        ListPage {
            after: None,
            limit: 10,
        },
    ))
    .unwrap();
    assert!(clients.is_empty());
}

#[test]
fn allowed_origins_on_a_confidential_client_are_rejected() {
    let fx = Fixture::new();
    let mut input = confidential(&[GrantType::AuthorizationCode]);
    input.allowed_origins = vec![origin("https://app.example")];
    let err = block_on(fx.admin.register_client(&ctx(), input)).unwrap_err();
    assert!(matches!(err, AdminError::Invalid(_)), "{err:?}");
}

#[test]
fn introspection_allowed_is_registered_updated_and_refused_for_public_clients() {
    let fx = Fixture::with_config(config().with_allow_public_clients(true));
    let mut input = confidential(&[GrantType::AuthorizationCode]);
    input.introspection.allowed = true;
    input.introspection.resources = vec![resource("https://api.example")];
    let id = block_on(fx.admin.register_client(&ctx(), input))
        .unwrap()
        .client
        .id;
    assert!(
        block_on(fx.admin.get_client(&ctx(), &id))
            .unwrap()
            .introspection
            .allowed
    );
    let update = |value| ClientUpdate {
        introspection: IntrospectionUpdate {
            allowed: Some(value),
            resources: Some(if value {
                vec![resource("https://api.example")]
            } else {
                Vec::new()
            }),
            ..Default::default()
        },
        ..ClientUpdate::default()
    };
    let view = block_on(fx.admin.update_client(&ctx(), &id, update(false))).unwrap();
    assert!(!view.introspection.allowed);
    let view = block_on(fx.admin.update_client(&ctx(), &id, update(true))).unwrap();
    assert!(view.introspection.allowed);
    let view = block_on(fx.admin.update_client(&ctx(), &id, update(false))).unwrap();
    assert!(!view.introspection.allowed);

    let mut public = public_input(Vec::new());
    public.introspection.allowed = true;
    let err = block_on(fx.admin.register_client(&ctx(), public)).unwrap_err();
    assert!(matches!(err, AdminError::Invalid(_)), "{err:?}");
}

#[test]
fn introspection_resources_are_registered_read_back_and_updated() {
    let fx = Fixture::new();
    let mut input = confidential(&[GrantType::AuthorizationCode]);
    input.introspection.allowed = true;
    input.introspection.resources =
        vec![resource("https://b.example"), resource("https://a.example")];
    let id = block_on(fx.admin.register_client(&ctx(), input))
        .unwrap()
        .client
        .id;
    let resources = |fx: &Fixture| {
        block_on(fx.admin.get_client(&ctx(), &id))
            .unwrap()
            .introspection
            .resources
    };
    assert_eq!(
        resources(&fx),
        [resource("https://b.example"), resource("https://a.example")]
    );
    let replace = ClientUpdate {
        introspection: IntrospectionUpdate {
            resources: Some(vec![resource("https://c.example")]),
            ..Default::default()
        },
        ..ClientUpdate::default()
    };
    block_on(fx.admin.update_client(&ctx(), &id, replace)).unwrap();
    assert_eq!(resources(&fx), [resource("https://c.example")]);
    // Clearing while introspection_allowed stays true is refused and keeps the state.
    let clear = ClientUpdate {
        introspection: IntrospectionUpdate {
            resources: Some(Vec::new()),
            ..Default::default()
        },
        ..ClientUpdate::default()
    };
    let err = block_on(fx.admin.update_client(&ctx(), &id, clear)).unwrap_err();
    assert!(matches!(err, AdminError::Invalid(_)), "{err:?}");
    assert_eq!(resources(&fx), [resource("https://c.example")]);
    // Registering an introspection client without resources is refused.
    let mut empty = confidential(&[GrantType::AuthorizationCode]);
    empty.introspection.allowed = true;
    let err = block_on(fx.admin.register_client(&ctx(), empty)).unwrap_err();
    assert!(matches!(err, AdminError::Invalid(_)), "{err:?}");
}

#[test]
fn introspection_clients_without_resources_lists_only_the_empty_ones() {
    let fx = Fixture::new();
    let mut ok = confidential(&[GrantType::AuthorizationCode]);
    ok.introspection.allowed = true;
    ok.introspection.resources = vec![resource("https://api.example")];
    block_on(fx.admin.register_client(&ctx(), ok)).unwrap();
    block_on(
        fx.admin
            .register_client(&ctx(), confidential(&[GrantType::AuthorizationCode])),
    )
    .unwrap();
    assert!(
        block_on(fx.admin.introspection_clients_without_resources(&ctx()))
            .unwrap()
            .is_empty()
    );
    // A pre-feature client: introspection_allowed without resources, stored as is.
    let legacy = block_on(fx.admin.register_client(&ctx(), {
        let mut i = confidential(&[GrantType::AuthorizationCode]);
        i.introspection.allowed = true;
        i.introspection.resources = vec![resource("https://old.example")];
        i
    }))
    .unwrap()
    .client
    .id;
    let mut record = fx.env.store.state().clients[&legacy].clone();
    record.introspection.resources = Vec::new();
    block_on(async {
        let mut uow = fx.env.store.begin().await.unwrap();
        uow.clients()
            .update(&Client::from_record(record))
            .await
            .unwrap();
        uow.commit().await.unwrap();
    });
    assert_eq!(
        block_on(fx.admin.introspection_clients_without_resources(&ctx())).unwrap(),
        [legacy]
    );
}

#[test]
fn introspection_signed_response_alg_is_registered_read_back_and_updated() {
    // No `[signing]` in this environment: registering is not checked against it.
    let fx = Fixture::new();
    let mut input = confidential(&[GrantType::AuthorizationCode]);
    input.introspection.signed_response_alg = SigningAlgorithm::Es256;
    let id = block_on(fx.admin.register_client(&ctx(), input))
        .unwrap()
        .client
        .id;
    let view = block_on(fx.admin.get_client(&ctx(), &id)).unwrap();
    assert_eq!(
        view.introspection.signed_response_alg,
        SigningAlgorithm::Es256
    );
    let update = ClientUpdate {
        introspection: IntrospectionUpdate {
            signed_response_alg: Some(SigningAlgorithm::Rs256),
            ..Default::default()
        },
        ..ClientUpdate::default()
    };
    let view = block_on(fx.admin.update_client(&ctx(), &id, update)).unwrap();
    assert_eq!(
        view.introspection.signed_response_alg,
        SigningAlgorithm::Rs256
    );
}

#[test]
fn user_and_client_crud_and_listing() {
    let fx = Fixture::new();
    create_user(&fx, "alice");
    create_user(&fx, "bob");
    let got = block_on(fx.admin.get_user(&ctx(), &user("alice"))).unwrap();
    assert!(got.active);
    assert!(matches!(
        block_on(fx.admin.get_user(&ctx(), &user("carol"))),
        Err(AdminError::NotFound)
    ));
    block_on(fx.admin.set_user_password(
        &ctx(),
        &user("alice"),
        NewPassword::try_new(Secret::new("another password".to_owned())).unwrap(),
    ))
    .unwrap();
    block_on(fx.admin.disable_user(&ctx(), &user("bob"))).unwrap();
    assert!(
        block_on(fx.admin.enable_user(&ctx(), &user("bob")))
            .unwrap()
            .active
    );
    let page = ListPage {
        after: None,
        limit: 0,
    };
    // A limit of 0 is clamped to 1.
    let users = block_on(fx.admin.list_users(&ctx(), page)).unwrap();
    assert_eq!(users.len(), 1);
    let client = register(&fx, confidential(&ALL_GRANTS));
    let clients = block_on(fx.admin.list_clients(
        &ctx(),
        ListPage {
            after: None,
            limit: 10,
        },
    ))
    .unwrap();
    assert_eq!(clients.len(), 1);
    let view = block_on(fx.admin.update_client(
        &ctx(),
        &client.id,
        komainu_domain::ClientUpdate {
            skip_consent: Some(true),
            ..Default::default()
        },
    ))
    .unwrap();
    assert!(view.skip_consent);
    assert!(
        block_on(fx.admin.get_client(&ctx(), &client.id))
            .unwrap()
            .skip_consent
    );
    // Reads write no audit events; the audit log is empty of get/list kinds and secrets.
    let dump = format!("{:?}", fx.env.store.audit_events());
    assert!(!dump.contains(PASSWORD) && !dump.contains("another password"));
}

#[test]
fn require_pushed_authorization_requests_is_registered_and_updated_by_option() {
    let fx = Fixture::new();
    let mut input = confidential(&ALL_GRANTS);
    input.authorization.require_pushed_requests = true;
    let client = register(&fx, input);
    let get = || block_on(fx.admin.get_client(&ctx(), &client.id)).unwrap();
    assert!(get().authorization.require_pushed_requests);
    let update = |value: Option<bool>| {
        block_on(fx.admin.update_client(
            &ctx(),
            &client.id,
            komainu_domain::ClientUpdate {
                authorization: AuthorizationUpdate {
                    require_pushed_requests: value,
                    ..Default::default()
                },
                ..Default::default()
            },
        ))
        .unwrap()
    };
    // None leaves it as it is.
    assert!(update(None).authorization.require_pushed_requests);
    assert!(!update(Some(false)).authorization.require_pushed_requests);
    assert!(!get().authorization.require_pushed_requests);
    assert!(!update(None).authorization.require_pushed_requests);
    assert!(update(Some(true)).authorization.require_pushed_requests);
    assert!(get().authorization.require_pushed_requests);
}

// ---- private_key_jwt keys (F-1) ----

mod keys {
    use super::*;
    use komainu_application::{AdminError, RegisterClient};
    use komainu_domain::{ClientKeys, ClientUpdate, JwksDocument, TokenEndpointAuthMethod};

    #[test]
    fn private_key_jwt_client_has_no_secret_and_keeps_keys() {
        let fx = Fixture::new();
        let key = key_with_kid("k1");
        let registered = block_on(
            fx.admin
                .register_client(&ctx(), private_key_jwt(jwks_keys(&[&key]))),
        )
        .unwrap();
        assert!(registered.secret.is_none());
        assert_eq!(
            registered.client.auth_method,
            TokenEndpointAuthMethod::PrivateKeyJwt
        );
        assert!(matches!(registered.client.keys, Some(ClientKeys::Jwks(_))));
        // The uri form is accepted without fetching.
        let (fx, fetcher) = assertion_fixture();
        let by_uri = block_on(
            fx.admin
                .register_client(&ctx(), private_key_jwt(ClientKeys::JwksUri(jwks_uri()))),
        )
        .unwrap();
        assert!(matches!(by_uri.client.keys, Some(ClientKeys::JwksUri(_))));
        assert_eq!(fetcher.calls(&jwks_uri()), 0);
    }

    #[test]
    fn jwks_uri_is_rejected_without_a_fetcher() {
        let fx = Fixture::new();
        let err = block_on(
            fx.admin
                .register_client(&ctx(), private_key_jwt(ClientKeys::JwksUri(jwks_uri()))),
        )
        .unwrap_err();
        assert!(matches!(err, AdminError::InvalidJwks(_)), "{err:?}");
    }

    #[test]
    fn security_profile_is_registered_shown_updated_and_removed() {
        use komainu_domain::{SecurityProfile, SigningAlgorithm};
        let fx = Fixture::new();
        let key = key_with_kid("k1");
        let fapi2 = || {
            let mut v = private_key_jwt(jwks_keys(&[&key]));
            v.access_token.dpop_bound = true;
            v.access_token.signing_alg = SigningAlgorithm::Es256;
            v.introspection.signed_response_alg = SigningAlgorithm::Es256;
            v.authorization.require_pushed_requests = true;
            v.authorization.require_signed_request_object = false;
            v.authorization.response_modes = None;
            v.authorization.signed_response_alg = SigningAlgorithm::Es256;
            v.tls_client_auth_subject = None;
            v.security_profile = Some(SecurityProfile::Fapi2);
            v
        };
        let registered = block_on(fx.admin.register_client(&ctx(), fapi2())).unwrap();
        assert_eq!(
            registered.client.security_profile,
            Some(SecurityProfile::Fapi2)
        );
        let id = registered.client.id;
        let shown = block_on(fx.admin.get_client(&ctx(), &id)).unwrap();
        assert_eq!(shown.security_profile, Some(SecurityProfile::Fapi2));

        // A value that breaks the profile is refused and nothing is stored.
        let bad = {
            let mut v = fapi2();
            v.access_token.dpop_bound = false;
            v
        };
        let err = block_on(fx.admin.register_client(&ctx(), bad)).unwrap_err();
        assert!(
            matches!(err, AdminError::Invalid(DomainError::ClientInvariant(m))
                if m == "fapi2 client must have dpop_bound_access_tokens or tls_client_certificate_bound_access_tokens"),
            "{err:?}"
        );

        let remove = ClientUpdate {
            security_profile: Some(None),
            ..Default::default()
        };
        let view = block_on(fx.admin.update_client(&ctx(), &id, remove)).unwrap();
        assert_eq!(view.security_profile, None);
        assert!(view.access_token.dpop_bound);

        // A client without the profile gets it, and the omitted values are filled in.
        let plain = register_private_key_jwt(&fx, jwks_keys(&[&key]));
        let add = ClientUpdate {
            security_profile: Some(Some(SecurityProfile::Fapi2)),
            ..Default::default()
        };
        let view = block_on(fx.admin.update_client(&ctx(), &plain, add.clone())).unwrap();
        assert_eq!(view.security_profile, Some(SecurityProfile::Fapi2));
        assert!(view.access_token.dpop_bound);
        assert!(view.authorization.require_pushed_requests);
        assert_eq!(view.access_token.signing_alg, SigningAlgorithm::Es256);
        assert_eq!(
            view.introspection.signed_response_alg,
            SigningAlgorithm::Es256
        );
        let secret = register(&fx, confidential(&ALL_GRANTS)).id;
        let err = block_on(fx.admin.update_client(&ctx(), &secret, add)).unwrap_err();
        assert!(matches!(err, AdminError::Invalid(_)), "{err:?}");
    }

    #[test]
    fn secret_clients_still_get_a_secret() {
        let fx = Fixture::new();
        let r = block_on(fx.admin.register_client(&ctx(), confidential(&ALL_GRANTS))).unwrap();
        assert!(r.secret.is_some());
    }

    fn invalid(doc: String) -> RegisterClient {
        private_key_jwt(ClientKeys::Jwks(JwksDocument::try_new(doc).unwrap()))
    }

    #[test]
    fn unusable_jwks_is_rejected() {
        let fx = Fixture::new();
        let empty = r#"{"keys":[]}"#.to_owned();
        let err = block_on(fx.admin.register_client(&ctx(), invalid(empty))).unwrap_err();
        assert!(matches!(err, AdminError::InvalidJwks(_)), "{err:?}");
        let many: Vec<_> = (0..11).map(|i| key_with_kid(&format!("k{i}"))).collect();
        let refs: Vec<_> = many.iter().collect();
        let err =
            block_on(fx.admin.register_client(&ctx(), invalid(jwks_json(&refs)))).unwrap_err();
        assert!(matches!(err, AdminError::InvalidJwks(_)), "{err:?}");
        let ten = &refs[..10];
        block_on(fx.admin.register_client(&ctx(), invalid(jwks_json(ten)))).unwrap();
    }

    #[test]
    fn update_replaces_and_validates_keys() {
        let fx = Fixture::new();
        let key = key_with_kid("k1");
        let id = register_private_key_jwt(&fx, jwks_keys(&[&key]));
        let next = key_with_kid("k2");
        let update = |keys| ClientUpdate {
            keys: Some(keys),
            ..ClientUpdate::default()
        };
        let view = block_on(
            fx.admin
                .update_client(&ctx(), &id, update(jwks_keys(&[&next]))),
        )
        .unwrap();
        assert!(matches!(view.keys, Some(ClientKeys::Jwks(_))));
        let bad = ClientKeys::Jwks(JwksDocument::try_new(r#"{"keys":[]}"#.to_owned()).unwrap());
        let err = block_on(fx.admin.update_client(&ctx(), &id, update(bad))).unwrap_err();
        assert!(matches!(err, AdminError::InvalidJwks(_)));
    }
}

// ---- trusted issuers (F-8, F-9) ----

mod issuers {
    use super::*;
    use komainu_application::RegisterIssuer;
    use komainu_domain::{
        ClientKeys, ExternalSubject, IssuerId, IssuerStatus, TrustedIssuerUpdate,
    };
    use std::collections::BTreeSet;

    const IDP: &str = "https://idp.example.com";

    fn issuer_id(id: &str) -> IssuerId {
        IssuerId::try_new(id.to_owned()).unwrap()
    }

    fn register_input(fx: &Fixture, id: &str) -> RegisterIssuer {
        let client = register(
            fx,
            confidential(&[GrantType::AuthorizationCode, GrantType::JwtBearer]),
        );
        let key = key_with_kid("k");
        RegisterIssuer {
            id: issuer_id(id),
            keys: ClientKeys::Jwks(
                komainu_domain::JwksDocument::try_new(jwks_json(&[&key])).unwrap(),
            ),
            allowed_clients: [client.id].into(),
            software_statements_allowed: false,
        }
    }

    fn page(limit: u32) -> ListPage<IssuerId> {
        ListPage { after: None, limit }
    }

    fn kinds(fx: &Fixture) -> Vec<&'static str> {
        fx.env
            .store
            .audit_events()
            .iter()
            .map(|e| e.kind.as_str())
            .filter(|k| k.starts_with("issuer."))
            .collect()
    }

    #[test]
    fn register_update_disable_enable_and_audit() {
        let fx = Fixture::new();
        let input = register_input(&fx, IDP);
        let view = block_on(fx.admin.register_issuer(&ctx(), input.clone())).unwrap();
        assert_eq!(view.status, IssuerStatus::Active);
        assert_eq!(view.allowed_clients, input.allowed_clients);
        let id = issuer_id(IDP);
        let other = register(
            &fx,
            confidential(&[GrantType::AuthorizationCode, GrantType::JwtBearer]),
        );
        let updated = block_on(fx.admin.update_issuer(
            &ctx(),
            &id,
            TrustedIssuerUpdate {
                allowed_clients: Some([other.id.clone()].into()),
                ..Default::default()
            },
        ))
        .unwrap();
        assert_eq!(updated.allowed_clients, BTreeSet::from([other.id]));
        assert_eq!(
            block_on(fx.admin.disable_issuer(&ctx(), &id))
                .unwrap()
                .status,
            IssuerStatus::Disabled
        );
        assert_eq!(
            block_on(fx.admin.enable_issuer(&ctx(), &id))
                .unwrap()
                .status,
            IssuerStatus::Active
        );
        assert_eq!(
            kinds(&fx),
            [
                "issuer.registered",
                "issuer.updated",
                "issuer.disabled",
                "issuer.enabled"
            ]
        );
        let event = fx
            .env
            .store
            .audit_events()
            .into_iter()
            .find(|e| e.kind == AuditKind::IssuerRegistered)
            .unwrap();
        assert_eq!(event.actor, AuditActor::Admin);
        assert_eq!(event.details["issuer"], IDP);
        assert!(block_on(fx.admin.get_issuer(&ctx(), &id)).is_ok());
        assert!(matches!(
            block_on(
                fx.admin
                    .get_issuer(&ctx(), &issuer_id("https://nope.example.com"))
            ),
            Err(AdminError::NotFound)
        ));
    }

    #[test]
    fn unknown_client_invalid_jwks_and_duplicates_are_rejected() {
        let fx = Fixture::new();
        let mut input = register_input(&fx, IDP);
        let missing = komainu_domain::ClientId::try_new("ghost".to_owned()).unwrap();
        let mut unknown = input.clone();
        unknown.allowed_clients.insert(missing.clone());
        assert!(matches!(
            block_on(fx.admin.register_issuer(&ctx(), unknown)),
            Err(AdminError::UnknownClient(id)) if id == missing
        ));
        let update_unknown = block_on(fx.admin.update_issuer(
            &ctx(),
            &issuer_id(IDP),
            TrustedIssuerUpdate::default(),
        ));
        assert!(matches!(update_unknown, Err(AdminError::NotFound)));
        let bad = input.clone();
        let mut bad_jwks = bad;
        bad_jwks.keys = ClientKeys::Jwks(
            komainu_domain::JwksDocument::try_new(r#"{"keys":[]}"#.to_owned()).unwrap(),
        );
        assert!(matches!(
            block_on(fx.admin.register_issuer(&ctx(), bad_jwks)),
            Err(AdminError::InvalidJwks(_))
        ));
        assert!(kinds(&fx).is_empty());
        block_on(fx.admin.register_issuer(&ctx(), input.clone())).unwrap();
        assert!(matches!(
            block_on(fx.admin.register_issuer(&ctx(), input.clone())),
            Err(AdminError::Conflict)
        ));
        // Update checks client existence too.
        input.allowed_clients.insert(missing.clone());
        let err = block_on(fx.admin.update_issuer(
            &ctx(),
            &issuer_id(IDP),
            TrustedIssuerUpdate {
                allowed_clients: Some(input.allowed_clients),
                ..Default::default()
            },
        ));
        assert!(matches!(err, Err(AdminError::UnknownClient(_))));
        // No allowed clients is a domain error.
        let none = block_on(fx.admin.update_issuer(
            &ctx(),
            &issuer_id(IDP),
            TrustedIssuerUpdate {
                allowed_clients: Some(BTreeSet::new()),
                ..Default::default()
            },
        ));
        assert!(matches!(none, Err(AdminError::Invalid(_))));
    }

    #[test]
    fn jwks_uri_is_registered_and_changed_without_fetching() {
        let (fx, fetcher) = assertion_fixture();
        let uri = |path: &str| komainu_domain::JwksUri::try_new(format!("{IDP}/{path}")).unwrap();
        let keys_update = |keys| TrustedIssuerUpdate {
            keys: Some(keys),
            ..Default::default()
        };
        let mut input = register_input(&fx, IDP);
        let inline = input.keys.clone();
        input.keys = ClientKeys::JwksUri(uri("jwks"));
        let view = block_on(fx.admin.register_issuer(&ctx(), input.clone())).unwrap();
        assert_eq!(view.keys, input.keys);
        for keys in [inline, ClientKeys::JwksUri(uri("other"))] {
            let view = block_on(fx.admin.update_issuer(
                &ctx(),
                &issuer_id(IDP),
                keys_update(keys.clone()),
            ))
            .unwrap();
            assert_eq!(view.keys, keys);
            let shown = block_on(fx.admin.get_issuer(&ctx(), &issuer_id(IDP))).unwrap();
            assert_eq!(shown.keys, keys);
        }
        assert_eq!(fetcher.calls(&uri("jwks")), 0);
        assert_eq!(fetcher.calls(&uri("other")), 0);
    }

    #[test]
    fn jwks_uri_needs_a_fetcher() {
        let fx = Fixture::new();
        let uri =
            ClientKeys::JwksUri(komainu_domain::JwksUri::try_new(format!("{IDP}/jwks")).unwrap());
        let input = register_input(&fx, IDP);
        let mut by_uri = input.clone();
        by_uri.keys = uri.clone();
        assert!(matches!(
            block_on(fx.admin.register_issuer(&ctx(), by_uri)),
            Err(AdminError::InvalidJwks(_))
        ));
        block_on(fx.admin.register_issuer(&ctx(), input)).unwrap();
        let update = TrustedIssuerUpdate {
            keys: Some(uri),
            ..Default::default()
        };
        assert!(matches!(
            block_on(fx.admin.update_issuer(&ctx(), &issuer_id(IDP), update)),
            Err(AdminError::InvalidJwks(_))
        ));
    }

    #[test]
    fn list_issuers_clamps_the_limit() {
        let fx = Fixture::new();
        for id in ["https://a.example.com", "https://b.example.com"] {
            block_on(fx.admin.register_issuer(&ctx(), register_input(&fx, id))).unwrap();
        }
        assert_eq!(
            block_on(fx.admin.list_issuers(&ctx(), page(0)))
                .unwrap()
                .len(),
            1
        );
        let all = block_on(fx.admin.list_issuers(&ctx(), page(100))).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, issuer_id("https://a.example.com"));
        let after = ListPage {
            after: Some(issuer_id("https://a.example.com")),
            limit: 100,
        };
        assert_eq!(
            block_on(fx.admin.list_issuers(&ctx(), after))
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn subject_mappings_are_upserted_listed_and_removed() {
        let fx = Fixture::new();
        block_on(fx.admin.register_issuer(&ctx(), register_input(&fx, IDP))).unwrap();
        create_user(&fx, "alice");
        create_user(&fx, "bob");
        let id = issuer_id(IDP);
        let sub = |s: &str| ExternalSubject::try_new(s.to_owned()).unwrap();
        let first = block_on(
            fx.admin
                .map_subject(&ctx(), &id, sub("u-1"), &user("alice")),
        )
        .unwrap();
        assert_eq!(first.username, user("alice"));
        // Re-mapping overwrites.
        let second = block_on(fx.admin.map_subject(&ctx(), &id, sub("u-1"), &user("bob"))).unwrap();
        assert_ne!(first.user_id, second.user_id);
        let page = ListPage {
            after: None,
            limit: 100,
        };
        let list = block_on(fx.admin.list_subject_mappings(&ctx(), &id, page)).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].username, user("bob"));
        // Unknown issuer / user.
        assert!(matches!(
            block_on(fx.admin.map_subject(
                &ctx(),
                &issuer_id("https://x.example.com"),
                sub("u"),
                &user("bob")
            )),
            Err(AdminError::NotFound)
        ));
        assert!(matches!(
            block_on(
                fx.admin
                    .map_subject(&ctx(), &id, sub("u-2"), &user("ghost"))
            ),
            Err(AdminError::NotFound)
        ));
        block_on(fx.admin.unmap_subject(&ctx(), &id, &sub("u-1"))).unwrap();
        assert!(matches!(
            block_on(fx.admin.unmap_subject(&ctx(), &id, &sub("u-1"))),
            Err(AdminError::NotFound)
        ));
        let events = fx.env.store.audit_events();
        let mapped = events
            .iter()
            .filter(|e| e.kind == AuditKind::SubjectMapped)
            .count();
        let unmapped = events
            .iter()
            .filter(|e| e.kind == AuditKind::SubjectUnmapped)
            .count();
        assert_eq!((mapped, unmapped), (2, 1));
        let ev = events
            .iter()
            .find(|e| e.kind == AuditKind::SubjectUnmapped)
            .unwrap();
        assert_eq!(ev.details["issuer"], IDP);
        assert_eq!(ev.details["subject"], "u-1");
    }
}

fn resource(value: &str) -> ResourceUri {
    ResourceUri::try_new(value).unwrap()
}

fn signing_fixture(algorithms: Vec<SigningAlgorithm>) -> Fixture {
    let signing = SigningConfig::new(algorithms, SigningPolicy::default()).unwrap();
    Fixture::with_env(TestEnv::new(config()).with_signing(signing))
}

fn jwt_input(alg: SigningAlgorithm) -> komainu_application::RegisterClient {
    let mut input = confidential(&[GrantType::AuthorizationCode]);
    input.access_token.format = AccessTokenFormat::Jwt;
    input.access_token.audiences = vec![resource("https://api.example")];
    input.access_token.signing_alg = alg;
    input
}

#[test]
fn jwt_client_is_registered_and_read_back_when_its_algorithm_is_enabled() {
    let fx = signing_fixture(vec![SigningAlgorithm::Rs256]);
    let id = block_on(
        fx.admin
            .register_client(&ctx(), jwt_input(SigningAlgorithm::Rs256)),
    )
    .unwrap()
    .client
    .id;
    let view = block_on(fx.admin.get_client(&ctx(), &id)).unwrap();
    assert_eq!(view.access_token.format, AccessTokenFormat::Jwt);
    assert_eq!(
        view.access_token.audiences,
        vec![resource("https://api.example")]
    );
    assert_eq!(view.access_token.signing_alg, SigningAlgorithm::Rs256);
}

#[test]
fn jwt_client_with_a_disabled_algorithm_is_rejected() {
    let fx = signing_fixture(vec![SigningAlgorithm::Rs256]);
    let err = block_on(
        fx.admin
            .register_client(&ctx(), jwt_input(SigningAlgorithm::Es256)),
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            AdminError::AccessTokenAlgorithmNotEnabled(SigningAlgorithm::Es256)
        ),
        "{err:?}"
    );
    assert!(fx.env.store.state().clients.is_empty());
}

#[test]
fn jwt_client_without_signing_is_rejected_but_opaque_is_not() {
    let fx = Fixture::new();
    let err = block_on(
        fx.admin
            .register_client(&ctx(), jwt_input(SigningAlgorithm::Rs256)),
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            AdminError::AccessTokenAlgorithmNotEnabled(SigningAlgorithm::Rs256)
        ),
        "{err:?}"
    );
    block_on(
        fx.admin
            .register_client(&ctx(), confidential(&[GrantType::AuthorizationCode])),
    )
    .unwrap();
}

#[test]
fn an_opaque_client_becomes_jwt_only_when_signing_is_enabled() {
    let to_jwt = ClientUpdate {
        access_token: AccessTokenUpdate {
            format: Some(AccessTokenFormat::Jwt),
            audiences: Some(vec![resource("https://api.example")]),
            ..Default::default()
        },
        ..ClientUpdate::default()
    };
    let fx = signing_fixture(vec![SigningAlgorithm::Rs256]);
    let id = block_on(
        fx.admin
            .register_client(&ctx(), confidential(&[GrantType::AuthorizationCode])),
    )
    .unwrap()
    .client
    .id;
    let view = block_on(fx.admin.update_client(&ctx(), &id, to_jwt.clone())).unwrap();
    assert_eq!(view.access_token.format, AccessTokenFormat::Jwt);

    let fx = Fixture::new();
    let id = block_on(
        fx.admin
            .register_client(&ctx(), confidential(&[GrantType::AuthorizationCode])),
    )
    .unwrap()
    .client
    .id;
    let before = block_on(fx.admin.get_client(&ctx(), &id)).unwrap();
    let err = block_on(fx.admin.update_client(&ctx(), &id, to_jwt)).unwrap_err();
    assert!(
        matches!(err, AdminError::AccessTokenAlgorithmNotEnabled(_)),
        "{err:?}"
    );
    let after = block_on(fx.admin.get_client(&ctx(), &id)).unwrap();
    assert_eq!(after.access_token.format, before.access_token.format);
    assert_eq!(after.access_token.audiences, before.access_token.audiences);
    assert!(after.access_token.audiences.is_empty());
    assert_eq!(after.updated_at, before.updated_at);
}

#[test]
fn disabled_algorithm_listing_returns_only_jwt_clients_with_a_disabled_algorithm() {
    let fx = signing_fixture(vec![SigningAlgorithm::Rs256]);
    let base_id = block_on(
        fx.admin
            .register_client(&ctx(), confidential(&[GrantType::AuthorizationCode])),
    )
    .unwrap()
    .client
    .id;
    let base = fx.env.store.state().clients[&base_id].clone();
    let record = |id: &str, format, alg| {
        let mut r = base.clone();
        r.id = komainu_domain::ClientId::try_new(id.to_owned()).unwrap();
        r.access_token.format = format;
        if format == AccessTokenFormat::Jwt {
            r.access_token.audiences = vec![resource("https://api.example")];
        }
        r.access_token.signing_alg = alg;
        r
    };
    let records = [
        record("c-es", AccessTokenFormat::Jwt, SigningAlgorithm::Es256),
        record("c-rs", AccessTokenFormat::Jwt, SigningAlgorithm::Rs256),
        record(
            "c-opaque",
            AccessTokenFormat::Opaque,
            SigningAlgorithm::Es256,
        ),
    ];
    block_on(async {
        let mut uow = fx.env.store.begin().await.unwrap();
        for r in records {
            uow.clients().insert(&Client::from_record(r)).await.unwrap();
        }
        uow.commit().await.unwrap();
    });
    let found = block_on(fx.admin.clients_with_disabled_access_token_alg(&ctx())).unwrap();
    let found: Vec<_> = found
        .into_iter()
        .map(|(id, alg)| (id.as_inner().to_string(), alg))
        .collect();
    assert_eq!(found, vec![("c-es".to_owned(), SigningAlgorithm::Es256)]);
}

fn introspection_input(
    alg: SigningAlgorithm,
    allowed: bool,
) -> komainu_application::RegisterClient {
    let mut input = confidential(&ALL_GRANTS);
    input.introspection.allowed = allowed;
    input.introspection.signed_response_alg = alg;
    if allowed {
        input.introspection.resources = vec![resource("https://api.example")];
    }
    input
}

fn is_introspection_alg_error(err: &AdminError, alg: SigningAlgorithm) -> bool {
    matches!(err, AdminError::IntrospectionAlgorithmNotEnabled(a) if *a == alg)
}

fn register_introspection(fx: &Fixture, alg: SigningAlgorithm, allowed: bool) -> ClientId {
    block_on(
        fx.admin
            .register_client(&ctx(), introspection_input(alg, allowed)),
    )
    .unwrap()
    .client
    .id
}

/// Stores several clients directly, as if registered before the check existed. Side effect:
/// it first registers one base client (`ES256`, introspection not allowed) to copy from.
fn store_introspection_clients(fx: &Fixture, specs: &[(&str, SigningAlgorithm, bool)]) {
    let base_id = register_introspection(fx, SigningAlgorithm::Es256, false);
    let base = fx.env.store.state().clients[&base_id].clone();
    block_on(async {
        let mut uow = fx.env.store.begin().await.unwrap();
        for (id, alg, allowed) in specs {
            let mut r = base.clone();
            r.id = ClientId::try_new((*id).to_owned()).unwrap();
            r.introspection.allowed = *allowed;
            r.introspection.signed_response_alg = *alg;
            r.introspection.resources = if *allowed {
                vec![resource("https://api.example")]
            } else {
                Vec::new()
            };
            uow.clients().insert(&Client::from_record(r)).await.unwrap();
        }
        uow.commit().await.unwrap();
    });
}

#[test]
fn client_scans_read_every_page_of_a_thousand() {
    let fx = signing_fixture(vec![SigningAlgorithm::Es256]);
    let ids: Vec<String> = (0..1001).map(|i| format!("c-{i:04}")).collect();
    // The first id (page 1) and the last one (the only one on page 2) have a disabled algorithm.
    let specs: Vec<(&str, SigningAlgorithm, bool)> = ids
        .iter()
        .map(|id| {
            let alg = if id == "c-0000" || id == "c-1000" {
                SigningAlgorithm::Rs256
            } else {
                SigningAlgorithm::Es256
            };
            (id.as_str(), alg, true)
        })
        .collect();
    store_introspection_clients(&fx, &specs);
    let found = block_on(fx.admin.introspection_clients_with_disabled_alg(&ctx())).unwrap();
    let found: Vec<_> = found
        .into_iter()
        .map(|(id, alg)| (id.as_inner().to_string(), alg))
        .collect();
    assert_eq!(
        found,
        vec![
            ("c-0000".to_owned(), SigningAlgorithm::Rs256),
            ("c-1000".to_owned(), SigningAlgorithm::Rs256),
        ]
    );
}

#[test]
fn introspection_client_with_a_disabled_algorithm_is_rejected_at_registration() {
    let fx = signing_fixture(vec![SigningAlgorithm::Es256]);
    let before = fx.env.store.audit_events().len();
    let err = block_on(
        fx.admin
            .register_client(&ctx(), introspection_input(SigningAlgorithm::Rs256, true)),
    )
    .unwrap_err();
    assert!(
        is_introspection_alg_error(&err, SigningAlgorithm::Rs256),
        "{err:?}"
    );
    assert!(
        block_on(fx.admin.list_clients(
            &ctx(),
            ListPage {
                after: None,
                limit: 10
            }
        ))
        .unwrap()
        .is_empty()
    );
    assert_eq!(fx.env.store.audit_events().len(), before);

    register_introspection(&fx, SigningAlgorithm::Es256, true);
}

#[test]
fn updating_an_introspection_client_to_a_disabled_algorithm_is_rejected() {
    let fx = signing_fixture(vec![SigningAlgorithm::Es256]);
    let id = register_introspection(&fx, SigningAlgorithm::Es256, true);
    let err = block_on(fx.admin.update_client(
        &ctx(),
        &id,
        ClientUpdate {
            introspection: IntrospectionUpdate {
                signed_response_alg: Some(SigningAlgorithm::Rs256),
                ..Default::default()
            },
            ..ClientUpdate::default()
        },
    ))
    .unwrap_err();
    assert!(
        is_introspection_alg_error(&err, SigningAlgorithm::Rs256),
        "{err:?}"
    );
    let view = block_on(fx.admin.get_client(&ctx(), &id)).unwrap();
    assert_eq!(
        view.introspection.signed_response_alg,
        SigningAlgorithm::Es256
    );
}

#[test]
fn allowing_introspection_checks_the_algorithm() {
    let fx = signing_fixture(vec![SigningAlgorithm::Es256]);
    let id = register_introspection(&fx, SigningAlgorithm::Rs256, false);
    let allow = ClientUpdate {
        introspection: IntrospectionUpdate {
            allowed: Some(true),
            resources: Some(vec![resource("https://api.example")]),
            ..Default::default()
        },
        ..ClientUpdate::default()
    };
    let err = block_on(fx.admin.update_client(&ctx(), &id, allow.clone())).unwrap_err();
    assert!(
        is_introspection_alg_error(&err, SigningAlgorithm::Rs256),
        "{err:?}"
    );
    let view = block_on(fx.admin.get_client(&ctx(), &id)).unwrap();
    assert!(!view.introspection.allowed);

    let fixed = ClientUpdate {
        introspection: IntrospectionUpdate {
            signed_response_alg: Some(SigningAlgorithm::Es256),
            ..allow.introspection.clone()
        },
        ..allow
    };
    let view = block_on(fx.admin.update_client(&ctx(), &id, fixed)).unwrap();
    assert!(view.introspection.allowed);
    assert_eq!(
        view.introspection.signed_response_alg,
        SigningAlgorithm::Es256
    );
}

#[test]
fn a_stored_mismatch_blocks_unrelated_updates_until_fixed() {
    let fx = signing_fixture(vec![SigningAlgorithm::Es256]);
    store_introspection_clients(&fx, &[("c-rs", SigningAlgorithm::Rs256, true)]);
    let id = ClientId::try_new("c-rs".to_owned()).unwrap();
    let rename = ClientUpdate {
        name: Some(ClientName::try_new("Renamed".to_owned()).unwrap()),
        ..ClientUpdate::default()
    };
    let err = block_on(fx.admin.update_client(&ctx(), &id, rename.clone())).unwrap_err();
    assert!(
        is_introspection_alg_error(&err, SigningAlgorithm::Rs256),
        "{err:?}"
    );
    let view = block_on(fx.admin.get_client(&ctx(), &id)).unwrap();
    assert_eq!(view.name.as_inner(), "Example App");

    let fix_alg = ClientUpdate {
        introspection: IntrospectionUpdate {
            signed_response_alg: Some(SigningAlgorithm::Es256),
            ..Default::default()
        },
        ..rename.clone()
    };
    block_on(fx.admin.update_client(&ctx(), &id, fix_alg)).unwrap();
    let view = block_on(fx.admin.get_client(&ctx(), &id)).unwrap();
    assert_eq!(view.name.as_inner(), "Renamed");
    assert_eq!(
        view.introspection.signed_response_alg,
        SigningAlgorithm::Es256
    );

    store_introspection_clients(&fx, &[("c-rs2", SigningAlgorithm::Rs256, true)]);
    let id = ClientId::try_new("c-rs2".to_owned()).unwrap();
    let turn_off = ClientUpdate {
        introspection: IntrospectionUpdate {
            allowed: Some(false),
            resources: Some(Vec::new()),
            ..Default::default()
        },
        ..rename
    };
    block_on(fx.admin.update_client(&ctx(), &id, turn_off)).unwrap();
}

#[test]
fn introspection_algorithm_is_not_checked_without_signing() {
    let fx = Fixture::new();
    let id = register_introspection(&fx, SigningAlgorithm::Rs256, true);
    let set = |alg| ClientUpdate {
        introspection: IntrospectionUpdate {
            signed_response_alg: Some(alg),
            ..Default::default()
        },
        ..ClientUpdate::default()
    };
    block_on(
        fx.admin
            .update_client(&ctx(), &id, set(SigningAlgorithm::Es256)),
    )
    .unwrap();
    block_on(
        fx.admin
            .update_client(&ctx(), &id, set(SigningAlgorithm::Rs256)),
    )
    .unwrap();
    register_introspection(&fx, SigningAlgorithm::Es256, true);
}

#[test]
fn introspection_algorithm_is_not_checked_for_a_client_that_cannot_introspect() {
    let fx = signing_fixture(vec![SigningAlgorithm::Es256]);
    let id = register_introspection(&fx, SigningAlgorithm::Rs256, false);
    let rename = ClientUpdate {
        name: Some(ClientName::try_new("Renamed".to_owned()).unwrap()),
        ..ClientUpdate::default()
    };
    block_on(fx.admin.update_client(&ctx(), &id, rename)).unwrap();
}

#[test]
fn introspection_disabled_algorithm_listing_returns_only_introspection_clients() {
    let specs = [
        ("c-es", SigningAlgorithm::Es256, true),
        ("c-rs", SigningAlgorithm::Rs256, true),
        ("c-off", SigningAlgorithm::Rs256, false),
    ];
    let fx = signing_fixture(vec![SigningAlgorithm::Es256]);
    store_introspection_clients(&fx, &specs);
    let found = block_on(fx.admin.introspection_clients_with_disabled_alg(&ctx())).unwrap();
    let found: Vec<_> = found
        .into_iter()
        .map(|(id, alg)| (id.as_inner().to_string(), alg))
        .collect();
    assert_eq!(found, vec![("c-rs".to_owned(), SigningAlgorithm::Rs256)]);

    let fx = Fixture::new();
    store_introspection_clients(&fx, &specs);
    let found = block_on(fx.admin.introspection_clients_with_disabled_alg(&ctx())).unwrap();
    assert!(found.is_empty());
}

fn private_use() -> RedirectUri {
    RedirectUri::try_new("com.example.app:/cb".to_owned()).unwrap()
}

fn is_invalid(err: &AdminError, message: &str) -> bool {
    matches!(err, AdminError::Invalid(DomainError::ClientInvariant(m)) if *m == message)
}

#[test]
fn private_use_redirect_uri_requires_the_flag() {
    const MESSAGE: &str = "private-use redirect_uri schemes are not allowed";
    let fx = Fixture::with_config(config().with_allow_public_clients(true));
    let mut input = public(&[GrantType::AuthorizationCode]);
    input.redirect_uris = vec![private_use()];
    let err = block_on(fx.admin.register_client(&ctx(), input)).unwrap_err();
    assert!(is_invalid(&err, MESSAGE), "{err:?}");

    let id = block_on(
        fx.admin
            .register_client(&ctx(), public(&[GrantType::AuthorizationCode])),
    )
    .unwrap()
    .client
    .id;
    let update = ClientUpdate {
        redirect_uris: Some(vec![private_use()]),
        ..ClientUpdate::default()
    };
    let err = block_on(fx.admin.update_client(&ctx(), &id, update)).unwrap_err();
    assert!(is_invalid(&err, MESSAGE), "{err:?}");
    let view = block_on(fx.admin.get_client(&ctx(), &id)).unwrap();
    assert_eq!(
        view.redirect_uris,
        vec![RedirectUri::try_new(REDIRECT.to_owned()).unwrap()]
    );
}

#[test]
fn update_without_redirect_uris_keeps_private_use_clients_editable() {
    let fx = Fixture::with_config(config().with_allow_public_clients(true));
    let id = insert_dynamic_client(&fx, "dyn", "com.example.app:/cb");
    let update = ClientUpdate {
        name: Some(ClientName::try_new("Renamed".to_owned()).unwrap()),
        ..ClientUpdate::default()
    };
    let view = block_on(fx.admin.update_client(&ctx(), &id, update)).unwrap();
    assert_eq!(view.name.as_inner(), "Renamed");
}

#[test]
fn confidential_private_use_redirect_uri_keeps_its_error() {
    for allow in [false, true] {
        let fx = Fixture::with_config(
            config()
                .with_allow_public_clients(true)
                .with_allow_private_use_redirect_schemes(allow),
        );
        let mut input = confidential(&[GrantType::AuthorizationCode]);
        input.redirect_uris = vec![private_use()];
        let err = block_on(fx.admin.register_client(&ctx(), input)).unwrap_err();
        assert!(
            is_invalid(&err, "redirect_uri scheme or host is not allowed"),
            "{err:?}"
        );
    }
}

#[test]
fn register_client_takes_the_given_client_id() {
    use komainu_domain::ClientId;
    let fx = Fixture::new();
    let id = ClientId::try_new("https://wallet.example/product".to_owned()).unwrap();
    let mut input = confidential(&ALL_GRANTS);
    input.client_id = Some(id.clone());
    let registered = block_on(fx.admin.register_client(&ctx(), input)).unwrap();
    assert_eq!(registered.client.id, id);
    assert_eq!(
        registered.client.origin,
        komainu_domain::ClientOrigin::Admin
    );
    // The same client_id again is a conflict.
    let mut again = confidential(&ALL_GRANTS);
    again.client_id = Some(id);
    assert!(matches!(
        block_on(fx.admin.register_client(&ctx(), again)),
        Err(AdminError::Conflict)
    ));
    // Without one, a new id is made.
    let other = block_on(fx.admin.register_client(&ctx(), confidential(&ALL_GRANTS))).unwrap();
    assert_ne!(other.client.id, registered.client.id);
}

#[test]
fn resource_server_registry_lifecycle_and_audit() {
    use komainu_application::{RegisterResourceServer, UpdateResourceServer};
    use komainu_domain::{ClientKeys, JweAlgorithm, JweEncryption, JweSettings, JwksDocument};

    const JWKS: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]}"#;
    let fx = Fixture::new();
    let uri = "https://rs.example.org";
    let input = |alg| RegisterResourceServer {
        uri: uri.to_owned(),
        keys: ClientKeys::Jwks(JwksDocument::try_new(JWKS.to_owned()).unwrap()),
        alg,
        enc: JweEncryption::A128Gcm,
    };
    let kinds = || -> Vec<String> {
        fx.env
            .store
            .audit_events()
            .iter()
            .map(|e| e.kind.as_str().to_owned())
            .filter(|k| k.starts_with("resource_server."))
            .collect()
    };
    // An RSA algorithm cannot use an EC key.
    assert!(matches!(
        block_on(
            fx.admin
                .register_resource_server(&ctx(), input(JweAlgorithm::RsaOaep256))
        ),
        Err(AdminError::InvalidJwks(_))
    ));
    let mut bad = input(JweAlgorithm::EcdhEs);
    bad.uri = "not a uri".to_owned();
    assert!(matches!(
        block_on(fx.admin.register_resource_server(&ctx(), bad)),
        Err(AdminError::Invalid(_))
    ));
    assert!(kinds().is_empty());
    block_on(
        fx.admin
            .register_resource_server(&ctx(), input(JweAlgorithm::EcdhEs)),
    )
    .unwrap();
    assert!(matches!(
        block_on(
            fx.admin
                .register_resource_server(&ctx(), input(JweAlgorithm::EcdhEs))
        ),
        Err(AdminError::Conflict)
    ));
    let rs_uri = ResourceUri::try_new(uri).unwrap();
    // The final pair is checked on update too.
    assert!(matches!(
        block_on(fx.admin.update_resource_server(
            &ctx(),
            &rs_uri,
            UpdateResourceServer {
                keys: None,
                encryption: Some(JweSettings {
                    alg: JweAlgorithm::RsaOaep256,
                    enc: JweEncryption::A128Gcm
                }),
            }
        )),
        Err(AdminError::InvalidJwks(_))
    ));
    let updated = block_on(fx.admin.update_resource_server(
        &ctx(),
        &rs_uri,
        UpdateResourceServer {
            keys: None,
            encryption: Some(JweSettings {
                alg: JweAlgorithm::EcdhEsA256Kw,
                enc: JweEncryption::A256Gcm,
            }),
        },
    ))
    .unwrap();
    assert_eq!(updated.encryption.enc, JweEncryption::A256Gcm);
    let page = ListPage {
        after: None,
        limit: 10,
    };
    assert_eq!(
        block_on(fx.admin.list_resource_servers(&ctx(), page))
            .unwrap()
            .len(),
        1
    );
    block_on(fx.admin.remove_resource_server(&ctx(), &rs_uri)).unwrap();
    assert!(matches!(
        block_on(fx.admin.get_resource_server(&ctx(), &rs_uri)),
        Err(AdminError::NotFound)
    ));
    assert!(matches!(
        block_on(fx.admin.remove_resource_server(&ctx(), &rs_uri)),
        Err(AdminError::NotFound)
    ));
    assert_eq!(
        kinds(),
        [
            "resource_server.registered",
            "resource_server.updated",
            "resource_server.removed"
        ]
    );
    assert!(!format!("{:?}", fx.env.store.audit_events()).contains("MKBCTNIc"));
}

fn jwt_response_input(alg: SigningAlgorithm) -> komainu_application::RegisterClient {
    let mut input = confidential(&[GrantType::AuthorizationCode]);
    input.authorization.response_modes = Some(vec![komainu_domain::ResponseMode::Jwt]);
    input.authorization.signed_response_alg = alg;
    input
}

#[test]
fn jwt_response_mode_needs_an_enabled_authorization_response_algorithm() {
    let not_enabled = |err: AdminError, alg| {
        assert!(
            matches!(&err, AdminError::AuthorizationResponseAlgorithmNotEnabled(a) if *a == alg),
            "{err:?}"
        );
    };
    // Signing is off.
    let fx = Fixture::new();
    let err = block_on(
        fx.admin
            .register_client(&ctx(), jwt_response_input(SigningAlgorithm::Es256)),
    )
    .unwrap_err();
    not_enabled(err, SigningAlgorithm::Es256);
    assert!(fx.env.store.state().clients.is_empty());

    // The algorithm is not enabled; ES256 is.
    let fx = signing_fixture(vec![SigningAlgorithm::Es256]);
    let err = block_on(
        fx.admin
            .register_client(&ctx(), jwt_response_input(SigningAlgorithm::Rs256)),
    )
    .unwrap_err();
    not_enabled(err, SigningAlgorithm::Rs256);
    assert!(fx.env.store.state().clients.is_empty());
    let view = block_on(
        fx.admin
            .register_client(&ctx(), jwt_response_input(SigningAlgorithm::Es256)),
    )
    .unwrap()
    .client;
    assert_eq!(
        view.authorization.response_modes,
        Some(vec![komainu_domain::ResponseMode::Jwt])
    );
    assert_eq!(
        view.authorization.signed_response_alg,
        SigningAlgorithm::Es256
    );
}

#[test]
fn updating_a_client_to_jwt_is_refused_when_signing_is_off() {
    let fx = Fixture::new();
    let id = block_on(
        fx.admin
            .register_client(&ctx(), confidential(&[GrantType::AuthorizationCode])),
    )
    .unwrap()
    .client
    .id;
    let err = block_on(fx.admin.update_client(
        &ctx(),
        &id,
        ClientUpdate {
            authorization: AuthorizationUpdate {
                response_modes: Some(Some(vec![komainu_domain::ResponseMode::Jwt])),
                ..Default::default()
            },
            ..ClientUpdate::default()
        },
    ))
    .unwrap_err();
    assert!(
        matches!(err, AdminError::AuthorizationResponseAlgorithmNotEnabled(_)),
        "{err:?}"
    );
    let view = block_on(fx.admin.get_client(&ctx(), &id)).unwrap();
    assert_eq!(view.authorization.response_modes, None);
}

fn store_response_clients(
    fx: &Fixture,
    specs: &[(
        &str,
        Option<Vec<komainu_domain::ResponseMode>>,
        SigningAlgorithm,
    )],
) {
    let base_id = block_on(
        fx.admin
            .register_client(&ctx(), confidential(&[GrantType::AuthorizationCode])),
    )
    .unwrap()
    .client
    .id;
    let base = fx.env.store.state().clients[&base_id].clone();
    block_on(async {
        let mut uow = fx.env.store.begin().await.unwrap();
        for (id, modes, alg) in specs {
            let mut r = base.clone();
            r.id = ClientId::try_new((*id).to_owned()).unwrap();
            r.authorization.response_modes = modes.clone();
            r.authorization.signed_response_alg = *alg;
            uow.clients().insert(&Client::from_record(r)).await.unwrap();
        }
        uow.commit().await.unwrap();
    });
}

#[test]
fn clients_with_disabled_authorization_response_alg_lists_declared_jwt_clients() {
    use komainu_domain::ResponseMode::{Jwt, Query, QueryJwt};
    let specs = [
        ("c-es", Some(vec![Jwt]), SigningAlgorithm::Es256),
        ("c-rs", Some(vec![Query, QueryJwt]), SigningAlgorithm::Rs256),
        ("c-query", Some(vec![Query]), SigningAlgorithm::Rs256),
        ("c-any", None, SigningAlgorithm::Rs256),
    ];
    let listed = |fx: &Fixture| -> Vec<(String, SigningAlgorithm)> {
        block_on(
            fx.admin
                .clients_with_disabled_authorization_response_alg(&ctx()),
        )
        .unwrap()
        .into_iter()
        .map(|(id, alg)| (id.as_inner().to_string(), alg))
        .collect()
    };
    let fx = signing_fixture(vec![SigningAlgorithm::Es256]);
    store_response_clients(&fx, &specs);
    assert_eq!(
        listed(&fx),
        vec![("c-rs".to_owned(), SigningAlgorithm::Rs256)]
    );

    // Without signing, every client that declares jwt is listed.
    let fx = Fixture::new();
    store_response_clients(&fx, &specs);
    assert_eq!(
        listed(&fx),
        vec![
            ("c-es".to_owned(), SigningAlgorithm::Es256),
            ("c-rs".to_owned(), SigningAlgorithm::Rs256)
        ]
    );
}

mod mtls {
    use super::*;
    use komainu_application::RegisterClient;
    use komainu_domain::{ClientKeys, JwksDocument, TlsClientAuthSubject};

    fn tls_input(subject: &str) -> RegisterClient {
        RegisterClient {
            auth_method: TokenEndpointAuthMethod::TlsClientAuth,
            tls_client_auth_subject: Some(
                TlsClientAuthSubject::new("tls_client_auth_san_dns", subject).unwrap(),
            ),
            ..confidential(&ALL_GRANTS)
        }
    }

    fn self_signed_input(jwks: String) -> RegisterClient {
        RegisterClient {
            auth_method: TokenEndpointAuthMethod::SelfSignedTlsClientAuth,
            keys: Some(ClientKeys::Jwks(JwksDocument::try_new(jwks).unwrap())),
            ..confidential(&ALL_GRANTS)
        }
    }

    fn disabled(err: AdminError, method: TokenEndpointAuthMethod) -> bool {
        matches!(err, AdminError::AuthMethodDisabled(m) if m == method)
    }

    #[test]
    fn tls_client_auth_is_registered_and_read_back() {
        let fx = Fixture::with_config(mtls_config());
        let registered = block_on(
            fx.admin
                .register_client(&ctx(), tls_input("client.example.com")),
        )
        .unwrap();
        assert!(registered.secret.is_none());
        assert_eq!(
            registered.client.tls_client_auth_subject,
            Some(TlsClientAuthSubject::SanDns(
                "client.example.com".to_owned()
            ))
        );
        let view = block_on(fx.admin.get_client(&ctx(), &registered.client.id)).unwrap();
        assert_eq!(
            view.tls_client_auth_subject,
            registered.client.tls_client_auth_subject
        );
    }

    #[test]
    fn methods_the_configuration_cannot_use_are_refused() {
        let no_anchors = Fixture::with_config(config().with_client_certificates(true));
        let err = block_on(
            no_anchors
                .admin
                .register_client(&ctx(), tls_input("a.example")),
        )
        .unwrap_err();
        assert!(disabled(err, TokenEndpointAuthMethod::TlsClientAuth));
        // Self-signed needs no anchors.
        block_on(
            no_anchors
                .admin
                .register_client(&ctx(), self_signed_input(jwks_with_x5c())),
        )
        .unwrap();

        let off = Fixture::with_config(mtls_config().with_client_certificates(false));
        let err = block_on(off.admin.register_client(&ctx(), tls_input("a.example"))).unwrap_err();
        assert!(disabled(err, TokenEndpointAuthMethod::TlsClientAuth));
        let err = block_on(
            off.admin
                .register_client(&ctx(), self_signed_input(jwks_with_x5c())),
        )
        .unwrap_err();
        assert!(disabled(
            err,
            TokenEndpointAuthMethod::SelfSignedTlsClientAuth
        ));
    }

    #[test]
    fn certificate_bound_tokens_need_client_certificates() {
        let bound = || {
            let mut v = confidential(&ALL_GRANTS);
            v.access_token.tls_client_certificate_bound = true;
            v
        };
        let off = Fixture::new();
        let err = block_on(off.admin.register_client(&ctx(), bound())).unwrap_err();
        assert!(
            matches!(err, AdminError::ClientCertificatesDisabled),
            "{err:?}"
        );
        let off_client = register_private_key_jwt(&off, jwks_keys(&[&key_with_kid("k1")]));
        let enable = ClientUpdate {
            access_token: AccessTokenUpdate {
                tls_client_certificate_bound: Some(true),
                ..Default::default()
            },
            ..Default::default()
        };
        let err =
            block_on(off.admin.update_client(&ctx(), &off_client, enable.clone())).unwrap_err();
        assert!(
            matches!(err, AdminError::ClientCertificatesDisabled),
            "{err:?}"
        );

        let on = Fixture::with_config(mtls_config());
        let registered = block_on(on.admin.register_client(&ctx(), bound())).unwrap();
        assert!(registered.client.access_token.tls_client_certificate_bound);
        let id = registered.client.id;
        let shown = block_on(on.admin.get_client(&ctx(), &id)).unwrap();
        assert!(shown.access_token.tls_client_certificate_bound);
        let plain = block_on(on.admin.register_client(&ctx(), confidential(&ALL_GRANTS))).unwrap();
        assert!(!plain.client.access_token.tls_client_certificate_bound);
        let view = block_on(on.admin.update_client(&ctx(), &plain.client.id, enable)).unwrap();
        assert!(view.access_token.tls_client_certificate_bound);

        // A client that is already bound stays editable while client certificates are off.
        let mut deps = on.env.deps.clone();
        deps.config = std::sync::Arc::new((*deps.config).clone().with_client_certificates(false));
        let admin = komainu_application::AdminService::new(deps);
        let rename = ClientUpdate {
            skip_consent: Some(true),
            ..Default::default()
        };
        let view = block_on(admin.update_client(&ctx(), &id, rename)).unwrap();
        assert!(view.skip_consent);
        assert!(view.access_token.tls_client_certificate_bound);
    }

    #[test]
    fn a_subject_dn_must_be_an_rfc_4514_name() {
        let fx = Fixture::with_config(mtls_config());
        let input = RegisterClient {
            tls_client_auth_subject: Some(
                TlsClientAuthSubject::new("tls_client_auth_subject_dn", "CN").unwrap(),
            ),
            ..tls_input("unused.example")
        };
        let err = block_on(fx.admin.register_client(&ctx(), input)).unwrap_err();
        assert!(
            matches!(
                err,
                AdminError::Invalid(DomainError::InvalidValue {
                    field: "tls_client_auth_subject_dn",
                    ..
                })
            ),
            "{err:?}"
        );
    }

    #[test]
    fn self_signed_needs_a_key_with_x5c() {
        let fx = Fixture::with_config(mtls_config());
        let key = key_with_kid("k1");
        let err = block_on(
            fx.admin
                .register_client(&ctx(), self_signed_input(jwks_json(&[&key]))),
        )
        .unwrap_err();
        assert!(matches!(err, AdminError::InvalidJwks(_)), "{err:?}");
    }

    #[test]
    fn changing_only_the_method_rechecks_the_keys() {
        let fx = Fixture::with_config(mtls_config());
        let key = key_with_kid("k1");
        let id = register_private_key_jwt(&fx, jwks_keys(&[&key]));
        let err = block_on(fx.admin.update_client(
            &ctx(),
            &id,
            ClientUpdate {
                auth_method: Some(TokenEndpointAuthMethod::SelfSignedTlsClientAuth),
                ..ClientUpdate::default()
            },
        ))
        .unwrap_err();
        assert!(matches!(err, AdminError::InvalidJwks(_)), "{err:?}");
    }
}
