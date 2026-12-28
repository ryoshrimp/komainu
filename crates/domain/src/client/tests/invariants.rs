use super::*;

#[test]
fn confidential_without_secret_is_rejected() {
    let result = Client::register(new_client(ClientType::Confidential), None, now());
    assert!(matches!(result, Err(DomainError::ClientInvariant(_))));
}

#[test]
fn redirect_uri_scheme_rules() {
    let not_allowed = DomainError::ClientInvariant("redirect_uri scheme or host is not allowed");
    let hash = Some(secret("x").hash());
    let mut new = new_client(ClientType::Confidential);
    new.redirect_uris = vec![uri("http://example.com/cb")];
    assert_eq!(
        Client::register(new.clone(), hash, now()).unwrap_err(),
        not_allowed
    );
    new.redirect_uris = vec![uri("com.example.app:/cb")];
    assert!(Client::register(new.clone(), hash, now()).is_err());
    // RFC 9700 §2.6: a confidential client cannot use `http`, even on loopback.
    for loopback in [
        "http://127.0.0.1:8080/cb",
        "HTTP://LOCALHOST/cb",
        "http://[::1]:8080/cb",
        "http://user@127.0.0.1/cb",
    ] {
        new.redirect_uris = vec![uri(loopback)];
        assert_eq!(
            Client::register(new.clone(), hash, now()).unwrap_err(),
            not_allowed,
            "{loopback}"
        );
    }
    for https in [
        "https://127.0.0.1:9000/cb",
        "https://localhost:3000/callback",
    ] {
        new.redirect_uris = vec![uri(https)];
        assert!(
            Client::register(new.clone(), hash, now()).is_ok(),
            "{https}"
        );
    }
    for bad in [
        "http://evil.com\\@localhost/cb",
        "http://localhost@evil.com/cb",
        "http://localhost.evil.com/cb",
    ] {
        let mut public = new_client(ClientType::Public);
        public.redirect_uris = vec![uri(bad)];
        assert!(Client::register(public, None, now()).is_err(), "{bad}");
    }
    for ok in [
        "http://127.0.0.1:8080/cb",
        "HTTP://LOCALHOST/cb",
        "http://[::1]:8080/cb",
        "http://user@127.0.0.1/cb",
    ] {
        let mut public = new_client(ClientType::Public);
        public.redirect_uris = vec![uri(ok)];
        assert!(Client::register(public, None, now()).is_ok(), "{ok}");
    }
    let mut public = new_client(ClientType::Public);
    public.redirect_uris = vec![uri("com.example.app:/cb")];
    assert!(Client::register(public, None, now()).is_ok());
}

#[test]
fn public_client_rules() {
    let mut new = new_client(ClientType::Public);
    new.grant_types.insert(GrantType::ClientCredentials);
    assert!(matches!(
        Client::register(new, None, now()),
        Err(DomainError::ClientInvariant(_))
    ));
    let mut public = Client::register(new_client(ClientType::Public), None, now()).unwrap();
    assert!(matches!(
        public.rotate_secret(secret("x").hash(), now()),
        Err(DomainError::InvalidState(_))
    ));
    assert!(!public.verify_secret(&secret("x")));
}

#[test]
fn other_invariants() {
    let hash = Some(secret("x").hash());
    let mut new = new_client(ClientType::Confidential);
    new.grant_types.clear();
    assert!(Client::register(new, hash, now()).is_err());

    let mut new = new_client(ClientType::Confidential);
    new.grant_types = [GrantType::RefreshToken].into();
    assert!(Client::register(new, hash, now()).is_err());

    let mut new = new_client(ClientType::Confidential);
    new.default_scopes = scopes("admin");
    assert!(Client::register(new, hash, now()).is_err());

    let mut new = new_client(ClientType::Confidential);
    new.redirect_uris = vec![uri("https://a.example/cb"), uri("https://a.example/cb")];
    assert!(Client::register(new, hash, now()).is_err());

    let mut new = new_client(ClientType::Confidential);
    new.redirect_uris = (0..11)
        .map(|i| uri(&format!("https://a.example/{i}")))
        .collect();
    assert!(Client::register(new, hash, now()).is_err());

    let mut new = new_client(ClientType::Confidential);
    new.grant_types = [GrantType::ClientCredentials].into();
    assert!(
        Client::register(new, hash, now()).is_err(),
        "redirect_uris without authorization_code"
    );

    let mut new = new_client(ClientType::Confidential);
    new.auth_method = TokenEndpointAuthMethod::None;
    assert!(Client::register(new, hash, now()).is_err());
}

#[test]
fn loopback_duplicates_differing_only_by_port_are_rejected() {
    let dup = || DomainError::ClientInvariant("redirect_uris must not contain duplicates");
    let mut new = new_client(ClientType::Public);
    new.redirect_uris = vec![
        uri("http://127.0.0.1:3000/cb"),
        uri("http://127.0.0.1:4000/cb"),
    ];
    assert_eq!(Client::register(new, None, now()).unwrap_err(), dup());

    let mut new = new_client(ClientType::Public);
    new.redirect_uris = vec![uri("http://127.0.0.1/cb"), uri("http://localhost/cb")];
    assert!(Client::register(new, None, now()).is_ok());

    let mut client = loopback_client();
    let before = client.to_record();
    let update = ClientUpdate {
        redirect_uris: Some(vec![
            uri("http://127.0.0.1:3000/cb"),
            uri("http://127.0.0.1:4000/cb"),
        ]),
        ..Default::default()
    };
    assert_eq!(client.update(update, now()).unwrap_err(), dup());
    assert_eq!(client.to_record(), before);
}

#[test]
fn private_use_scheme_needs_a_period_for_public_clients() {
    let period =
        DomainError::ClientInvariant("private-use redirect_uri scheme must contain a period");
    let not_allowed = DomainError::ClientInvariant("redirect_uri scheme or host is not allowed");
    for bad in [
        "myapp:/cb",
        "javascript:alert(1)",
        "data:text/html,x",
        "file:///tmp/x",
    ] {
        let mut public = new_client(ClientType::Public);
        public.redirect_uris = vec![uri(bad)];
        assert_eq!(
            Client::register(public, None, now()).unwrap_err(),
            period,
            "{bad}"
        );
        let mut conf = new_client(ClientType::Confidential);
        conf.redirect_uris = vec![uri(bad)];
        assert_eq!(
            Client::register(conf, Some(secret("x").hash()), now()).unwrap_err(),
            not_allowed,
            "{bad}"
        );
    }
    let mut public = new_client(ClientType::Public);
    public.redirect_uris = vec![uri("com.example.app:/cb")];
    assert!(Client::register(public, None, now()).is_ok());
    let mut conf = new_client(ClientType::Confidential);
    conf.redirect_uris = vec![uri("com.example.app:/cb")];
    assert_eq!(
        Client::register(conf, Some(secret("x").hash()), now()).unwrap_err(),
        not_allowed
    );
}

#[test]
fn non_loopback_http_spellings_are_rejected() {
    let not_allowed = DomainError::ClientInvariant("redirect_uri scheme or host is not allowed");
    for bad in [
        "http://127.1/cb",
        "http://[0:0:0:0:0:0:0:1]/cb",
        "http://local%68ost/cb",
        "http:/localhost/cb",
        "http://127.0.0.1/a\\b",
        "http://localhost/cb?x=\\",
    ] {
        let mut public = new_client(ClientType::Public);
        public.redirect_uris = vec![uri(bad)];
        assert_eq!(
            Client::register(public, None, now()).unwrap_err(),
            not_allowed,
            "public {bad}"
        );
        let mut conf = new_client(ClientType::Confidential);
        conf.redirect_uris = vec![uri(bad)];
        assert_eq!(
            Client::register(conf, Some(secret("x").hash()), now()).unwrap_err(),
            not_allowed,
            "confidential {bad}"
        );
    }
}

#[test]
fn extension_auth_client_invariants() {
    let hash = Some(secret("x").hash());
    // No secret, keys optional.
    assert!(Client::register(ext_new(), None, now()).is_ok());
    let mut with_keys = ext_new();
    with_keys.keys = Some(jwks());
    assert!(Client::register(with_keys, None, now()).is_ok());
    // A secret is rejected; so is a public client.
    assert!(Client::register(ext_new(), hash, now()).is_err());
    let mut public = new_client(ClientType::Public);
    public.auth_method = ext_method();
    assert!(Client::register(public, None, now()).is_err());
}

#[test]
fn private_key_jwt_requires_keys_and_no_secret() {
    let client = Client::register(jwt_client_input(), None, now()).unwrap();
    assert_eq!(client.keys(), Some(&jwks()));
    let hash = Some(secret("x").hash());
    assert!(Client::register(jwt_client_input(), hash, now()).is_err());
    let mut new = jwt_client_input();
    new.keys = None;
    assert!(Client::register(new, None, now()).is_err());

    let mut new = new_client(ClientType::Confidential);
    new.keys = Some(jwks());
    assert!(Client::register(new, hash, now()).is_err());
    let mut new = new_client(ClientType::Public);
    new.keys = Some(jwks());
    assert!(Client::register(new, None, now()).is_err());
}

#[test]
fn jwt_bearer_grant_rules() {
    let mut new = new_client(ClientType::Public);
    new.grant_types.insert(GrantType::JwtBearer);
    assert!(Client::register(new, None, now()).is_err());

    let mut new = new_client(ClientType::Confidential);
    new.grant_types = [GrantType::JwtBearer].into();
    new.redirect_uris = Vec::new();
    assert!(Client::register(new, Some(secret("x").hash()), now()).is_ok());
}

#[test]
fn allowed_origins_only_for_public_clients() {
    let mut new = new_client(ClientType::Confidential);
    new.allowed_origins = vec![origin("https://app.example")];
    assert!(matches!(
        Client::register(new, Some(secret("s3cret").hash()), now()),
        Err(DomainError::ClientInvariant(_))
    ));

    let mut client = confidential();
    client.pull_events();
    let before = client.to_record();
    let update = ClientUpdate {
        allowed_origins: Some(vec![origin("https://app.example")]),
        ..Default::default()
    };
    assert!(matches!(
        client.update(update, now()),
        Err(DomainError::ClientInvariant(_))
    ));
    assert_eq!(client.to_record(), before);
    assert!(client.pull_events().is_empty());
}

#[test]
fn allowed_origins_count_and_duplicates() {
    let ten: Vec<String> = (0..10).map(|i| format!("https://a{i}.example")).collect();
    let ten: Vec<&str> = ten.iter().map(String::as_str).collect();
    assert!(public_with_origins(&ten).is_ok());
    let eleven: Vec<String> = (0..11).map(|i| format!("https://a{i}.example")).collect();
    let eleven: Vec<&str> = eleven.iter().map(String::as_str).collect();
    assert!(matches!(
        public_with_origins(&eleven),
        Err(DomainError::ClientInvariant(_))
    ));
    assert!(matches!(
        public_with_origins(&["https://A.example", "https://a.example"]),
        Err(DomainError::ClientInvariant(_))
    ));
    assert!(public_with_origins(&[]).is_ok());
}

fn invariant_message(result: Result<Client, DomainError>) -> String {
    match result {
        Err(DomainError::ClientInvariant(m)) => m.to_string(),
        other => panic!("expected ClientInvariant, got {other:?}"),
    }
}

#[test]
fn frame_ancestors_are_kept_in_order_for_admin_clients() {
    let client = admin_with_frame_ancestors(&["https://b.example", "https://a.example"]).unwrap();
    let record = client.to_record();
    assert_eq!(
        record.frame_ancestors,
        vec![origin("https://b.example"), origin("https://a.example")]
    );
    assert_eq!(Client::from_record(record).frame_ancestors().len(), 2);
    let confidential = {
        let mut new = new_client(ClientType::Confidential);
        new.frame_ancestors = vec![origin("https://a.example")];
        Client::register(new, Some(secret("s3cret").hash()), now())
    };
    assert!(confidential.is_ok());
}

#[test]
fn frame_ancestors_count_and_duplicates() {
    let ten: Vec<String> = (0..10).map(|i| format!("https://a{i}.example")).collect();
    let ten: Vec<&str> = ten.iter().map(String::as_str).collect();
    assert!(admin_with_frame_ancestors(&ten).is_ok());
    let eleven: Vec<String> = (0..11).map(|i| format!("https://a{i}.example")).collect();
    let eleven: Vec<&str> = eleven.iter().map(String::as_str).collect();
    assert_eq!(
        invariant_message(admin_with_frame_ancestors(&eleven)),
        "frame_ancestors must contain at most 10 entries"
    );
    assert_eq!(
        invariant_message(admin_with_frame_ancestors(&[
            "https://A.example",
            "https://a.example"
        ])),
        "frame_ancestors must not contain duplicates"
    );
}

#[test]
fn frame_ancestors_are_admin_only() {
    let message = "frame_ancestors are only allowed for clients registered by an administrator";
    let mut new = new_client(ClientType::Confidential);
    new.frame_ancestors = vec![origin("https://a.example")];
    assert_eq!(
        invariant_message(Client::register_dynamic(
            new,
            Some(secret("s3cret").hash()),
            dynamic_registration("アプリ"),
            now()
        )),
        message
    );
    let mut new = md_new();
    new.frame_ancestors = vec![origin("https://a.example")];
    assert_eq!(
        invariant_message(Client::register_from_metadata_document(
            new,
            md_state(0),
            now()
        )),
        message
    );
}

#[test]
fn introspection_encryption_needs_keys_and_round_trips() {
    let settings = JweSettings {
        alg: crate::JweAlgorithm::EcdhEs,
        enc: crate::JweEncryption::A256Gcm,
    };
    // Without keys it cannot be registered.
    let mut new = new_client(ClientType::Confidential);
    new.introspection.encryption = Some(settings);
    assert!(Client::register(new, Some(secret("s3cret").hash()), now()).is_err());

    // A secret client may hold keys when it encrypts.
    let mut new = new_client(ClientType::Confidential);
    new.keys = Some(jwks());
    new.introspection.encryption = Some(settings);
    let mut client = Client::register(new, Some(secret("s3cret").hash()), now()).unwrap();
    assert_eq!(client.introspection_encryption(), Some(settings));
    let restored = Client::from_record(client.to_record());
    assert_eq!(restored.introspection_encryption(), Some(settings));

    // Unchanged by a plain update; the keys stay while it is set.
    client.update(ClientUpdate::default(), now()).unwrap();
    assert_eq!(client.introspection_encryption(), Some(settings));

    // Some(None) removes it.
    let remove = ClientUpdate {
        introspection: IntrospectionUpdate {
            encryption: Some(None),
            ..Default::default()
        },
        ..Default::default()
    };
    client.update(remove, now()).unwrap();
    assert_eq!(client.introspection_encryption(), None);

    // Keys without encryption are rejected for a secret client again.
    let mut new = new_client(ClientType::Confidential);
    new.keys = Some(jwks());
    assert!(Client::register(new, Some(secret("s3cret").hash()), now()).is_err());
}

#[test]
fn require_signed_request_object_needs_keys() {
    let err = DomainError::ClientInvariant("require_signed_request_object requires keys");
    let mut new = new_client(ClientType::Confidential);
    new.authorization.require_signed_request_object = true;
    assert_eq!(
        Client::register(new, Some(secret("s3cret").hash()), now()).unwrap_err(),
        err
    );

    let mut new = new_client(ClientType::Confidential);
    new.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
    new.keys = Some(jwks());
    new.authorization.require_signed_request_object = true;
    let mut client = Client::register(new, None, now()).unwrap();
    assert!(client.require_signed_request_object());
    assert!(Client::from_record(client.to_record()).require_signed_request_object());

    // Unchanged by a plain update, and not tied to the security profile.
    client.update(ClientUpdate::default(), now()).unwrap();
    assert!(client.require_signed_request_object());
    let fapi2 = || ClientUpdate {
        security_profile: Some(Some(SecurityProfile::Fapi2)),
        ..Default::default()
    };
    client.update(fapi2(), now()).unwrap();
    assert!(client.require_signed_request_object());
    let set = |value| ClientUpdate {
        authorization: AuthorizationUpdate {
            require_signed_request_object: Some(value),
            ..Default::default()
        },
        ..Default::default()
    };
    client.update(set(false), now()).unwrap();
    client.update(fapi2(), now()).unwrap();
    assert!(!client.require_signed_request_object());
    client.update(set(true), now()).unwrap();
    assert!(client.require_signed_request_object());
}

#[test]
fn introspection_allowed_rules() {
    let mut new = new_client(ClientType::Confidential);
    new.introspection.allowed = true;
    new.introspection.resources = audiences(1);
    let mut client = Client::register(new, Some(secret("s3cret").hash()), now()).unwrap();
    assert!(client.introspection_allowed());
    assert!(Client::from_record(client.to_record()).introspection_allowed());

    let set = |v| ClientUpdate {
        introspection: IntrospectionUpdate {
            allowed: Some(v),
            resources: Some(if v { audiences(1) } else { Vec::new() }),
            ..Default::default()
        },
        ..Default::default()
    };
    client.update(set(false), now()).unwrap();
    assert!(!client.introspection_allowed());
    client.update(ClientUpdate::default(), now()).unwrap();
    assert!(!client.introspection_allowed());
    client.update(set(true), now()).unwrap();
    assert!(client.introspection_allowed());
    client.update(ClientUpdate::default(), now()).unwrap();
    assert!(client.introspection_allowed());

    let err = DomainError::ClientInvariant("introspection_allowed requires a confidential client");
    let mut public = new_client(ClientType::Public);
    public.introspection.allowed = true;
    public.introspection.resources = audiences(1);
    assert_eq!(Client::register(public, None, now()).unwrap_err(), err);
    let mut public = Client::register(new_client(ClientType::Public), None, now()).unwrap();
    assert_eq!(public.update(set(true), now()), Err(err));
    assert!(!public.introspection_allowed());
}

#[test]
fn introspection_resources_rules_on_register() {
    let count_err =
        DomainError::ClientInvariant("introspection_resources must contain 1 to 10 entries");
    for n in [1, 10] {
        let client = register_confidential(introspection_input(true, audiences(n))).unwrap();
        assert_eq!(client.introspection_resources(), audiences(n));
        let restored = Client::from_record(client.to_record());
        assert_eq!(restored.introspection_resources(), audiences(n));
    }
    for n in [0, 11] {
        assert_eq!(
            register_confidential(introspection_input(true, audiences(n))).unwrap_err(),
            count_err,
            "{n}"
        );
    }
    assert_eq!(
        register_confidential(introspection_input(false, audiences(1))).unwrap_err(),
        DomainError::ClientInvariant("introspection_resources require introspection_allowed")
    );
    let dup = vec![resource("https://a.example"), resource("https://a.example")];
    assert_eq!(
        register_confidential(introspection_input(true, dup)).unwrap_err(),
        DomainError::ClientInvariant("introspection_resources must not contain duplicates")
    );
    let distinct = vec![
        resource("https://a.example"),
        resource("https://a.example/"),
    ];
    assert!(register_confidential(introspection_input(true, distinct)).is_ok());
    // introspection_allowed = false without resources is the default.
    assert!(register_confidential(introspection_input(false, Vec::new())).is_ok());
}

#[test]
fn introspection_resources_check_order() {
    // A public client hits the confidential check before the resources checks.
    let mut public = new_client(ClientType::Public);
    public.introspection.allowed = true;
    assert_eq!(
        Client::register(public, None, now()).unwrap_err(),
        DomainError::ClientInvariant("introspection_allowed requires a confidential client")
    );
    // 11 duplicated entries report the count, not the duplicates.
    let dup11 = vec![resource("https://a.example"); 11];
    assert_eq!(
        register_confidential(introspection_input(true, dup11)).unwrap_err(),
        DomainError::ClientInvariant("introspection_resources must contain 1 to 10 entries")
    );
    // The audiences checks come before the introspection checks.
    let mut both = introspection_input(true, Vec::new());
    both.access_token.audiences = audiences(11);
    assert_eq!(
        register_confidential(both).unwrap_err(),
        DomainError::ClientInvariant("access_token_audiences must contain at most 10 entries")
    );
    // introspection_allowed = false reports the missing permission before duplicates.
    let dup = vec![resource("https://a.example"); 2];
    assert_eq!(
        register_confidential(introspection_input(false, dup.clone())).unwrap_err(),
        DomainError::ClientInvariant("introspection_resources require introspection_allowed")
    );
    // Duplicated audiences are reported before a bad introspection_resources count.
    let mut audiences_dup = introspection_input(true, Vec::new());
    audiences_dup.access_token.audiences = dup;
    assert_eq!(
        register_confidential(audiences_dup).unwrap_err(),
        DomainError::ClientInvariant("access_token_audiences must not contain duplicates")
    );
}

fn detail_types(names: &[&str]) -> Vec<AuthorizationDetailType> {
    names
        .iter()
        .map(|n| AuthorizationDetailType::try_new(*n).unwrap())
        .collect()
}

#[test]
fn authorization_details_types_are_deduplicated_and_capped() {
    let mut new = new_client(ClientType::Public);
    new.authorization_details_types = detail_types(&["b", "a", "b"]);
    let mut client = Client::register(new, None, now()).unwrap();
    assert_eq!(
        client.authorization_details_types(),
        detail_types(&["b", "a"])
    );
    let restored = Client::from_record(client.to_record());
    assert_eq!(
        restored.authorization_details_types(),
        detail_types(&["b", "a"])
    );

    let names: Vec<String> = (0..20).map(|i| format!("t{i}")).collect();
    let twenty: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut new = new_client(ClientType::Public);
    new.authorization_details_types = detail_types(&twenty);
    assert!(Client::register(new, None, now()).is_ok());

    let names: Vec<String> = (0..21).map(|i| format!("t{i}")).collect();
    let twenty_one: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut new = new_client(ClientType::Public);
    new.authorization_details_types = detail_types(&twenty_one);
    assert_eq!(
        Client::register(new, None, now()).unwrap_err(),
        DomainError::ClientInvariant("authorization_details_types must contain at most 20 entries")
    );

    let update = ClientUpdate {
        authorization_details_types: Some(detail_types(&["x", "x"])),
        ..Default::default()
    };
    client.update(update, now()).unwrap();
    assert_eq!(client.authorization_details_types(), detail_types(&["x"]));
    client.update(ClientUpdate::default(), now()).unwrap();
    assert_eq!(client.authorization_details_types(), detail_types(&["x"]));
    let update = ClientUpdate {
        authorization_details_types: Some(Vec::new()),
        ..Default::default()
    };
    client.update(update, now()).unwrap();
    assert!(client.authorization_details_types().is_empty());
}

#[test]
fn access_token_audience_rules_on_register() {
    let opaque_input_with = |audiences| {
        let mut new = new_client(ClientType::Public);
        new.access_token.audiences = audiences;
        new
    };
    let opaque_input = |n| {
        let mut new = new_client(ClientType::Public);
        new.access_token.audiences = audiences(n);
        new
    };
    for n in [0, 1, 10] {
        assert!(
            Client::register(opaque_input(n), None, now()).is_ok(),
            "{n}"
        );
    }
    assert_eq!(
        Client::register(opaque_input(11), None, now()).unwrap_err(),
        DomainError::ClientInvariant("access_token_audiences must contain at most 10 entries")
    );
    assert_eq!(
        Client::register(jwt_input(audiences(0)), None, now()).unwrap_err(),
        DomainError::ClientInvariant("access_token_audiences must contain 1 to 10 entries")
    );
    // 11 entries hit the first row even for jwt.
    assert_eq!(
        Client::register(jwt_input(audiences(11)), None, now()).unwrap_err(),
        DomainError::ClientInvariant("access_token_audiences must contain at most 10 entries")
    );
    assert!(Client::register(jwt_input(audiences(1)), None, now()).is_ok());
    assert!(Client::register(jwt_input(audiences(10)), None, now()).is_ok());
    // Duplicates are refused for both formats.
    let dup = vec![resource("https://a.example"), resource("https://a.example")];
    for new in [jwt_input(dup.clone()), opaque_input_with(dup)] {
        assert_eq!(
            Client::register(new, None, now()).unwrap_err(),
            DomainError::ClientInvariant("access_token_audiences must not contain duplicates")
        );
    }
    // A trailing slash makes a different value.
    let distinct = vec![
        resource("https://a.example"),
        resource("https://a.example/"),
    ];
    assert!(Client::register(jwt_input(distinct), None, now()).is_ok());
}

#[test]
fn url_ids_are_for_metadata_document_and_admin_clients() {
    let mut admin = new_client(ClientType::Public);
    admin.id = md_id();
    // An administrator may register a URL client_id (wallet attestation clients).
    assert!(Client::register(admin.clone(), None, now()).is_ok());
    assert!(Client::register_dynamic(admin, None, dynamic_registration("x"), now()).is_err());
    assert!(
        Client::register_from_metadata_document(new_client(ClientType::Public), md_state(0), now())
            .is_err()
    );
}

#[test]
fn metadata_document_registration_invariants() {
    let bad: [fn(&mut NewClient); 5] = [
        |n| {
            n.client_type = ClientType::Confidential;
            n.auth_method = TokenEndpointAuthMethod::ClientSecretBasic;
        },
        |n| n.auth_method = TokenEndpointAuthMethod::ClientSecretPost,
        |n| n.skip_consent = true,
        |n| {
            n.grant_types.insert(GrantType::JwtBearer);
        },
        |n| n.allowed_origins = vec![Origin::try_new("https://a.example".to_owned()).unwrap()],
    ];
    for mutate in bad {
        let mut new = md_new();
        mutate(&mut new);
        assert!(Client::register_from_metadata_document(new, md_state(0), now()).is_err());
    }
    let mut jwt = md_new();
    jwt.client_type = ClientType::Confidential;
    jwt.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
    jwt.keys = Some(jwks());
    assert!(Client::register_from_metadata_document(jwt, md_state(0), now()).is_ok());
}

#[test]
fn private_use_redirect_uris_follow_the_flag() {
    let ac = [GrantType::AuthorizationCode];
    let check = |t, u: &str, allow| Client::check_redirect_uris(t, &ac, &[uri(u)], allow);
    let pu = DomainError::ClientInvariant("private-use redirect_uri schemes are not allowed");
    let period =
        DomainError::ClientInvariant("private-use redirect_uri scheme must contain a period");
    let denied = DomainError::ClientInvariant("redirect_uri scheme or host is not allowed");
    let public = ClientType::Public;
    assert_eq!(check(public, "com.example.app:/cb", true), Ok(()));
    assert_eq!(check(public, "com.example.app:/cb", false), Err(pu.clone()));
    assert_eq!(check(public, "myapp:/cb", false), Err(pu));
    assert_eq!(check(public, "myapp:/cb", true), Err(period));
    for allow in [true, false] {
        assert_eq!(check(public, "https://app.example/cb", allow), Ok(()));
        assert_eq!(check(public, "http://127.0.0.1/cb", allow), Ok(()));
        assert_eq!(
            check(ClientType::Confidential, "com.example.app:/cb", allow),
            Err(denied.clone())
        );
    }
}

#[test]
fn fapi2_registration_enforces_the_profile() {
    let violation = |f: fn(&mut NewClient), message: &'static str| {
        let mut new = fapi2_input();
        f(&mut new);
        let hash = (new.auth_method == TokenEndpointAuthMethod::ClientSecretBasic)
            .then(|| secret("s3cret").hash());
        assert_eq!(
            Client::register(new, hash, now()).unwrap_err(),
            DomainError::ClientInvariant(message)
        );
    };
    violation(
        |n| {
            n.auth_method = TokenEndpointAuthMethod::ClientSecretBasic;
            n.keys = None;
        },
        "fapi2 client must use private_key_jwt, tls_client_auth or self_signed_tls_client_auth",
    );
    violation(
        |n| {
            n.client_type = ClientType::Public;
            n.auth_method = TokenEndpointAuthMethod::None;
            n.keys = None;
        },
        "fapi2 client must use private_key_jwt, tls_client_auth or self_signed_tls_client_auth",
    );
    violation(
        |n| n.access_token.dpop_bound = false,
        "fapi2 client must have dpop_bound_access_tokens or tls_client_certificate_bound_access_tokens",
    );
    violation(
        |n| n.authorization.require_pushed_requests = false,
        "fapi2 client must require pushed authorization requests",
    );
    violation(
        |n| n.access_token.signing_alg = SigningAlgorithm::Rs256,
        "fapi2 client must use ES256 for access_token_signing_alg",
    );
    violation(
        |n| n.introspection.signed_response_alg = SigningAlgorithm::Rs256,
        "fapi2 client must use ES256 for introspection_signed_response_alg",
    );
    violation(
        |n| n.authorization.signed_response_alg = SigningAlgorithm::Rs256,
        "fapi2 client must use ES256 for authorization_signed_response_alg",
    );
}

#[test]
fn response_modes_must_be_non_empty_and_unique() {
    assert_eq!(
        with_modes(Some(vec![])).unwrap_err(),
        DomainError::ClientInvariant("response_modes must not be empty")
    );
    assert_eq!(
        with_modes(Some(vec![ResponseMode::Jwt, ResponseMode::Jwt])).unwrap_err(),
        DomainError::ClientInvariant("response_modes must not contain duplicates")
    );
}

#[test]
fn tls_client_auth_needs_a_subject_and_others_must_not_have_one() {
    let mut new = mtls_input(TokenEndpointAuthMethod::TlsClientAuth);
    assert_eq!(
        Client::register(new.clone(), None, now()).unwrap_err(),
        DomainError::ClientInvariant("tls_client_auth client requires a tls_client_auth subject")
    );
    new.tls_client_auth_subject = Some(dn());
    let client = Client::register(new.clone(), None, now()).unwrap();
    assert_eq!(client.tls_client_auth_subject(), Some(&dn()));
    assert_eq!(
        Client::from_record(client.to_record()).tls_client_auth_subject(),
        Some(&dn())
    );
    // No keys is fine for tls_client_auth.
    new.keys = None;
    assert!(Client::register(new.clone(), None, now()).is_ok());
    // A secret is not.
    assert_eq!(
        Client::register(new, Some(secret("x").hash()), now()).unwrap_err(),
        DomainError::ClientInvariant("tls_client_auth client must not have a secret")
    );
    let mut pkjwt = jwt_client_input();
    pkjwt.tls_client_auth_subject = Some(dn());
    assert_eq!(
        Client::register(pkjwt, None, now()).unwrap_err(),
        DomainError::ClientInvariant(
            "a tls_client_auth subject is only for tls_client_auth clients"
        )
    );
}

#[test]
fn self_signed_tls_client_auth_needs_keys() {
    let mut new = mtls_input(TokenEndpointAuthMethod::SelfSignedTlsClientAuth);
    assert!(Client::register(new.clone(), None, now()).is_ok());
    new.keys = None;
    assert_eq!(
        Client::register(new, None, now()).unwrap_err(),
        DomainError::ClientInvariant("self_signed_tls_client_auth client requires keys")
    );
}

/// `check_invariants` returns the error of the first failing group, so an input that
/// breaks two neighbouring groups must report the earlier one. Each case below breaks the
/// group named first and the one after it.
#[test]
fn check_invariants_reports_the_earlier_of_two_neighbouring_groups() {
    let settings = JweSettings {
        alg: crate::JweAlgorithm::EcdhEs,
        enc: crate::JweEncryption::A256Gcm,
    };
    let secret_hash = || Some(secret("s3cret").hash());
    let register = |new: NewClient, secret_hash: Option<TokenHash>| {
        invariant_message(Client::register(new, secret_hash, now()))
    };

    // 1 origin / 2 grants: a URL client_id on a dynamic client, and no grant types.
    let mut new = new_client(ClientType::Public);
    new.id = md_id();
    new.grant_types = BTreeSet::new();
    let message = invariant_message(Client::register_dynamic(
        new,
        None,
        dynamic_registration("x"),
        now(),
    ));
    assert_eq!(
        message,
        "only metadata document and admin clients have a URL client_id"
    );

    // 2 grants / 3 keys: no grant types, and an encrypted introspection without keys.
    let mut new = new_client(ClientType::Confidential);
    new.grant_types = BTreeSet::new();
    new.introspection.encryption = Some(settings);
    assert_eq!(
        register(new, secret_hash()),
        "grant_types must not be empty"
    );

    // 3 keys / 4 response_modes: a signed request object without keys, and no modes.
    let mut new = new_client(ClientType::Public);
    new.authorization.require_signed_request_object = true;
    new.authorization.response_modes = Some(Vec::new());
    assert_eq!(
        register(new, None),
        "require_signed_request_object requires keys"
    );

    // 4 response_modes / 5 mTLS subject: no modes, and tls_client_auth without a subject.
    let mut new = new_client(ClientType::Confidential);
    new.auth_method = TokenEndpointAuthMethod::TlsClientAuth;
    new.authorization.response_modes = Some(Vec::new());
    assert_eq!(register(new, None), "response_modes must not be empty");

    // 5 mTLS subject / 6 type and method: no subject, and a secret on a tls_client_auth client.
    let mut new = new_client(ClientType::Confidential);
    new.auth_method = TokenEndpointAuthMethod::TlsClientAuth;
    assert_eq!(
        register(new, secret_hash()),
        "tls_client_auth client requires a tls_client_auth subject"
    );

    // 6 type and method / 7 grants and scopes: a secret on a public client, and a refresh
    // token without the authorization code grant.
    let mut new = new_client(ClientType::Public);
    new.grant_types = [GrantType::RefreshToken].into();
    assert_eq!(
        register(new, secret_hash()),
        "public client must not have a secret"
    );

    // 7 grants and scopes / 8 redirect URIs: default scopes outside the allowed ones, and
    // no redirect URI for the authorization code grant.
    let mut new = new_client(ClientType::Public);
    new.default_scopes = scopes("admin");
    new.redirect_uris = Vec::new();
    assert_eq!(
        register(new, None),
        "default_scopes must be a subset of allowed_scopes"
    );

    // 8 redirect URIs / 9 origins: duplicate redirect URIs, and too many allowed_origins.
    let mut new = new_client(ClientType::Public);
    new.redirect_uris = vec![uri("https://a.example/cb"), uri("https://a.example/cb")];
    new.allowed_origins = (0..11)
        .map(|i| origin(&format!("https://o{i}.example")))
        .collect();
    assert_eq!(
        register(new, None),
        "redirect_uris must not contain duplicates"
    );

    // 9 origins / 10 access token: too many frame_ancestors, and too many audiences.
    let mut new = new_client(ClientType::Public);
    new.frame_ancestors = (0..11)
        .map(|i| origin(&format!("https://f{i}.example")))
        .collect();
    new.access_token.audiences = audiences(Client::MAX_ACCESS_TOKEN_AUDIENCES + 1);
    assert_eq!(
        register(new, None),
        "frame_ancestors must contain at most 10 entries"
    );

    // 10 access token / 11 authorization_details_types: duplicate audiences, and too many
    // types.
    let mut new = new_client(ClientType::Public);
    new.access_token.audiences = vec![resource("https://api.example"); 2];
    let names: Vec<String> = (0..=Client::MAX_AUTHORIZATION_DETAILS_TYPES)
        .map(|i| format!("type{i}"))
        .collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    new.authorization_details_types = detail_types(&names);
    assert_eq!(
        register(new, None),
        "access_token_audiences must not contain duplicates"
    );

    // 11 authorization_details_types / 12 introspection: too many types, and introspection
    // on a public client.
    let mut new = new_client(ClientType::Public);
    new.authorization_details_types = detail_types(&names);
    new.introspection.allowed = true;
    assert_eq!(
        register(new, None),
        "authorization_details_types must contain at most 20 entries"
    );

    // 12 introspection / 13 FAPI: duplicate introspection resources, and a FAPI profile
    // without its requirements.
    let mut new = introspection_input(true, vec![resource("https://api.example"); 2]);
    new.security_profile = Some(SecurityProfile::Fapi2);
    assert_eq!(
        register(new, secret_hash()),
        "introspection_resources must not contain duplicates"
    );
}

#[test]
fn refresh_token_requires_authorization_code_or_device_code() {
    let mut new = new_client(ClientType::Public);
    new.redirect_uris = Vec::new();
    new.grant_types = [GrantType::DeviceCode, GrantType::RefreshToken].into();
    assert!(Client::register(new.clone(), None, now()).is_ok());
    new.grant_types = [GrantType::RefreshToken].into();
    assert_eq!(
        invariant_message(Client::register(new, None, now())),
        "refresh_token requires the authorization_code or device_code grant"
    );
}

#[test]
fn device_code_is_only_for_admin_clients() {
    let message = "device_code is only allowed for clients registered by an administrator";
    for client_type in [ClientType::Public, ClientType::Confidential] {
        let mut new = new_client(client_type);
        new.redirect_uris = Vec::new();
        new.grant_types = [GrantType::DeviceCode].into();
        let hash = (client_type == ClientType::Confidential).then(|| secret("x").hash());
        assert!(Client::register(new.clone(), hash, now()).is_ok());
        assert_eq!(
            invariant_message(Client::register_dynamic(
                new,
                hash,
                dynamic_registration("x"),
                now()
            )),
            message
        );
    }
}

#[test]
fn fapi2_client_must_not_use_device_code() {
    let mut new = fapi2_input();
    new.grant_types.insert(GrantType::DeviceCode);
    assert_eq!(
        invariant_message(Client::register(new.clone(), None, now())),
        "fapi2 client must not use the device_code grant"
    );
    new.security_profile = None;
    assert!(Client::register(new, None, now()).is_ok());
}
