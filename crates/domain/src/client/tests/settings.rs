use super::*;

#[test]
fn settings_default_to_the_column_defaults() {
    let access_token = AccessTokenSettings::default();
    assert_eq!(access_token.format, AccessTokenFormat::Opaque);
    assert!(access_token.audiences.is_empty());
    assert_eq!(access_token.signing_alg, SigningAlgorithm::Rs256);
    assert!(!access_token.dpop_bound);
    assert!(!access_token.tls_client_certificate_bound);

    let introspection = IntrospectionSettings::default();
    assert!(!introspection.allowed);
    assert_eq!(introspection.signed_response_alg, SigningAlgorithm::Rs256);
    assert_eq!(introspection.encryption, None);
    assert!(introspection.resources.is_empty());

    let authorization = AuthorizationSettings::default();
    assert!(!authorization.require_pushed_requests);
    assert!(!authorization.require_signed_request_object);
    assert_eq!(authorization.response_modes, None);
    assert_eq!(authorization.signed_response_alg, SigningAlgorithm::Es256);
}

#[test]
fn default_updates_keep_every_setting() {
    let mut client = confidential();
    let before = client.to_record();
    client
        .update(
            ClientUpdate {
                access_token: AccessTokenUpdate::default(),
                introspection: IntrospectionUpdate::default(),
                authorization: AuthorizationUpdate::default(),
                ..Default::default()
            },
            now(),
        )
        .unwrap();
    let after = client.to_record();
    assert_eq!(after.access_token, before.access_token);
    assert_eq!(after.introspection, before.introspection);
    assert_eq!(after.authorization, before.authorization);
    assert_eq!(client.access_token(), &before.access_token);
    assert_eq!(client.introspection(), &before.introspection);
    assert_eq!(client.authorization(), &before.authorization);
}

#[test]
fn some_none_removes_the_response_modes_and_none_keeps_them() {
    let mut new = new_client(ClientType::Confidential);
    new.authorization.response_modes = Some(vec![ResponseMode::Query, ResponseMode::Jwt]);
    let mut client = Client::register(new, Some(secret("s3cret").hash()), now()).unwrap();
    client
        .update(
            ClientUpdate {
                authorization: AuthorizationUpdate {
                    signed_response_alg: Some(SigningAlgorithm::Rs256),
                    ..Default::default()
                },
                ..Default::default()
            },
            now(),
        )
        .unwrap();
    assert_eq!(
        client.response_modes(),
        Some(&[ResponseMode::Query, ResponseMode::Jwt][..])
    );
    client
        .update(
            ClientUpdate {
                authorization: AuthorizationUpdate {
                    response_modes: Some(None),
                    ..Default::default()
                },
                ..Default::default()
            },
            now(),
        )
        .unwrap();
    assert_eq!(client.response_modes(), None);
}
