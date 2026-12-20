use super::*;

#[test]
fn register_records_event() {
    let mut client = confidential();
    let events = client.pull_events();
    assert!(matches!(
        events.as_slice(),
        [ClientEvent::Registered { .. }]
    ));
    assert!(client.pull_events().is_empty());
}

#[test]
fn rotate_secret_replaces_hash() {
    let mut client = confidential();
    client.rotate_secret(secret("new").hash(), now()).unwrap();
    assert!(client.verify_secret(&secret("new")));
    assert!(!client.verify_secret(&secret("s3cret")));
}

#[test]
fn disable_and_enable_are_idempotent() {
    let mut client = confidential();
    client.pull_events();
    client.enable(now()).unwrap();
    assert!(client.pull_events().is_empty());
    client.disable(now()).unwrap();
    client.disable(now()).unwrap();
    assert!(!client.is_active());
    assert_eq!(client.pull_events().len(), 1);
    client.enable(now()).unwrap();
    client.enable(now()).unwrap();
    assert!(client.is_active());
    assert_eq!(client.pull_events().len(), 1);
}

#[test]
fn rotate_secret_rejected_for_private_key_jwt() {
    let mut jwt = Client::register(jwt_client_input(), None, now()).unwrap();
    assert!(matches!(
        jwt.rotate_secret(secret("x").hash(), now()),
        Err(DomainError::InvalidState("client has no secret"))
    ));
}

fn dynamic() -> Client {
    Client::register_dynamic(
        new_client(ClientType::Confidential),
        Some(secret("s3cret").hash()),
        dynamic_registration("アプリ"),
        now(),
    )
    .unwrap()
}

#[test]
fn register_dynamic_sets_origin_and_record_round_trips() {
    let client = dynamic();
    assert_eq!(client.origin(), ClientOrigin::Dynamic);
    assert!(client.registration_metadata().is_some());
    assert_eq!(
        client.registration_token_hash(),
        Some(&TokenHash::from_bytes([9; 32]))
    );
    let record = client.to_record();
    assert_eq!(Client::from_record(record.clone()).to_record(), record);
    assert_eq!(confidential().origin(), ClientOrigin::Admin);
    assert!(confidential().registration_metadata().is_none());
}

#[test]
fn deleted_client_rejects_mutations() {
    let mut client = dynamic();
    client.delete(now()).unwrap();
    assert!(client.is_deleted());
    assert_eq!(client.deleted_at(), Some(now()));
    assert!(!client.is_active());
    let deleted = DomainError::ClientInvariant("client is deleted");
    assert_eq!(
        client.update(ClientUpdate::default(), now()),
        Err(deleted.clone())
    );
    assert_eq!(client.enable(now()), Err(deleted.clone()));
    assert_eq!(client.disable(now()), Err(deleted.clone()));
    assert_eq!(
        client.rotate_secret(secret("n3w").hash(), now()),
        Err(deleted.clone())
    );
    assert_eq!(
        client.replace_registration(
            new_client(ClientType::Confidential),
            dynamic_registration("x"),
            now()
        ),
        Err(deleted.clone())
    );
    assert_eq!(client.delete(now()), Err(deleted));
}

#[test]
fn delete_records_event() {
    let mut client = dynamic();
    client.pull_events();
    client.delete(now()).unwrap();
    assert!(matches!(
        client.pull_events().as_slice(),
        [ClientEvent::Deleted { .. }]
    ));
}

#[test]
fn replace_registration_keeps_auth_method_family() {
    let mut client = dynamic();
    let mut new = new_client(ClientType::Confidential);
    new.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
    assert!(matches!(
        client.replace_registration(new.clone(), dynamic_registration("x"), now()),
        Err(DomainError::InvalidValue {
            field: "token_endpoint_auth_method",
            ..
        })
    ));
    new.auth_method = TokenEndpointAuthMethod::None;
    assert!(
        client
            .replace_registration(new.clone(), dynamic_registration("x"), now())
            .is_err()
    );
    new.auth_method = TokenEndpointAuthMethod::ClientSecretPost;
    client
        .replace_registration(new, dynamic_registration("新"), now())
        .unwrap();
    assert_eq!(
        client.auth_method(),
        TokenEndpointAuthMethod::ClientSecretPost
    );
    assert_eq!(client.origin(), ClientOrigin::Dynamic);
    assert!(
        client
            .registration_metadata()
            .unwrap()
            .client_name
            .tagged
            .values()
            .any(|v| v == "新")
    );
}

#[test]
fn replace_registration_rejects_admin_clients_and_id_change() {
    let mut admin = confidential();
    assert!(
        admin
            .replace_registration(
                new_client(ClientType::Confidential),
                dynamic_registration("x"),
                now()
            )
            .is_err()
    );
    let mut client = dynamic();
    let mut new = new_client(ClientType::Confidential);
    new.id = ClientId::try_new("other".to_owned()).unwrap();
    assert!(
        client
            .replace_registration(new, dynamic_registration("x"), now())
            .is_err()
    );
}

#[test]
fn disable_and_enable_work_until_deleted() {
    let mut client = confidential();
    client.disable(now()).unwrap();
    assert!(!client.is_active());
    client.enable(now()).unwrap();
    assert!(client.is_active());
}

#[test]
fn metadata_document_registration_and_round_trip() {
    let client = md_client();
    assert_eq!(client.origin(), ClientOrigin::MetadataDocument);
    assert_eq!(client.metadata_document(), Some(&md_state(0)));
    let record = client.to_record();
    assert_eq!(Client::from_record(record.clone()).to_record(), record);
}

#[test]
fn refresh_metadata_document_reports_changes() {
    let mut client = md_client();
    client.pull_events();
    let later = now() + time::Duration::seconds(10);
    let r = client
        .refresh_metadata_document(md_new(), md_state(10), later)
        .unwrap();
    assert_eq!(
        r,
        MetadataRefresh {
            changed: false,
            auth_family_changed: false
        }
    );
    assert!(client.pull_events().is_empty());
    assert_eq!(client.metadata_document(), Some(&md_state(10)));

    let mut new = md_new();
    new.redirect_uris = vec![uri("https://a.example/other")];
    let r = client
        .refresh_metadata_document(new, md_state(20), later)
        .unwrap();
    assert_eq!(
        r,
        MetadataRefresh {
            changed: true,
            auth_family_changed: false
        }
    );
    assert!(matches!(
        client.pull_events().as_slice(),
        [ClientEvent::Updated { .. }]
    ));

    let mut new = md_new();
    new.client_type = ClientType::Confidential;
    new.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
    new.keys = Some(jwks());
    let r = client
        .refresh_metadata_document(new, md_state(30), later)
        .unwrap();
    assert_eq!(
        r,
        MetadataRefresh {
            changed: true,
            auth_family_changed: true
        }
    );
}

#[test]
fn refresh_metadata_document_keeps_disabled_and_rejects_deleted() {
    let mut client = md_client();
    client.disable(now()).unwrap();
    client
        .refresh_metadata_document(md_new(), md_state(5), now())
        .unwrap();
    assert_eq!(client.to_record().status, ClientStatus::Disabled);
    client.delete(now()).unwrap();
    assert!(
        client
            .refresh_metadata_document(md_new(), md_state(6), now())
            .is_err()
    );
    let mut admin = confidential();
    assert!(
        admin
            .refresh_metadata_document(md_new(), md_state(0), now())
            .is_err()
    );
}

#[test]
fn fapi2_cannot_be_removed_by_replace_or_refresh() {
    let cannot = DomainError::invalid("security_profile", "cannot be removed");
    // The profile-less input also changes the auth family, which must not hide the error.
    let mut dynamic =
        Client::register_dynamic(fapi2_input(), None, dynamic_registration("x"), now()).unwrap();
    let before = dynamic.to_record();
    assert_eq!(
        dynamic.replace_registration(
            new_client(ClientType::Confidential),
            dynamic_registration("x"),
            now()
        ),
        Err(cannot.clone())
    );
    assert_eq!(dynamic.to_record(), before);
    let mut kept = fapi2_input();
    kept.redirect_uris = vec![uri("https://a.example/other")];
    dynamic
        .replace_registration(kept, dynamic_registration("x"), now())
        .unwrap();
    assert_eq!(dynamic.security_profile(), Some(SecurityProfile::Fapi2));

    let mut md_input = fapi2_input();
    md_input.id = md_id();
    let mut md = Client::register_from_metadata_document(md_input, md_state(0), now()).unwrap();
    let mut plain = new_client(ClientType::Public);
    plain.id = md_id();
    assert_eq!(
        md.refresh_metadata_document(plain, md_state(10), now()),
        Err(cannot)
    );
    assert_eq!(md.security_profile(), Some(SecurityProfile::Fapi2));
    // A metadata document client cannot be edited, so it cannot drop the profile either.
    let remove = ClientUpdate {
        security_profile: Some(None),
        ..Default::default()
    };
    assert!(matches!(
        md.update(remove, now()),
        Err(DomainError::InvalidState(_))
    ));
}
