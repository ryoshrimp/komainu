//! Administration side of dynamic client registration: initial access tokens, client deletion,
//! `first_used_at` and the purge of unused dynamic clients.

mod common;

use common::*;
use komainu_application::{
    AdminError, ApplicationConfigError, AuditActor, AuditKind, IssueInitialAccessToken, ListPage,
    RegistrationMode, RegistrationPolicy,
};
use komainu_domain::{
    AccessTokenSettings, AuthorizationSettings, Client, ClientId, ClientName, ClientStatus,
    DynamicRegistration, GrantStatus, InitialAccessTokenRejection, InitialAccessTokenStatus,
    IntrospectionSettings, NewClient, OpaqueToken, RegistrationMetadata, ScopeToken, Secret,
    TokenHash,
};
use time::Duration;

fn issue(fx: &Fixture, label: &str) -> komainu_application::IssuedInitialAccessToken {
    block_on(fx.admin.issue_initial_access_token(
        &ctx(),
        IssueInitialAccessToken {
            label: label.to_owned(),
            expires_at: None,
            max_uses: None,
        },
    ))
    .unwrap()
}

#[test]
fn initial_access_token_is_stored_as_a_hash_and_listed_without_plaintext() {
    let fx = Fixture::new();
    let issued = issue(&fx, "ci");
    let plaintext = issued.token.expose().to_owned();
    assert_eq!(issued.view.status, InitialAccessTokenStatus::Active);
    assert!(!format!("{:?}", fx.env.store.state().initial_access_tokens).contains(&plaintext));
    let events = fx.env.store.audit_events();
    assert_eq!(events[0].kind, AuditKind::InitialAccessTokenIssued);
    assert_eq!(events[0].actor, AuditActor::Admin);
    assert!(!format!("{events:?}").contains(&plaintext));

    let views = block_on(fx.admin.list_initial_access_tokens(
        &ctx(),
        ListPage {
            after: None,
            limit: 10,
        },
    ))
    .unwrap();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].label, "ci");
    assert!(!format!("{views:?}").contains(&plaintext));
}

#[test]
fn revoked_initial_access_token_fails_consume_and_cannot_be_revoked_twice() {
    let fx = Fixture::new();
    let issued = issue(&fx, "ci");
    block_on(fx.admin.revoke_initial_access_token(&ctx(), issued.view.id)).unwrap();
    assert_eq!(
        fx.env.store.audit_events().last().unwrap().kind,
        AuditKind::InitialAccessTokenRevoked
    );

    block_on(async {
        let mut uow = fx.env.deps.store.begin().await.unwrap();
        let mut token = uow
            .initial_access_tokens()
            .find_by_hash_for_update(&issued.token.hash())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            token.consume(fx.env.deps.clock.now()),
            Err(InitialAccessTokenRejection::Revoked)
        );
    });

    let err = block_on(fx.admin.revoke_initial_access_token(&ctx(), issued.view.id)).unwrap_err();
    assert!(matches!(err, AdminError::Conflict));
}

#[test]
fn delete_client_revokes_grants_and_audits() {
    let fx = Fixture::new();
    let client = register(&fx, confidential(&ALL_GRANTS));
    exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", None),
    )
    .unwrap();
    block_on(fx.admin.delete_client(&ctx(), &client.id)).unwrap();

    let state = fx.env.store.state();
    assert_eq!(state.clients[&client.id].status, ClientStatus::Deleted);
    assert!(
        state
            .grants
            .values()
            .all(|g| matches!(g.status, GrantStatus::Revoked { .. }))
    );
    let events = fx.env.store.audit_events();
    let revoked = events
        .iter()
        .find(|e| e.kind == AuditKind::GrantRevoked)
        .unwrap();
    assert_eq!(revoked.details["reason"], "client_deleted");
    let deleted = events
        .iter()
        .find(|e| e.kind == AuditKind::ClientDeleted)
        .unwrap();
    assert_eq!(deleted.actor, AuditActor::Admin);

    // A deleted client cannot be touched again.
    let err = block_on(fx.admin.delete_client(&ctx(), &client.id)).unwrap_err();
    assert!(matches!(err, AdminError::ClientDeleted));
    let err = block_on(fx.admin.disable_client(&ctx(), &client.id)).unwrap_err();
    assert!(matches!(err, AdminError::ClientDeleted));
}

#[test]
fn issuing_a_code_or_client_credentials_token_marks_the_client_used() {
    let fx = Fixture::new();
    let by_code = register(&fx, confidential(&ALL_GRANTS));
    let by_secret = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    let first_used = |id: &ClientId| fx.env.store.state().clients[id].first_used_at;
    assert!(first_used(&by_code.id).is_none());
    assert!(first_used(&by_secret.id).is_none());

    obtain_code(&fx, &by_code.id, "alice", &[("scope", "read")]);
    assert!(first_used(&by_code.id).is_some());
    assert!(first_used(&by_secret.id).is_none());

    exchange(
        &fx,
        by_secret.basic(),
        grant_request("client_credentials", None),
    )
    .unwrap();
    assert!(first_used(&by_secret.id).is_some());
}

fn hash_of(seed: &str) -> TokenHash {
    OpaqueToken::try_new(Secret::new(format!("{seed:0<43}")))
        .unwrap()
        .hash()
}

fn insert_dynamic(fx: &Fixture, id: &str) -> ClientId {
    let template = confidential(&ALL_GRANTS);
    let id = ClientId::try_new(id.to_owned()).unwrap();
    let client = Client::register_dynamic(
        NewClient {
            id: id.clone(),
            name: ClientName::try_new("Dynamic".to_owned()).unwrap(),
            client_type: template.client_type,
            auth_method: template.auth_method,
            redirect_uris: template.redirect_uris,
            grant_types: template.grant_types,
            allowed_scopes: template.allowed_scopes,
            default_scopes: template.default_scopes,
            skip_consent: false,
            keys: None,
            allowed_origins: Vec::new(),
            frame_ancestors: Vec::new(),
            authorization_details_types: Vec::new(),
            tls_client_auth_subject: None,
            security_profile: None,
            access_token: AccessTokenSettings {
                tls_client_certificate_bound: false,
                format: template.access_token.format,
                audiences: Vec::new(),
                signing_alg: template.access_token.signing_alg,
                dpop_bound: false,
            },
            introspection: IntrospectionSettings {
                allowed: false,
                signed_response_alg: template.introspection.signed_response_alg,
                encryption: None,
                resources: Vec::new(),
            },
            authorization: AuthorizationSettings {
                require_pushed_requests: false,
                require_signed_request_object: false,
                response_modes: None,
                signed_response_alg: komainu_domain::SigningAlgorithm::Es256,
            },
        },
        Some(hash_of("secret")),
        DynamicRegistration {
            metadata: RegistrationMetadata::default(),
            registration_token_hash: hash_of(id.as_inner()),
        },
        fx.env.deps.clock.now(),
    )
    .unwrap();
    block_on(async {
        let mut uow = fx.env.deps.store.begin().await.unwrap();
        uow.clients().insert(&client).await.unwrap();
        uow.commit().await.unwrap();
    });
    id
}

#[test]
fn purge_deletes_unused_dynamic_clients_older_than_the_ttl() {
    let cfg = config().with_registration(
        RegistrationPolicy::new(RegistrationMode::Open)
            .with_unused_client_ttl(Some(Duration::hours(24))),
    );
    let fx = Fixture::with_config(cfg);
    let unused = insert_dynamic(&fx, "unused");
    let used = insert_dynamic(&fx, "used");
    let admin_made = register(&fx, confidential(&ALL_GRANTS));
    block_on(async {
        let mut uow = fx.env.deps.store.begin().await.unwrap();
        uow.clients()
            .mark_used(&used, fx.env.deps.clock.now())
            .await
            .unwrap();
        uow.commit().await.unwrap();
    });
    fx.env.clock.advance(Duration::hours(25));
    let fresh = insert_dynamic(&fx, "fresh");

    let report = block_on(fx.maintenance.purge_expired(&ctx())).unwrap();
    assert_eq!(report.unused_clients_deleted, 1);
    let clients = fx.env.store.state().clients;
    assert_eq!(clients[&unused].status, ClientStatus::Deleted);
    for id in [&used, &admin_made.id, &fresh] {
        assert_eq!(clients[id].status, ClientStatus::Active, "{id:?}");
    }
    let event = fx
        .env
        .store
        .audit_events()
        .into_iter()
        .find(|e| e.kind == AuditKind::ClientDeleted)
        .unwrap();
    assert_eq!(event.actor, AuditActor::System);
    assert_eq!(event.details["reason"], "unused");
    assert_eq!(event.client_id, Some(unused));
}

#[test]
fn purge_leaves_unused_dynamic_clients_alone_when_the_ttl_is_off() {
    let cfg = config().with_registration(
        RegistrationPolicy::new(RegistrationMode::Open).with_unused_client_ttl(None),
    );
    let fx = Fixture::with_config(cfg);
    let id = insert_dynamic(&fx, "unused");
    fx.env.clock.advance(Duration::days(30));
    let report = block_on(fx.maintenance.purge_expired(&ctx())).unwrap();
    assert_eq!(report.unused_clients_deleted, 0);
    assert_eq!(
        fx.env.store.state().clients[&id].status,
        ClientStatus::Active
    );
}

#[test]
fn registration_policy_is_validated() {
    let scope = ScopeToken::try_new("unknown".to_owned()).unwrap();
    let cfg = config().with_registration(
        RegistrationPolicy::new(RegistrationMode::Open).with_allowed_scopes(vec![scope]),
    );
    assert!(matches!(
        cfg.validate(),
        Err(ApplicationConfigError::RegistrationScopeUndefined)
    ));
    let cfg = config().with_registration(
        RegistrationPolicy::new(RegistrationMode::Open)
            .with_unused_client_ttl(Some(Duration::minutes(59))),
    );
    assert!(matches!(
        cfg.validate(),
        Err(ApplicationConfigError::UnusedClientTtlTooShort)
    ));
    assert!(config().validate().is_ok());
}

#[test]
fn purge_skips_unused_dynamic_clients_when_the_ttl_overflows() {
    // Not validated: `Fixture` does not call `ApplicationConfig::validate`.
    let normal = config().with_registration(
        RegistrationPolicy::new(RegistrationMode::Open)
            .with_unused_client_ttl(Some(Duration::hours(24))),
    );
    let fx = Fixture::with_config(normal);
    insert_dynamic(&fx, "probe");
    fx.env.clock.advance(Duration::hours(25));
    assert_eq!(
        block_on(fx.maintenance.purge_expired(&ctx()))
            .unwrap()
            .unused_clients_deleted,
        1
    );

    let huge = config().with_registration(
        RegistrationPolicy::new(RegistrationMode::Open).with_unused_client_ttl(Some(Duration::MAX)),
    );
    let fx = Fixture::with_config(huge);
    let id = insert_dynamic(&fx, "unused");
    fx.env.clock.advance(Duration::hours(25));
    let report = block_on(fx.maintenance.purge_expired(&ctx())).unwrap();
    assert_eq!(report.unused_clients_deleted, 0);
    assert_eq!(
        fx.env.store.state().clients[&id].status,
        ClientStatus::Active
    );
}
