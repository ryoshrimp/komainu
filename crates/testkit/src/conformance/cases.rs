//! The conformance cases, ported from the PostgreSQL adapter tests.

use komainu_domain::AuthorizationDetails;
use std::collections::BTreeMap;
use std::sync::Arc;

use komainu_application::{
    AssertionKind, AuditActor, AuditEvent, AuditKind, AuditOutcome, ListPage, PurgeCounts,
    RecordOutcome, StoreError, UnitOfWork, UnitOfWorkFactory, UsedAssertion, UserClaimsRecord,
};
use komainu_domain::*;

use super::fixtures::*;
use super::{CaseFailure, StoreCase};

type Store = Arc<dyn UnitOfWorkFactory>;
type CaseResult = Result<(), CaseFailure>;

macro_rules! ensure {
    ($cond:expr, $($message:tt)+) => {
        if !$cond {
            return Err(CaseFailure::new(format!($($message)+)));
        }
    };
}

macro_rules! ensure_eq {
    ($left:expr, $right:expr, $what:expr) => {{
        let (left, right) = (&$left, &$right);
        if left != right {
            return Err(CaseFailure::new(format!(
                "{}: expected {right:?}, got {left:?}",
                $what
            )));
        }
    }};
}

macro_rules! case {
    ($name:ident) => {
        StoreCase {
            name: stringify!($name),
            run: |store| Box::pin($name(store)),
        }
    };
}

pub(super) static CASES: [StoreCase; 53] = [
    case!(client_user_session_roundtrip),
    case!(authorization_flow_records_roundtrip),
    case!(resource_indicator_records_roundtrip),
    case!(authorization_details_roundtrip),
    case!(authentication_context_roundtrip),
    case!(grant_revoked_by_client_request_roundtrip),
    case!(audit_append_commits),
    case!(dropped_uow_is_rolled_back),
    case!(unique_violation_is_conflict),
    case!(client_duplicate_id_is_conflict),
    case!(client_allowed_origins_roundtrip),
    case!(client_frame_ancestors_roundtrip),
    case!(client_access_token_format_roundtrip),
    case!(client_introspection_allowed_roundtrip),
    case!(client_introspection_signed_response_alg_roundtrip),
    case!(client_introspection_encryption_roundtrip),
    case!(client_introspection_resources_roundtrip),
    case!(client_require_pushed_authorization_requests_roundtrip),
    case!(deferred_authorization_error_roundtrip),
    case!(pushed_authorization_request_roundtrip),
    case!(purge_expired_deletes_only_expired_rows),
    case!(client_dynamic_registration_roundtrip),
    case!(client_delete_unused_dynamic),
    case!(client_metadata_document_roundtrip),
    case!(client_delete_unused_metadata_document),
    case!(grant_revoked_by_client_metadata_invalidated_roundtrip),
    case!(initial_access_token_roundtrip),
    case!(purge_expired_deletes_deleted_clients_with_related_rows),
    case!(purge_audit_events_deletes_old_events),
    case!(concurrent_code_redemption_has_one_winner),
    case!(concurrent_mark_used_has_one_winner),
    case!(private_key_jwt_client_and_jwt_bearer_grant_roundtrip),
    case!(trusted_issuer_roundtrip),
    case!(subject_mapping_roundtrip),
    case!(user_claims_roundtrip),
    case!(resource_server_roundtrip),
    case!(used_assertion_replay),
    case!(dpop_client_and_jkt_updates_roundtrip),
    case!(certificate_bound_client_and_tokens_roundtrip),
    case!(signing_key_roundtrip_and_order),
    case!(signing_key_duplicate_kid_is_conflict),
    case!(signing_key_update_schedule_and_delete),
    case!(signing_key_uncommitted_insert_is_invisible),
    case!(authorization_code_exists_with_challenge),
    case!(pre_authorized_code_roundtrip_and_purge),
    case!(credential_signing_key_roundtrip_and_order),
    case!(credential_signing_key_duplicate_kid_is_conflict),
    case!(credential_signing_key_set_certificate_and_delete),
    case!(credential_signing_key_request_encryption_roundtrip),
    case!(device_authorization_roundtrip),
    case!(device_authorization_duplicate_user_code),
    case!(device_authorization_purge),
    case!(user_code_attempts_lock_update_and_purge),
];

async fn seed_client_in(uow: &mut dyn UnitOfWork, id: &str) -> CaseResult {
    uow.clients()
        .insert(&Client::from_record(client_record(id)))
        .await?;
    Ok(())
}

async fn seed_client(store: &Store, id: &str) -> CaseResult {
    let mut uow = store.begin().await?;
    uow.clients()
        .insert(&Client::from_record(client_record(id)))
        .await?;
    uow.commit().await?;
    Ok(())
}

async fn client_user_session_roundtrip(store: Store) -> CaseResult {
    let client = client_record("c1");
    let user = user_record(1, "alice");
    let session = LoginSessionRecord {
        authentication: auth_context(),
        id: hash(5),
        subject: subject("alice"),
        created_at: t(0),
        expires_at: t(60),
    };
    {
        let mut uow = store.begin().await?;
        uow.clients()
            .insert(&Client::from_record(client.clone()))
            .await?;
        uow.users().insert(&User::from_record(user.clone())).await?;
        uow.login_sessions()
            .insert(&LoginSession::from_record(session.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.clients().find(&client.id).await?.map(|c| c.to_record()),
        Some(client.clone()),
        "clients().find"
    );
    ensure_eq!(
        uow.clients()
            .find_for_update(&client.id)
            .await?
            .map(|c| c.to_record()),
        Some(client.clone()),
        "clients().find_for_update"
    );
    ensure!(
        uow.clients().find(&cid("none")).await?.is_none(),
        "clients().find of an unknown id returned a client"
    );
    ensure_eq!(
        uow.users().find(user.id).await?.map(|u| u.to_record()),
        Some(user.clone()),
        "users().find"
    );
    ensure_eq!(
        uow.users()
            .find_by_username(&user.username)
            .await?
            .map(|u| u.to_record()),
        Some(user.clone()),
        "users().find_by_username"
    );
    ensure_eq!(
        uow.login_sessions()
            .find(&session.id)
            .await?
            .map(|s| s.to_record()),
        Some(session.clone()),
        "login_sessions().find"
    );
    // update and list
    let mut changed = client.clone();
    changed.status = ClientStatus::Disabled;
    changed.updated_at = t(5);
    uow.clients()
        .update(&Client::from_record(changed.clone()))
        .await?;
    uow.clients()
        .insert(&Client::from_record(client_record("c2")))
        .await?;
    let page = ListPage {
        after: None,
        limit: 10,
    };
    let ids: Vec<_> = uow
        .clients()
        .list(&page)
        .await?
        .iter()
        .map(|c| c.to_record().id)
        .collect();
    ensure_eq!(ids, vec![cid("c1"), cid("c2")], "clients().list ids");
    let after = ListPage {
        after: Some(cid("c1")),
        limit: 1,
    };
    ensure_eq!(
        uow.clients().list(&after).await?.len(),
        1,
        "clients().list after c1 with limit 1"
    );
    let missing = Client::from_record(client_record("zzz"));
    ensure!(
        matches!(
            uow.clients().update(&missing).await,
            Err(StoreError::Other(_))
        ),
        "clients().update of a missing client must return StoreError::Other"
    );
    // sessions: delete and delete_by_subject
    ensure_eq!(
        uow.login_sessions()
            .delete_by_subject(&subject("alice"))
            .await?,
        1,
        "login_sessions().delete_by_subject"
    );
    uow.login_sessions().delete(&session.id).await?;
    Ok(())
}

async fn authorization_flow_records_roundtrip(store: Store) -> CaseResult {
    seed_client(&store, "c1").await?;
    let request = AuthorizationRequestRecord {
        authentication_requirements: AuthenticationRequirements::default(),
        login_completed_at: None,
        authentication: None,
        dpop_jkt: Some(jkt()),
        id: AuthorizationRequestId::new(uuid::Uuid::from_u128(7)),
        client_id: cid("c1"),
        redirect_uri: uri("https://a.example/cb"),
        redirect_uri_provided: true,
        scope: scope("read write"),
        resources: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        state: Some(State::try_new("xyz".to_owned()).unwrap()),
        csrf_token_hash: hash(2),
        issuer_state: Some(IssuerState::new("issuer-state-1").unwrap()),
        request_uri_hash: Some(hash(9)),
        signed_response: true,
        pkce: pkce(),
        status: AuthorizationRequestStatus::Approved,
        subject: Some(subject("alice")),
        created_at: t(0),
        updated_at: t(1),
        expires_at: t(600),
    };
    let query_request = AuthorizationRequestRecord {
        authentication_requirements: AuthenticationRequirements::default(),
        login_completed_at: None,
        authentication: None,
        id: AuthorizationRequestId::new(uuid::Uuid::from_u128(8)),
        request_uri_hash: None,
        signed_response: false,
        ..request.clone()
    };
    let mut grant = grant_record(1, "c1");
    grant.issuer_state = Some(IssuerState::new("issuer-state-1").unwrap());
    let code = AuthorizationCodeRecord {
        authentication: None,
        dpop_jkt: Some(jkt()),
        id: hash(1),
        client_id: cid("c1"),
        subject: subject("alice"),
        redirect_uri: uri("https://a.example/cb"),
        redirect_uri_provided: false,
        scope: scope("read"),
        resources: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        issuer_state: Some(IssuerState::new("issuer-state-1").unwrap()),
        pkce: pkce(),
        status: AuthorizationCodeStatus::Redeemed {
            grant_id: gid(1),
            redeemed_at: t(3),
        },
        issued_at: t(0),
        expires_at: t(60),
    };
    let consent = ConsentRecord {
        id: ConsentId {
            subject: subject("alice"),
            client_id: cid("c1"),
        },
        scope: scope("read"),
        resources: Vec::new(),
        created_at: t(0),
        updated_at: t(0),
    };
    let access = AccessTokenRecord {
        x5t_s256: None,
        dpop_jkt: Some(jkt()),
        id: hash(3),
        grant_id: gid(1),
        client_id: cid("c1"),
        subject: None,
        scope: scope("read"),
        audiences: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        issued_at: t(0),
        expires_at: t(3600),
        jti: Some("jti-1".to_owned()),
    };
    let refresh = RefreshTokenRecord {
        x5t_s256: None,
        dpop_jkt: Some(jkt()),
        instance_jkt: Some(jkt()),
        id: hash(4),
        grant_id: gid(1),
        client_id: cid("c1"),
        status: RefreshTokenStatus::Rotated { rotated_at: t(9) },
        issued_at: t(0),
        expires_at: t(7200),
    };
    let revoked = GrantRecord {
        authentication: None,
        id: gid(2),
        client_id: cid("c1"),
        subject: None,
        scope: ScopeSet::empty(),
        resources: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        issuer_state: None,
        origin: GrantOrigin::Extension {
            grant_type: ExtensionName::new("urn:example:grant").unwrap(),
        },
        status: GrantStatus::Revoked {
            revoked_at: t(4),
            reason: RevocationReason::RefreshTokenReplay,
        },
        created_at: t(0),
    };
    let pre_authorized = GrantRecord {
        authentication: None,
        id: gid(3),
        origin: GrantOrigin::PreAuthorizedCode { code_hash: hash(5) },
        ..revoked.clone()
    };
    {
        let mut uow = store.begin().await?;
        uow.authorization_requests()
            .insert(&AuthorizationRequest::from_record(request.clone()))
            .await?;
        uow.authorization_requests()
            .insert(&AuthorizationRequest::from_record(query_request.clone()))
            .await?;
        uow.grants()
            .insert(&Grant::from_record(grant.clone()))
            .await?;
        uow.grants()
            .insert(&Grant::from_record(revoked.clone()))
            .await?;
        uow.grants()
            .insert(&Grant::from_record(pre_authorized.clone()))
            .await?;
        uow.authorization_codes()
            .insert(&AuthorizationCode::from_record(code.clone()))
            .await?;
        uow.consents()
            .upsert(&Consent::from_record(consent.clone()))
            .await?;
        uow.access_tokens()
            .insert(&AccessToken::from_record(access.clone()))
            .await?;
        uow.refresh_tokens()
            .insert(&RefreshToken::from_record(refresh.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.authorization_requests()
            .find_for_update(request.id)
            .await?
            .map(|r| r.to_record()),
        Some(request.clone()),
        "authorization_requests().find_for_update"
    );
    ensure_eq!(
        uow.authorization_requests()
            .find_for_update(query_request.id)
            .await?
            .map(|r| r.to_record()),
        Some(query_request.clone()),
        "authorization_requests().find_for_update without request_uri_hash"
    );
    ensure_eq!(
        uow.authorization_codes()
            .find_for_update(&code.id)
            .await?
            .map(|c| c.to_record()),
        Some(code.clone()),
        "authorization_codes().find_for_update"
    );
    ensure_eq!(
        uow.consents()
            .find(&consent.id.subject, &consent.id.client_id)
            .await?
            .map(|c| c.to_record()),
        Some(consent.clone()),
        "consents().find"
    );
    ensure_eq!(
        uow.grants().find(gid(1)).await?.map(|g| g.to_record()),
        Some(grant.clone()),
        "grants().find"
    );
    ensure_eq!(
        uow.grants()
            .find_for_update(gid(2))
            .await?
            .map(|g| g.to_record()),
        Some(revoked.clone()),
        "grants().find_for_update"
    );
    ensure_eq!(
        uow.grants().find(gid(3)).await?.map(|g| g.to_record()),
        Some(pre_authorized.clone()),
        "grants().find pre_authorized_code"
    );
    ensure_eq!(
        uow.access_tokens()
            .find(&access.id)
            .await?
            .map(|a| a.to_record()),
        Some(access.clone()),
        "access_tokens().find"
    );
    ensure_eq!(
        uow.refresh_tokens()
            .find_for_update(&refresh.id)
            .await?
            .map(|r| r.to_record()),
        Some(refresh.clone()),
        "refresh_tokens().find_for_update"
    );
    // active grants only
    ensure_eq!(
        uow.grants().list_active_by_client(&cid("c1")).await?.len(),
        1,
        "grants().list_active_by_client"
    );
    ensure_eq!(
        uow.grants()
            .list_active_by_subject(&subject("alice"))
            .await?
            .len(),
        1,
        "grants().list_active_by_subject"
    );
    // upsert replaces
    let mut changed = consent.clone();
    changed.scope = scope("write");
    changed.updated_at = t(8);
    uow.consents()
        .upsert(&Consent::from_record(changed.clone()))
        .await?;
    ensure_eq!(
        uow.consents()
            .find(&consent.id.subject, &consent.id.client_id)
            .await?
            .map(|c| c.to_record()),
        Some(changed),
        "consents().find after upsert"
    );
    Ok(())
}

fn pushed(n: u8, client: &str, expires: i64, retain: i64) -> PushedAuthorizationRequest {
    PushedAuthorizationRequest::from_record(PushedAuthorizationRequestRecord {
        request_uri_hash: hash(n),
        client_id: cid(client),
        parameters: vec![
            ("response_type".to_owned(), "code".to_owned()),
            ("scope".to_owned(), "read write".to_owned()),
            ("state".to_owned(), "a \"quoted\" \u{3042} state".to_owned()),
        ],
        issuer_state: Some(IssuerState::new("issuer-state-1").unwrap()),
        created_at: t(0),
        expires_at: t(expires),
        used_at: None,
        retain_until: t(retain),
    })
}

async fn pushed_authorization_request_roundtrip(store: Store) -> CaseResult {
    seed_client(&store, "c1").await?;
    let request = pushed(41, "c1", 600, 1200);
    let mut uow = store.begin().await?;
    ensure!(
        uow.pushed_authorization_requests()
            .find(&hash(41))
            .await?
            .is_none(),
        "find returned a row before insert"
    );
    uow.pushed_authorization_requests().insert(&request).await?;
    uow.commit().await?;

    let mut uow = store.begin().await?;
    let duplicate = uow.pushed_authorization_requests().insert(&request).await;
    ensure!(
        matches!(duplicate, Err(StoreError::Conflict)),
        "duplicate insert: expected Conflict, got {duplicate:?}"
    );
    drop(uow);

    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.pushed_authorization_requests()
            .find(&hash(41))
            .await?
            .map(|r| r.to_record()),
        Some(request.to_record()),
        "find after roundtrip"
    );
    ensure!(
        !uow.pushed_authorization_requests()
            .mark_used(&hash(99), t(5))
            .await?,
        "mark_used of a missing row returned true"
    );
    ensure!(
        uow.pushed_authorization_requests()
            .mark_used(&hash(41), t(5))
            .await?,
        "first mark_used returned false"
    );
    ensure!(
        !uow.pushed_authorization_requests()
            .mark_used(&hash(41), t(6))
            .await?,
        "second mark_used returned true"
    );
    ensure_eq!(
        uow.pushed_authorization_requests()
            .find(&hash(41))
            .await?
            .and_then(|r| r.used_at()),
        Some(t(5)),
        "used_at after mark_used"
    );
    // Dropped without commit: the mark is rolled back.
    drop(uow);
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.pushed_authorization_requests()
            .find(&hash(41))
            .await?
            .map(|r| r.to_record()),
        Some(request.to_record()),
        "find after an uncommitted mark_used"
    );
    ensure!(
        uow.pushed_authorization_requests()
            .mark_used(&hash(41), t(5))
            .await?,
        "mark_used after the rollback returned false"
    );
    uow.commit().await?;
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.pushed_authorization_requests()
            .find(&hash(41))
            .await?
            .and_then(|r| r.used_at()),
        Some(t(5)),
        "used_at after a committed mark_used"
    );
    drop(uow);

    // An expired row is returned too; the caller decides.
    let expired = pushed(42, "c1", 10, 10);
    let mut uow = store.begin().await?;
    uow.pushed_authorization_requests().insert(&expired).await?;
    uow.commit().await?;
    let mut uow = store.begin().await?;
    let found = uow.pushed_authorization_requests().find(&hash(42)).await?;
    ensure!(
        found.is_some_and(|r| r.is_expired(t(10))),
        "find of an expired row did not return it"
    );
    drop(uow);
    Ok(())
}

async fn deferred_authorization_error_roundtrip(store: Store) -> CaseResult {
    seed_client(&store, "c1").await?;
    let record = DeferredAuthorizationErrorRecord {
        id: AuthorizationRequestId::new(uuid::Uuid::from_u128(21)),
        client_id: cid("c1"),
        redirect_uri: uri("https://a.example/cb"),
        state: Some(State::try_new("xyz".to_owned()).unwrap()),
        error: "invalid_scope".to_owned(),
        error_description: "scope is not allowed".to_owned(),
        csrf_token_hash: hash(2),
        signed_response: true,
        created_at: t(0),
        expires_at: t(600),
    };
    let id = record.id;
    let error = DeferredAuthorizationError::from_record(record.clone());
    let mut uow = store.begin().await?;
    ensure!(
        uow.deferred_authorization_errors()
            .find(id)
            .await?
            .is_none(),
        "find returned a row before insert"
    );
    uow.deferred_authorization_errors().insert(&error).await?;
    uow.commit().await?;

    let mut uow = store.begin().await?;
    let found = uow.deferred_authorization_errors().find(id).await?;
    ensure_eq!(
        found.map(|e| e.to_record()),
        Some(record),
        "deferred error after roundtrip"
    );
    let duplicate = uow.deferred_authorization_errors().insert(&error).await;
    ensure!(
        matches!(duplicate, Err(StoreError::Conflict)),
        "duplicate insert: expected Conflict, got {duplicate:?}"
    );
    drop(uow);

    let mut uow = store.begin().await?;
    ensure!(
        uow.deferred_authorization_errors().delete(id).await?,
        "delete of an existing row returned false"
    );
    ensure!(
        !uow.deferred_authorization_errors().delete(id).await?,
        "second delete returned true"
    );
    ensure!(
        uow.deferred_authorization_errors()
            .find(id)
            .await?
            .is_none(),
        "find returned a row after delete"
    );
    Ok(())
}

async fn audit_append_commits(store: Store) -> CaseResult {
    let event = AuditEvent {
        id: uuid::Uuid::from_u128(1),
        occurred_at: t(0),
        kind: AuditKind::ClientRegistered,
        outcome: AuditOutcome::Success,
        actor: AuditActor::Admin,
        request_id: "req-1".to_owned(),
        client_ip: Some("192.0.2.1".parse().unwrap()),
        client_id: None,
        subject: None,
        details: BTreeMap::from([("k", "v".to_owned())]),
    };
    let mut uow = store.begin().await?;
    uow.audit_log().append(&event).await?;
    uow.commit().await?;
    Ok(())
}

async fn resource_indicator_records_roundtrip(store: Store) -> CaseResult {
    seed_client(&store, "c1").await?;
    let res = |v: &str| ResourceUri::try_new(v).unwrap();
    let resources = vec![res("https://b.example"), res("https://a.example/")];
    let request = AuthorizationRequestRecord {
        authentication_requirements: AuthenticationRequirements::default(),
        login_completed_at: None,
        authentication: None,
        dpop_jkt: None,
        id: AuthorizationRequestId::new(uuid::Uuid::from_u128(7)),
        client_id: cid("c1"),
        redirect_uri: uri("https://a.example/cb"),
        redirect_uri_provided: true,
        scope: scope("read"),
        resources: resources.clone(),
        authorization_details: AuthorizationDetails::none(),
        state: None,
        csrf_token_hash: hash(2),
        issuer_state: None,
        request_uri_hash: None,
        signed_response: false,
        pkce: pkce(),
        status: AuthorizationRequestStatus::Pending,
        subject: None,
        created_at: t(0),
        updated_at: t(0),
        expires_at: t(600),
    };
    let code = AuthorizationCodeRecord {
        authentication: None,
        dpop_jkt: None,
        id: hash(1),
        client_id: cid("c1"),
        subject: subject("alice"),
        redirect_uri: uri("https://a.example/cb"),
        redirect_uri_provided: true,
        scope: scope("read"),
        resources: resources.clone(),
        authorization_details: AuthorizationDetails::none(),
        issuer_state: None,
        pkce: pkce(),
        status: AuthorizationCodeStatus::Issued,
        issued_at: t(0),
        expires_at: t(60),
    };
    let consent = ConsentRecord {
        id: ConsentId {
            subject: subject("alice"),
            client_id: cid("c1"),
        },
        scope: scope("read"),
        resources: resources.clone(),
        created_at: t(0),
        updated_at: t(0),
    };
    let mut grant = grant_record(1, "c1");
    grant.resources = resources.clone();
    let access = AccessTokenRecord {
        x5t_s256: None,
        dpop_jkt: None,
        id: hash(3),
        grant_id: gid(1),
        client_id: cid("c1"),
        subject: None,
        scope: scope("read"),
        audiences: vec![res("https://a.example/")],
        authorization_details: AuthorizationDetails::none(),
        issued_at: t(0),
        expires_at: t(3600),
        jti: None,
    };
    {
        let mut uow = store.begin().await?;
        uow.authorization_requests()
            .insert(&AuthorizationRequest::from_record(request.clone()))
            .await?;
        uow.grants()
            .insert(&Grant::from_record(grant.clone()))
            .await?;
        uow.authorization_codes()
            .insert(&AuthorizationCode::from_record(code.clone()))
            .await?;
        uow.consents()
            .upsert(&Consent::from_record(consent.clone()))
            .await?;
        uow.access_tokens()
            .insert(&AccessToken::from_record(access.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.authorization_requests()
            .find_for_update(request.id)
            .await?
            .map(|r| r.to_record()),
        Some(request.clone()),
        "authorization_requests().find_for_update resources"
    );
    ensure_eq!(
        uow.authorization_codes()
            .find_for_update(&code.id)
            .await?
            .map(|c| c.to_record()),
        Some(code.clone()),
        "authorization_codes().find_for_update resources"
    );
    ensure_eq!(
        uow.consents()
            .find(&consent.id.subject, &consent.id.client_id)
            .await?
            .map(|c| c.to_record()),
        Some(consent.clone()),
        "consents().find resources"
    );
    ensure_eq!(
        uow.grants().find(gid(1)).await?.map(|g| g.to_record()),
        Some(grant.clone()),
        "grants().find resources"
    );
    ensure_eq!(
        uow.access_tokens()
            .find(&access.id)
            .await?
            .map(|a| a.to_record()),
        Some(access.clone()),
        "access_tokens().find audiences"
    );
    // An upsert replaces the consent's resources.
    let mut consent = consent;
    consent.resources.push(res("https://c.example"));
    uow.consents()
        .upsert(&Consent::from_record(consent.clone()))
        .await?;
    ensure_eq!(
        uow.consents()
            .find(&consent.id.subject, &consent.id.client_id)
            .await?
            .map(|c| c.to_record()),
        Some(consent),
        "consents().find after upsert of resources"
    );
    Ok(())
}

async fn authorization_details_roundtrip(store: Store) -> CaseResult {
    let details = AuthorizationDetails::parse(
        r#"[{"type":"payment","locations":["https://pay.example/"],"actions":["initiate"],
            "instructedAmount":{"currency":"EUR","amount":"123.50"}},
           {"type":"account_information","identifier":"x"}]"#,
    )
    .unwrap();
    let types = vec![
        AuthorizationDetailType::try_new("payment").unwrap(),
        AuthorizationDetailType::try_new("account_information").unwrap(),
    ];
    let mut client = client_record("c1");
    client.authorization_details_types = types.clone();
    {
        let mut uow = store.begin().await?;
        uow.clients()
            .insert(&Client::from_record(client.clone()))
            .await?;
        uow.commit().await?;
    }
    let request = AuthorizationRequestRecord {
        authentication_requirements: AuthenticationRequirements::default(),
        login_completed_at: None,
        authentication: None,
        dpop_jkt: None,
        id: AuthorizationRequestId::new(uuid::Uuid::from_u128(7)),
        client_id: cid("c1"),
        redirect_uri: uri("https://a.example/cb"),
        redirect_uri_provided: true,
        scope: scope("read"),
        resources: Vec::new(),
        authorization_details: details.clone(),
        state: None,
        csrf_token_hash: hash(2),
        issuer_state: None,
        request_uri_hash: None,
        signed_response: false,
        pkce: pkce(),
        status: AuthorizationRequestStatus::Pending,
        subject: None,
        created_at: t(0),
        updated_at: t(0),
        expires_at: t(600),
    };
    let code = AuthorizationCodeRecord {
        authentication: None,
        dpop_jkt: None,
        id: hash(1),
        client_id: cid("c1"),
        subject: subject("alice"),
        redirect_uri: uri("https://a.example/cb"),
        redirect_uri_provided: true,
        scope: scope("read"),
        resources: Vec::new(),
        authorization_details: details.clone(),
        issuer_state: None,
        pkce: pkce(),
        status: AuthorizationCodeStatus::Issued,
        issued_at: t(0),
        expires_at: t(60),
    };
    let mut grant = grant_record(1, "c1");
    grant.authorization_details = details.clone();
    let access = AccessTokenRecord {
        x5t_s256: None,
        dpop_jkt: None,
        id: hash(3),
        grant_id: gid(1),
        client_id: cid("c1"),
        subject: None,
        scope: scope("read"),
        audiences: Vec::new(),
        authorization_details: details.clone(),
        issued_at: t(0),
        expires_at: t(3600),
        jti: None,
    };
    {
        let mut uow = store.begin().await?;
        uow.authorization_requests()
            .insert(&AuthorizationRequest::from_record(request.clone()))
            .await?;
        uow.grants()
            .insert(&Grant::from_record(grant.clone()))
            .await?;
        uow.authorization_codes()
            .insert(&AuthorizationCode::from_record(code.clone()))
            .await?;
        uow.access_tokens()
            .insert(&AccessToken::from_record(access.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.clients().find(&client.id).await?.map(|c| c.to_record()),
        Some(client.clone()),
        "clients().find authorization_details_types"
    );
    ensure_eq!(
        uow.authorization_requests()
            .find_for_update(request.id)
            .await?
            .map(|r| r.to_record()),
        Some(request.clone()),
        "authorization_requests().find_for_update authorization_details"
    );
    ensure_eq!(
        uow.authorization_codes()
            .find_for_update(&code.id)
            .await?
            .map(|c| c.to_record()),
        Some(code.clone()),
        "authorization_codes().find_for_update authorization_details"
    );
    ensure_eq!(
        uow.grants().find(gid(1)).await?.map(|g| g.to_record()),
        Some(grant.clone()),
        "grants().find authorization_details"
    );
    ensure_eq!(
        uow.access_tokens()
            .find(&access.id)
            .await?
            .map(|a| a.to_record()),
        Some(access.clone()),
        "access_tokens().find authorization_details"
    );
    // Updates replace the stored values.
    let narrowed = AuthorizationDetails::parse(r#"[{"type":"payment"}]"#).unwrap();
    let mut request = request;
    request.authorization_details = narrowed.clone();
    uow.authorization_requests()
        .update(&AuthorizationRequest::from_record(request.clone()))
        .await?;
    ensure_eq!(
        uow.authorization_requests()
            .find_for_update(request.id)
            .await?
            .map(|r| r.to_record()),
        Some(request),
        "authorization_requests().find_for_update after update of authorization_details"
    );
    let mut code = code;
    code.authorization_details = narrowed.clone();
    uow.authorization_codes()
        .update(&AuthorizationCode::from_record(code.clone()))
        .await?;
    ensure_eq!(
        uow.authorization_codes()
            .find_for_update(&code.id)
            .await?
            .map(|c| c.to_record()),
        Some(code),
        "authorization_codes().find_for_update after update of authorization_details"
    );
    grant.authorization_details = narrowed;
    uow.grants()
        .update(&Grant::from_record(grant.clone()))
        .await?;
    ensure_eq!(
        uow.grants().find(gid(1)).await?.map(|g| g.to_record()),
        Some(grant),
        "grants().find after update of authorization_details"
    );
    client.authorization_details_types = vec![AuthorizationDetailType::try_new("other").unwrap()];
    uow.clients()
        .update(&Client::from_record(client.clone()))
        .await?;
    ensure_eq!(
        uow.clients().find(&client.id).await?.map(|c| c.to_record()),
        Some(client.clone()),
        "clients().find after update of authorization_details_types"
    );
    client.authorization_details_types = Vec::new();
    uow.clients()
        .update(&Client::from_record(client.clone()))
        .await?;
    ensure_eq!(
        uow.clients().find(&client.id).await?.map(|c| c.to_record()),
        Some(client),
        "clients().find after clearing authorization_details_types"
    );
    Ok(())
}

/// The authentication context and requirements survive insert and update.
async fn authentication_context_roundtrip(store: Store) -> CaseResult {
    seed_client(&store, "c1").await?;
    let session = LoginSessionRecord {
        id: hash(5),
        subject: subject("alice"),
        authentication: auth_context(),
        created_at: t(0),
        expires_at: t(60),
    };
    // No `acr` and no `amr` is a context of its own, not a missing one.
    let bare = LoginSessionRecord {
        id: hash(6),
        authentication: AuthenticationContext::try_new(t(-90), None, Vec::new()).unwrap(),
        ..session.clone()
    };
    let mut request = AuthorizationRequestRecord {
        authentication_requirements: AuthenticationRequirements {
            max_age: Some(MaxAge::try_new(MaxAge::MAX_SECONDS).unwrap()),
            acr_values: ["b", "a"]
                .map(|v| Acr::try_new(v.to_owned()).unwrap())
                .to_vec(),
            prompt: vec![Prompt::Login],
            login_hint: Some(LoginHint::try_new("alice@example.com".to_owned()).unwrap()),
        },
        login_completed_at: None,
        authentication: None,
        dpop_jkt: None,
        id: AuthorizationRequestId::new(uuid::Uuid::from_u128(7)),
        client_id: cid("c1"),
        redirect_uri: uri("https://a.example/cb"),
        redirect_uri_provided: true,
        scope: scope("read"),
        resources: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        state: None,
        csrf_token_hash: hash(2),
        issuer_state: None,
        request_uri_hash: None,
        signed_response: false,
        pkce: pkce(),
        status: AuthorizationRequestStatus::Pending,
        subject: None,
        created_at: t(0),
        updated_at: t(0),
        expires_at: t(600),
    };
    let mut code = AuthorizationCodeRecord {
        authentication: Some(auth_context()),
        dpop_jkt: None,
        id: hash(1),
        client_id: cid("c1"),
        subject: subject("alice"),
        redirect_uri: uri("https://a.example/cb"),
        redirect_uri_provided: true,
        scope: scope("read"),
        resources: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        issuer_state: None,
        pkce: pkce(),
        status: AuthorizationCodeStatus::Issued,
        issued_at: t(0),
        expires_at: t(60),
    };
    let mut grant = grant_record(1, "c1");
    grant.authentication = Some(auth_context());
    let without = grant_record(2, "c1");
    {
        let mut uow = store.begin().await?;
        for s in [&session, &bare] {
            uow.login_sessions()
                .insert(&LoginSession::from_record(s.clone()))
                .await?;
        }
        uow.authorization_requests()
            .insert(&AuthorizationRequest::from_record(request.clone()))
            .await?;
        for g in [&grant, &without] {
            uow.grants().insert(&Grant::from_record(g.clone())).await?;
        }
        uow.authorization_codes()
            .insert(&AuthorizationCode::from_record(code.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    for s in [&session, &bare] {
        ensure_eq!(
            uow.login_sessions()
                .find(&s.id)
                .await?
                .map(|s| s.to_record()),
            Some(s.clone()),
            "login_sessions().find"
        );
    }
    ensure_eq!(
        uow.authorization_requests()
            .find_for_update(request.id)
            .await?
            .map(|r| r.to_record()),
        Some(request.clone()),
        "authorization_requests().find_for_update"
    );
    ensure_eq!(
        uow.authorization_codes()
            .find_for_update(&code.id)
            .await?
            .map(|c| c.to_record()),
        Some(code.clone()),
        "authorization_codes().find_for_update"
    );
    for g in [&grant, &without] {
        ensure_eq!(
            uow.grants().find(g.id).await?.map(|g| g.to_record()),
            Some(g.clone()),
            "grants().find"
        );
    }
    // Updates replace the stored values.
    let changed = AuthenticationContext::try_new(t(-5), None, Vec::new()).unwrap();
    request.authentication_requirements = AuthenticationRequirements {
        prompt: vec![Prompt::None],
        ..AuthenticationRequirements::default()
    };
    request.login_completed_at = Some(t(3));
    request.authentication = Some(auth_context());
    uow.authorization_requests()
        .update(&AuthorizationRequest::from_record(request.clone()))
        .await?;
    ensure_eq!(
        uow.authorization_requests()
            .find_for_update(request.id)
            .await?
            .map(|r| r.to_record()),
        Some(request),
        "authorization_requests().find_for_update after update"
    );
    code.authentication = Some(changed.clone());
    uow.authorization_codes()
        .update(&AuthorizationCode::from_record(code.clone()))
        .await?;
    ensure_eq!(
        uow.authorization_codes()
            .find_for_update(&code.id)
            .await?
            .map(|c| c.to_record()),
        Some(code),
        "authorization_codes().find_for_update after update"
    );
    grant.authentication = Some(changed);
    uow.grants()
        .update(&Grant::from_record(grant.clone()))
        .await?;
    ensure_eq!(
        uow.grants().find(grant.id).await?.map(|g| g.to_record()),
        Some(grant),
        "grants().find after update"
    );
    Ok(())
}

async fn grant_revoked_by_client_request_roundtrip(store: Store) -> CaseResult {
    seed_client(&store, "c1").await?;
    let record = GrantRecord {
        authentication: None,
        id: gid(1),
        client_id: cid("c1"),
        subject: None,
        scope: ScopeSet::empty(),
        resources: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        issuer_state: None,
        origin: GrantOrigin::ClientCredentials,
        status: GrantStatus::Active,
        created_at: t(0),
    };
    {
        let mut uow = store.begin().await?;
        let mut grant = Grant::from_record(record.clone());
        uow.grants().insert(&grant).await?;
        grant.revoke(RevocationReason::ClientRequest, t(5));
        uow.grants().update(&grant).await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.grants()
            .find(gid(1))
            .await?
            .map(|g| g.to_record().status),
        Some(GrantStatus::Revoked {
            revoked_at: t(5),
            reason: RevocationReason::ClientRequest,
        }),
        "grants().find after revoke(ClientRequest)"
    );
    Ok(())
}

async fn dropped_uow_is_rolled_back(store: Store) -> CaseResult {
    {
        let mut uow = store.begin().await?;
        uow.users()
            .insert(&User::from_record(user_record(1, "alice")))
            .await?;
    }
    let mut other = store.begin().await?;
    ensure!(
        other
            .users()
            .find(UserId::new(uuid::Uuid::from_u128(1)))
            .await?
            .is_none(),
        "a user written by a dropped unit of work is visible"
    );
    Ok(())
}

async fn unique_violation_is_conflict(store: Store) -> CaseResult {
    let mut uow = store.begin().await?;
    uow.users()
        .insert(&User::from_record(user_record(1, "alice")))
        .await?;
    let dup = User::from_record(user_record(2, "alice"));
    ensure!(
        matches!(uow.users().insert(&dup).await, Err(StoreError::Conflict)),
        "inserting a second user with the same username must return StoreError::Conflict"
    );
    Ok(())
}

async fn client_duplicate_id_is_conflict(store: Store) -> CaseResult {
    seed_client(&store, "c1").await?;
    let mut uow = store.begin().await?;
    ensure!(
        matches!(
            uow.clients()
                .insert(&Client::from_record(client_record("c1")))
                .await,
            Err(StoreError::Conflict)
        ),
        "inserting a client with an existing id must return StoreError::Conflict"
    );
    Ok(())
}

async fn client_allowed_origins_roundtrip(store: Store) -> CaseResult {
    let origin = |v: &str| Origin::try_new(v).unwrap();
    let mut record = client_record("c1");
    record.client_type = ClientType::Public;
    record.auth_method = TokenEndpointAuthMethod::None;
    record.secret_hash = None;
    record.allowed_origins = vec![
        origin("https://b.example"),
        origin("https://a.example:8443"),
    ];
    {
        let mut uow = store.begin().await?;
        uow.clients()
            .insert(&Client::from_record(record.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record.clone()),
        "clients().find after insert with allowed_origins"
    );
    record.allowed_origins = vec![origin("https://c.example")];
    uow.clients()
        .update(&Client::from_record(record.clone()))
        .await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record),
        "clients().find after update of allowed_origins"
    );
    Ok(())
}

async fn client_frame_ancestors_roundtrip(store: Store) -> CaseResult {
    let origin = |v: &str| Origin::try_new(v).unwrap();
    let mut record = client_record("c1");
    record.frame_ancestors = vec![
        origin("https://b.example"),
        origin("https://a.example:8443"),
    ];
    {
        let mut uow = store.begin().await?;
        uow.clients()
            .insert(&Client::from_record(record.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record.clone()),
        "clients().find after insert with frame_ancestors"
    );
    record.frame_ancestors = vec![origin("https://c.example")];
    uow.clients()
        .update(&Client::from_record(record.clone()))
        .await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record.clone()),
        "clients().find after update of frame_ancestors"
    );
    record.frame_ancestors = Vec::new();
    uow.clients()
        .update(&Client::from_record(record.clone()))
        .await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record),
        "clients().find after clearing frame_ancestors"
    );
    Ok(())
}

async fn client_access_token_format_roundtrip(store: Store) -> CaseResult {
    let uri = |v: &str| ResourceUri::try_new(v).unwrap();
    let mut record = client_record("c1");
    record.access_token.format = AccessTokenFormat::Jwt;
    record.access_token.audiences = vec![uri("https://b.example"), uri("https://a.example/v1")];
    record.access_token.signing_alg = SigningAlgorithm::Es256;
    {
        let mut uow = store.begin().await?;
        uow.clients()
            .insert(&Client::from_record(record.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record.clone()),
        "clients().find after insert with access token format"
    );
    record.access_token.format = AccessTokenFormat::Opaque;
    record.access_token.audiences = Vec::new();
    record.access_token.signing_alg = SigningAlgorithm::Rs256;
    uow.clients()
        .update(&Client::from_record(record.clone()))
        .await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record),
        "clients().find after update of access token format"
    );
    Ok(())
}

async fn client_introspection_allowed_roundtrip(store: Store) -> CaseResult {
    let mut record = client_record("c1");
    record.introspection.allowed = true;
    record.introspection.resources = vec![ResourceUri::try_new("https://api.example").unwrap()];
    {
        let mut uow = store.begin().await?;
        uow.clients()
            .insert(&Client::from_record(record.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record.clone()),
        "clients().find after insert with introspection_allowed"
    );
    record.introspection.allowed = false;
    record.introspection.resources = Vec::new();
    uow.clients()
        .update(&Client::from_record(record.clone()))
        .await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record),
        "clients().find after update of introspection_allowed"
    );
    Ok(())
}

async fn client_require_pushed_authorization_requests_roundtrip(store: Store) -> CaseResult {
    let mut record = client_record("c1");
    record.authorization.require_pushed_requests = true;
    {
        let mut uow = store.begin().await?;
        uow.clients()
            .insert(&Client::from_record(record.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record.clone()),
        "clients().find after insert with require_pushed_authorization_requests"
    );
    record.authorization.require_pushed_requests = false;
    uow.clients()
        .update(&Client::from_record(record.clone()))
        .await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record),
        "clients().find after update of require_pushed_authorization_requests"
    );
    Ok(())
}

async fn client_introspection_signed_response_alg_roundtrip(store: Store) -> CaseResult {
    let mut record = client_record("c1");
    record.introspection.signed_response_alg = SigningAlgorithm::Es256;
    {
        let mut uow = store.begin().await?;
        uow.clients()
            .insert(&Client::from_record(record.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record.clone()),
        "clients().find after insert with introspection_signed_response_alg"
    );
    record.introspection.signed_response_alg = SigningAlgorithm::Rs256;
    uow.clients()
        .update(&Client::from_record(record.clone()))
        .await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record),
        "clients().find after update of introspection_signed_response_alg"
    );
    Ok(())
}

async fn client_introspection_encryption_roundtrip(store: Store) -> CaseResult {
    let mut record = client_record("c1");
    record.keys = Some(ClientKeys::Jwks(jwks_document()));
    record.introspection.encryption = Some(JweSettings {
        alg: JweAlgorithm::EcdhEsA128Kw,
        enc: JweEncryption::A256Gcm,
    });
    {
        let mut uow = store.begin().await?;
        uow.clients()
            .insert(&Client::from_record(record.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record.clone()),
        "clients().find after insert with introspection_encryption"
    );
    record.introspection.encryption = Some(JweSettings {
        alg: JweAlgorithm::RsaOaep256,
        enc: JweEncryption::A128Gcm,
    });
    uow.clients()
        .update(&Client::from_record(record.clone()))
        .await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record.clone()),
        "clients().find after changing introspection_encryption"
    );
    // `Some(None)` of `ClientUpdate`: the settings go away and the client reads back without them.
    let mut client = uow
        .clients()
        .find(&record.id)
        .await?
        .ok_or_else(|| CaseFailure::new("the client is missing"))?;
    client
        .update(
            ClientUpdate {
                introspection: IntrospectionUpdate {
                    encryption: Some(None),
                    ..Default::default()
                },
                ..Default::default()
            },
            t(2),
        )
        .map_err(|e| CaseFailure::new(format!("Client::update failed: {e}")))?;
    uow.clients().update(&client).await?;
    record.introspection.encryption = None;
    let read = uow.clients().find(&record.id).await?.map(|c| c.to_record());
    ensure_eq!(
        read.as_ref().map(|r| r.introspection.encryption),
        Some(None),
        "clients().find after removing introspection_encryption"
    );
    Ok(())
}

async fn client_introspection_resources_roundtrip(store: Store) -> CaseResult {
    let uri = |v: &str| ResourceUri::try_new(v).unwrap();
    let mut record = client_record("c1");
    record.introspection.allowed = true;
    record.introspection.resources = vec![uri("https://b.example"), uri("https://a.example/")];
    {
        let mut uow = store.begin().await?;
        uow.clients()
            .insert(&Client::from_record(record.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record.clone()),
        "clients().find after insert with introspection_resources"
    );
    record.introspection.resources = vec![uri("https://c.example")];
    uow.clients()
        .update(&Client::from_record(record.clone()))
        .await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record.clone()),
        "clients().find after update of introspection_resources"
    );
    record.introspection.allowed = false;
    record.introspection.resources = Vec::new();
    uow.clients()
        .update(&Client::from_record(record.clone()))
        .await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record),
        "clients().find after clearing introspection_resources"
    );
    Ok(())
}

async fn purge_expired_deletes_only_expired_rows(store: Store) -> CaseResult {
    seed_client(&store, "c1").await?;
    let cutoff = t(1000);
    let session = |n: u8, expires: i64| {
        LoginSession::from_record(LoginSessionRecord {
            authentication: auth_context(),
            id: hash(n),
            subject: subject("alice"),
            created_at: t(0),
            expires_at: t(expires),
        })
    };
    let mut kept_grant = grant_record(1, "c1");
    kept_grant.created_at = t(0);
    let mut gone_grant = grant_record(2, "c1");
    gone_grant.created_at = t(0);
    let mut new_grant = grant_record(3, "c1");
    new_grant.created_at = t(2000);
    let access = |n: u8, grant: u128, expires: i64| {
        AccessToken::from_record(AccessTokenRecord {
            x5t_s256: None,
            dpop_jkt: None,
            id: hash(n),
            grant_id: gid(grant),
            client_id: cid("c1"),
            subject: None,
            scope: ScopeSet::empty(),
            audiences: Vec::new(),
            authorization_details: AuthorizationDetails::none(),
            issued_at: t(0),
            expires_at: t(expires),
            jti: None,
        })
    };
    let code = |n: u8, expires: i64| {
        AuthorizationCode::from_record(AuthorizationCodeRecord {
            authentication: None,
            dpop_jkt: None,
            id: hash(n),
            client_id: cid("c1"),
            subject: subject("alice"),
            redirect_uri: uri("https://a.example/cb"),
            redirect_uri_provided: true,
            scope: scope("read"),
            resources: Vec::new(),
            authorization_details: AuthorizationDetails::none(),
            issuer_state: None,
            pkce: pkce(),
            status: AuthorizationCodeStatus::Issued,
            issued_at: t(0),
            expires_at: t(expires),
        })
    };
    let refresh = |n: u8, expires: i64| {
        RefreshToken::from_record(RefreshTokenRecord {
            x5t_s256: None,
            dpop_jkt: None,
            instance_jkt: None,
            id: hash(n),
            grant_id: gid(1),
            client_id: cid("c1"),
            status: RefreshTokenStatus::Active,
            issued_at: t(0),
            expires_at: t(expires),
        })
    };
    let request = |n: u128, expires: i64| {
        AuthorizationRequest::from_record(AuthorizationRequestRecord {
            authentication_requirements: AuthenticationRequirements::default(),
            login_completed_at: None,
            authentication: None,
            dpop_jkt: None,
            id: AuthorizationRequestId::new(uuid::Uuid::from_u128(n)),
            client_id: cid("c1"),
            redirect_uri: uri("https://a.example/cb"),
            redirect_uri_provided: true,
            scope: scope("read"),
            resources: Vec::new(),
            authorization_details: AuthorizationDetails::none(),
            state: None,
            csrf_token_hash: hash(9),
            issuer_state: None,
            request_uri_hash: None,
            signed_response: false,
            pkce: pkce(),
            status: AuthorizationRequestStatus::Pending,
            subject: None,
            created_at: t(0),
            updated_at: t(0),
            expires_at: t(expires),
        })
    };
    let deferred = |n: u128, expires: i64| {
        DeferredAuthorizationError::from_record(DeferredAuthorizationErrorRecord {
            id: AuthorizationRequestId::new(uuid::Uuid::from_u128(n)),
            client_id: cid("c1"),
            redirect_uri: uri("https://a.example/cb"),
            state: None,
            error: "invalid_scope".to_owned(),
            error_description: "scope is not allowed".to_owned(),
            csrf_token_hash: hash(9),
            signed_response: false,
            created_at: t(0),
            expires_at: t(expires),
        })
    };
    let mut uow = store.begin().await?;
    // Each table gets one row expiring exactly at the cutoff (deleted) and one just after
    // (kept).
    uow.login_sessions().insert(&session(1, 1000)).await?;
    uow.login_sessions().insert(&session(2, 1001)).await?;
    for g in [kept_grant, gone_grant, new_grant] {
        uow.grants().insert(&Grant::from_record(g)).await?;
    }
    // Expired token on grant 2 is purged, freeing the grant; grant 1 keeps a live token.
    uow.access_tokens().insert(&access(3, 2, 1000)).await?;
    uow.access_tokens().insert(&access(4, 1, 1001)).await?;
    uow.refresh_tokens().insert(&refresh(5, 1000)).await?;
    uow.refresh_tokens().insert(&refresh(6, 1001)).await?;
    uow.authorization_codes().insert(&code(7, 1000)).await?;
    uow.authorization_codes().insert(&code(8, 1001)).await?;
    uow.authorization_requests()
        .insert(&request(1, 1000))
        .await?;
    uow.authorization_requests()
        .insert(&request(2, 1001))
        .await?;
    uow.deferred_authorization_errors()
        .insert(&deferred(11, 1000))
        .await?;
    uow.deferred_authorization_errors()
        .insert(&deferred(12, 1001))
        .await?;
    uow.pushed_authorization_requests()
        .insert(&pushed(21, "c1", 1000, 1000))
        .await?;
    uow.pushed_authorization_requests()
        .insert(&pushed(22, "c1", 1001, 1001))
        .await?;
    // Expired at the cutoff, but kept until `retain_until`.
    uow.pushed_authorization_requests()
        .insert(&pushed(23, "c1", 1000, 1001))
        .await?;
    // Used assertions are purged only when strictly older than the cutoff.
    for (jti, expires) in [("old", 999), ("edge", 1000), ("new", 1001)] {
        uow.used_assertions()
            .record(&used_assertion(
                AssertionKind::AuthorizationGrant,
                jti,
                expires,
            ))
            .await?;
    }
    let counts = uow.purge().purge_expired(cutoff).await?;
    ensure_eq!(
        counts,
        PurgeCounts {
            authorization_requests: 1,
            deferred_authorization_errors: 1,
            pushed_authorization_requests: 1,
            authorization_codes: 1,
            pre_authorized_codes: 0,
            device_authorizations: 0,
            user_code_attempts: 0,
            access_tokens: 1,
            refresh_tokens: 1,
            login_sessions: 1,
            grants: 1,
            used_assertions: 1,
            clients: 0,
        },
        "purge_expired counts"
    );
    ensure!(
        uow.grants().find(gid(1)).await?.is_some(),
        "grant 1 (still has a live token) was purged"
    );
    ensure!(
        uow.grants().find(gid(2)).await?.is_none(),
        "grant 2 (expired token purged) was kept"
    );
    ensure!(
        uow.grants().find(gid(3)).await?.is_some(),
        "grant 3 (created after the cutoff) was purged"
    );
    ensure!(
        uow.access_tokens().find(&hash(3)).await?.is_none(),
        "access token expiring at the cutoff was kept"
    );
    ensure!(
        uow.access_tokens().find(&hash(4)).await?.is_some(),
        "access token expiring after the cutoff was purged"
    );
    ensure!(
        uow.refresh_tokens()
            .find_for_update(&hash(5))
            .await?
            .is_none(),
        "refresh token expiring at the cutoff was kept"
    );
    ensure!(
        uow.refresh_tokens()
            .find_for_update(&hash(6))
            .await?
            .is_some(),
        "refresh token expiring after the cutoff was purged"
    );
    ensure!(
        uow.authorization_codes()
            .find_for_update(&hash(7))
            .await?
            .is_none(),
        "authorization code expiring at the cutoff was kept"
    );
    ensure!(
        uow.authorization_codes()
            .find_for_update(&hash(8))
            .await?
            .is_some(),
        "authorization code expiring after the cutoff was purged"
    );
    let req_id = |n: u128| AuthorizationRequestId::new(uuid::Uuid::from_u128(n));
    ensure!(
        uow.authorization_requests()
            .find_for_update(req_id(1))
            .await?
            .is_none(),
        "authorization request expiring at the cutoff was kept"
    );
    ensure!(
        uow.authorization_requests()
            .find_for_update(req_id(2))
            .await?
            .is_some(),
        "authorization request expiring after the cutoff was purged"
    );
    ensure!(
        uow.deferred_authorization_errors()
            .find(req_id(11))
            .await?
            .is_none(),
        "deferred error expiring at the cutoff was kept"
    );
    ensure!(
        uow.deferred_authorization_errors()
            .find(req_id(12))
            .await?
            .is_some(),
        "deferred error expiring after the cutoff was purged"
    );
    ensure!(
        uow.pushed_authorization_requests()
            .find(&hash(21))
            .await?
            .is_none(),
        "pushed authorization request expiring at the cutoff was kept"
    );
    ensure!(
        uow.pushed_authorization_requests()
            .find(&hash(22))
            .await?
            .is_some(),
        "pushed authorization request expiring after the cutoff was purged"
    );
    ensure!(
        uow.pushed_authorization_requests()
            .find(&hash(23))
            .await?
            .is_some(),
        "pushed authorization request expired but retained after the cutoff was purged"
    );
    for (jti, kept) in [("old", false), ("edge", true), ("new", true)] {
        let outcome = uow
            .used_assertions()
            .record(&used_assertion(
                AssertionKind::AuthorizationGrant,
                jti,
                5000,
            ))
            .await?;
        ensure_eq!(
            outcome,
            if kept {
                RecordOutcome::Replayed
            } else {
                RecordOutcome::Recorded
            },
            format!("recording used assertion {jti:?} after purge")
        );
    }
    ensure!(
        uow.login_sessions().find(&hash(2)).await?.is_some(),
        "login session expiring after the cutoff was purged"
    );
    ensure!(
        uow.login_sessions().find(&hash(1)).await?.is_none(),
        "login session expiring at the cutoff was kept"
    );
    Ok(())
}

async fn purge_audit_events_deletes_old_events(store: Store) -> CaseResult {
    let event = |n: u128, at: i64| AuditEvent {
        id: uuid::Uuid::from_u128(n),
        occurred_at: t(at),
        kind: AuditKind::ClientRegistered,
        outcome: AuditOutcome::Success,
        actor: AuditActor::System,
        request_id: "r".to_owned(),
        client_ip: None,
        client_id: None,
        subject: None,
        details: BTreeMap::new(),
    };
    let mut uow = store.begin().await?;
    uow.audit_log().append(&event(1, 0)).await?;
    uow.audit_log().append(&event(2, 1)).await?;
    ensure_eq!(
        uow.purge().purge_audit_events(t(0)).await?,
        1,
        "purge_audit_events"
    );
    Ok(())
}

/// Redeems the code in its own unit of work. `Ok(true)` is a win, `Ok(false)` a loss
/// (already redeemed, or an optimistic-locking conflict).
async fn try_redeem(store: &Store, n: u128) -> Result<bool, CaseFailure> {
    async fn attempt(store: &Store, n: u128) -> Result<bool, StoreError> {
        let mut uow = store.begin().await?;
        let Some(mut code) = uow.authorization_codes().find_for_update(&hash(1)).await? else {
            return Ok(false);
        };
        let won = code
            .redeem(
                &cid("c1"),
                Some(&uri("https://a.example/cb")),
                &code_verifier(),
                gid(100 + n),
                t(1),
            )
            .is_ok();
        if won {
            let grant = Grant::from_record(grant_record(100 + n, "c1"));
            uow.grants().insert(&grant).await?;
            uow.authorization_codes().update(&code).await?;
        }
        uow.commit().await?;
        Ok(won)
    }
    match attempt(store, n).await {
        Ok(won) => Ok(won),
        Err(StoreError::Conflict) => Ok(false),
        Err(other) => Err(other.into()),
    }
}

/// Two transactions race to redeem one authorization code: `find_for_update` serialises
/// them (or the loser gets `StoreError::Conflict`), so exactly one wins.
async fn concurrent_code_redemption_has_one_winner(store: Store) -> CaseResult {
    seed_client(&store, "c1").await?;
    let code = AuthorizationCodeRecord {
        authentication: None,
        dpop_jkt: None,
        id: hash(1),
        client_id: cid("c1"),
        subject: subject("alice"),
        redirect_uri: uri("https://a.example/cb"),
        redirect_uri_provided: true,
        scope: scope("read"),
        resources: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        issuer_state: None,
        pkce: pkce(),
        status: AuthorizationCodeStatus::Issued,
        issued_at: t(0),
        expires_at: t(600),
    };
    {
        let mut uow = store.begin().await?;
        uow.authorization_codes()
            .insert(&AuthorizationCode::from_record(code))
            .await?;
        uow.commit().await?;
    }
    let (first, second) = tokio::join!(try_redeem(&store, 0), try_redeem(&store, 1));
    let wins = u32::from(first?) + u32::from(second?);
    ensure_eq!(wins, 1, "number of transactions that redeemed the code");
    Ok(())
}

/// Two transactions race to mark one pushed request used: exactly one gets `true` and the
/// other gets `false`. In Postgres the row lock serialises them (the second waits for the
/// first to end); the in-memory store runs them one after the other.
async fn concurrent_mark_used_has_one_winner(store: Store) -> CaseResult {
    async fn attempt(store: &Store, n: i64) -> Result<bool, StoreError> {
        let mut uow = store.begin().await?;
        let won = uow
            .pushed_authorization_requests()
            .mark_used(&hash(1), t(n))
            .await?;
        uow.commit().await?;
        Ok(won)
    }
    seed_client(&store, "c1").await?;
    {
        let mut uow = store.begin().await?;
        uow.pushed_authorization_requests()
            .insert(&pushed(1, "c1", 600, 1200))
            .await?;
        uow.commit().await?;
    }
    let (first, second) = tokio::join!(attempt(&store, 1), attempt(&store, 2));
    let wins = u32::from(first?) + u32::from(second?);
    ensure_eq!(wins, 1, "number of transactions that marked the row used");
    Ok(())
}

/// `exists_with_challenge` matches on client and challenge, in any status, until the code is
/// purged.
async fn authorization_code_exists_with_challenge(store: Store) -> CaseResult {
    async fn exists(
        store: &Store,
        client: &str,
        challenge: &CodeChallenge,
    ) -> Result<bool, CaseFailure> {
        let mut uow = store.begin().await?;
        Ok(uow
            .authorization_codes()
            .exists_with_challenge(&cid(client), challenge)
            .await?)
    }
    seed_client(&store, "a").await?;
    seed_client(&store, "b").await?;
    let challenge = pkce().challenge().clone();
    let other =
        CodeChallenge::try_new("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_owned()).unwrap();
    ensure_eq!(
        exists(&store, "a", &challenge).await?,
        false,
        "exists before insert"
    );
    let record = AuthorizationCodeRecord {
        authentication: None,
        dpop_jkt: None,
        id: hash(1),
        client_id: cid("a"),
        subject: subject("alice"),
        redirect_uri: uri("https://a.example/cb"),
        redirect_uri_provided: true,
        scope: scope("read"),
        resources: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        issuer_state: None,
        pkce: pkce(),
        status: AuthorizationCodeStatus::Issued,
        issued_at: t(0),
        expires_at: t(600),
    };
    {
        let mut uow = store.begin().await?;
        uow.grants()
            .insert(&Grant::from_record(grant_record(1, "a")))
            .await?;
        uow.authorization_codes()
            .insert(&AuthorizationCode::from_record(record))
            .await?;
        uow.commit().await?;
    }
    ensure_eq!(
        exists(&store, "a", &challenge).await?,
        true,
        "same client and challenge"
    );
    ensure_eq!(
        exists(&store, "b", &challenge).await?,
        false,
        "other client"
    );
    ensure_eq!(exists(&store, "a", &other).await?, false, "other challenge");
    {
        let mut uow = store.begin().await?;
        let Some(mut code) = uow.authorization_codes().find_for_update(&hash(1)).await? else {
            return Err(CaseFailure::new("the inserted code is missing".to_owned()));
        };
        code.redeem(
            &cid("a"),
            Some(&uri("https://a.example/cb")),
            &code_verifier(),
            gid(1),
            t(1),
        )
        .map_err(|e| CaseFailure::new(format!("redeem: {e:?}")))?;
        uow.authorization_codes().update(&code).await?;
        uow.commit().await?;
    }
    ensure_eq!(
        exists(&store, "a", &challenge).await?,
        true,
        "redeemed code"
    );
    {
        let mut uow = store.begin().await?;
        uow.purge().purge_expired(t(600)).await?;
        uow.commit().await?;
    }
    ensure_eq!(exists(&store, "a", &challenge).await?, false, "purged code");
    Ok(())
}

fn jkt() -> Jkt {
    Jkt::parse("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs").unwrap()
}

async fn dpop_client_and_jkt_updates_roundtrip(store: Store) -> CaseResult {
    let mut client = client_record("c1");
    ensure_eq!(client.access_token.dpop_bound, false, "fixture default");
    client.access_token.dpop_bound = true;
    let grant = grant_record(1, "c1");
    let mut request = AuthorizationRequestRecord {
        authentication_requirements: AuthenticationRequirements::default(),
        login_completed_at: None,
        authentication: None,
        dpop_jkt: None,
        id: AuthorizationRequestId::new(uuid::Uuid::from_u128(7)),
        client_id: cid("c1"),
        redirect_uri: uri("https://a.example/cb"),
        redirect_uri_provided: true,
        scope: scope("read"),
        resources: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        state: None,
        csrf_token_hash: hash(2),
        issuer_state: None,
        request_uri_hash: None,
        signed_response: false,
        pkce: pkce(),
        status: AuthorizationRequestStatus::Pending,
        subject: None,
        created_at: t(0),
        updated_at: t(0),
        expires_at: t(600),
    };
    let mut code = AuthorizationCodeRecord {
        authentication: None,
        dpop_jkt: None,
        id: hash(1),
        client_id: cid("c1"),
        subject: subject("alice"),
        redirect_uri: uri("https://a.example/cb"),
        redirect_uri_provided: false,
        scope: scope("read"),
        resources: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        issuer_state: None,
        pkce: pkce(),
        status: AuthorizationCodeStatus::Issued,
        issued_at: t(0),
        expires_at: t(60),
    };
    let mut refresh = RefreshTokenRecord {
        x5t_s256: None,
        dpop_jkt: None,
        instance_jkt: None,
        id: hash(4),
        grant_id: gid(1),
        client_id: cid("c1"),
        status: RefreshTokenStatus::Active,
        issued_at: t(0),
        expires_at: t(7200),
    };
    {
        let mut uow = store.begin().await?;
        uow.clients()
            .insert(&Client::from_record(client.clone()))
            .await?;
        uow.grants()
            .insert(&Grant::from_record(grant.clone()))
            .await?;
        uow.authorization_requests()
            .insert(&AuthorizationRequest::from_record(request.clone()))
            .await?;
        uow.authorization_codes()
            .insert(&AuthorizationCode::from_record(code.clone()))
            .await?;
        uow.refresh_tokens()
            .insert(&RefreshToken::from_record(refresh.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.clients().find(&client.id).await?.map(|c| c.to_record()),
        Some(client.clone()),
        "clients().find with dpop_bound_access_tokens"
    );
    client.access_token.dpop_bound = false;
    uow.clients()
        .update(&Client::from_record(client.clone()))
        .await?;
    ensure_eq!(
        uow.clients().find(&client.id).await?.map(|c| c.to_record()),
        Some(client.clone()),
        "clients().find after clearing dpop_bound_access_tokens"
    );
    request.dpop_jkt = Some(jkt());
    uow.authorization_requests()
        .update(&AuthorizationRequest::from_record(request.clone()))
        .await?;
    ensure_eq!(
        uow.authorization_requests()
            .find_for_update(request.id)
            .await?
            .map(|r| r.to_record()),
        Some(request.clone()),
        "authorization_requests().find_for_update after update of dpop_jkt"
    );
    code.dpop_jkt = Some(jkt());
    uow.authorization_codes()
        .update(&AuthorizationCode::from_record(code.clone()))
        .await?;
    ensure_eq!(
        uow.authorization_codes()
            .find_for_update(&code.id)
            .await?
            .map(|c| c.to_record()),
        Some(code.clone()),
        "authorization_codes().find_for_update after update of dpop_jkt"
    );
    refresh.dpop_jkt = Some(jkt());
    refresh.instance_jkt = Some(jkt());
    uow.refresh_tokens()
        .update(&RefreshToken::from_record(refresh.clone()))
        .await?;
    ensure_eq!(
        uow.refresh_tokens()
            .find_for_update(&refresh.id)
            .await?
            .map(|r| r.to_record()),
        Some(refresh.clone()),
        "refresh_tokens().find_for_update after update of dpop_jkt and instance_jkt"
    );
    Ok(())
}

async fn certificate_bound_client_and_tokens_roundtrip(store: Store) -> CaseResult {
    let mut client = client_record("c1");
    ensure_eq!(
        client.access_token.tls_client_certificate_bound,
        false,
        "fixture default"
    );
    client.access_token.tls_client_certificate_bound = true;
    let x5t = X5tS256::of_der(b"certificate");
    let access = AccessTokenRecord {
        dpop_jkt: None,
        x5t_s256: Some(x5t.clone()),
        id: hash(3),
        grant_id: gid(1),
        client_id: cid("c1"),
        subject: None,
        scope: scope("read"),
        audiences: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        issued_at: t(0),
        expires_at: t(3600),
        jti: None,
    };
    let mut refresh = RefreshTokenRecord {
        dpop_jkt: None,
        x5t_s256: Some(x5t.clone()),
        instance_jkt: None,
        id: hash(4),
        grant_id: gid(1),
        client_id: cid("c1"),
        status: RefreshTokenStatus::Active,
        issued_at: t(0),
        expires_at: t(7200),
    };
    {
        let mut uow = store.begin().await?;
        uow.clients()
            .insert(&Client::from_record(client.clone()))
            .await?;
        uow.grants()
            .insert(&Grant::from_record(grant_record(1, "c1")))
            .await?;
        uow.access_tokens()
            .insert(&AccessToken::from_record(access.clone()))
            .await?;
        uow.refresh_tokens()
            .insert(&RefreshToken::from_record(refresh.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.clients().find(&client.id).await?.map(|c| c.to_record()),
        Some(client),
        "clients().find with tls_client_certificate_bound_access_tokens"
    );
    ensure_eq!(
        uow.access_tokens()
            .find(&access.id)
            .await?
            .map(|t| t.to_record()),
        Some(access),
        "access_tokens().find with x5t_s256"
    );
    ensure_eq!(
        uow.refresh_tokens()
            .find_for_update(&refresh.id)
            .await?
            .map(|t| t.to_record()),
        Some(refresh.clone()),
        "refresh_tokens().find_for_update with x5t_s256"
    );
    refresh.x5t_s256 = Some(X5tS256::of_der(b"another"));
    uow.refresh_tokens()
        .update(&RefreshToken::from_record(refresh.clone()))
        .await?;
    ensure_eq!(
        uow.refresh_tokens()
            .find_for_update(&refresh.id)
            .await?
            .map(|t| t.to_record()),
        Some(refresh),
        "refresh_tokens().find_for_update after update of x5t_s256"
    );
    Ok(())
}

fn used_assertion(kind: AssertionKind, jti: &str, expires: i64) -> UsedAssertion {
    UsedAssertion {
        kind,
        issuer: "https://idp.example.com".to_owned(),
        jti: jti.to_owned(),
        expires_at: t(expires),
    }
}

async fn private_key_jwt_client_and_jwt_bearer_grant_roundtrip(store: Store) -> CaseResult {
    let mut with_jwks = client_record("c1");
    with_jwks.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
    with_jwks.secret_hash = None;
    with_jwks.keys = Some(ClientKeys::Jwks(jwks_document()));
    let mut with_uri = client_record("c2");
    with_uri.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
    with_uri.secret_hash = None;
    with_uri.keys = Some(ClientKeys::JwksUri(
        JwksUri::try_new("https://idp.example.com/jwks".to_owned()).unwrap(),
    ));
    let mut with_extension = client_record("c3");
    with_extension.auth_method =
        TokenEndpointAuthMethod::Extension(ExtensionName::new("attest_jwt_client_auth").unwrap());
    with_extension.secret_hash = None;
    with_extension.keys = Some(ClientKeys::Jwks(jwks_document()));
    let mut grant = grant_record(1, "c1");
    grant.origin = GrantOrigin::JwtBearer;
    {
        let mut uow = store.begin().await?;
        for record in [&with_jwks, &with_uri, &with_extension] {
            uow.clients()
                .insert(&Client::from_record(record.clone()))
                .await?;
        }
        uow.grants()
            .insert(&Grant::from_record(grant.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    for record in [with_jwks, with_uri, with_extension] {
        ensure_eq!(
            uow.clients().find(&record.id).await?.map(|c| c.to_record()),
            Some(record),
            "clients().find of a private_key_jwt client"
        );
    }
    ensure_eq!(
        uow.grants().find(gid(1)).await?.map(|g| g.to_record()),
        Some(grant),
        "grants().find of a jwt_bearer grant"
    );
    Ok(())
}

async fn trusted_issuer_roundtrip(store: Store) -> CaseResult {
    for client in ["a", "b", "c"] {
        seed_client(&store, client).await?;
    }
    let first = issuer_record("https://a.example.com", &["a", "b"]);
    {
        let mut uow = store.begin().await?;
        uow.trusted_issuers()
            .insert(&TrustedIssuer::from_record(first.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.trusted_issuers()
            .find(&first.id)
            .await?
            .map(|i| i.to_record()),
        Some(first.clone()),
        "trusted_issuers().find"
    );
    ensure_eq!(
        uow.trusted_issuers()
            .find_for_update(&first.id)
            .await?
            .map(|i| i.to_record()),
        Some(first.clone()),
        "trusted_issuers().find_for_update"
    );
    ensure!(
        uow.trusted_issuers()
            .find(&issuer_id("none"))
            .await?
            .is_none(),
        "trusted_issuers().find of an unknown id returned an issuer"
    );
    ensure!(
        matches!(
            uow.trusted_issuers()
                .insert(&TrustedIssuer::from_record(first.clone()))
                .await,
            Err(StoreError::Conflict)
        ),
        "inserting an issuer with an existing id must return StoreError::Conflict"
    );
    drop(uow);

    // update replaces the allowed clients: {a, b} -> {b, c}
    let mut changed = first.clone();
    changed.allowed_clients = ["b", "c"].iter().map(|c| cid(c)).collect();
    changed.status = IssuerStatus::Disabled;
    changed.updated_at = t(5);
    let mut uow = store.begin().await?;
    uow.trusted_issuers()
        .insert(&TrustedIssuer::from_record(issuer_record(
            "https://b.example.com",
            &["a"],
        )))
        .await?;
    uow.trusted_issuers()
        .update(&TrustedIssuer::from_record(changed.clone()))
        .await?;
    ensure_eq!(
        uow.trusted_issuers()
            .find(&first.id)
            .await?
            .map(|i| i.to_record()),
        Some(changed.clone()),
        "trusted_issuers().find after update"
    );
    let page = ListPage {
        after: None,
        limit: 1,
    };
    let ids: Vec<_> = uow
        .trusted_issuers()
        .list(&page)
        .await?
        .iter()
        .map(|i| i.to_record().id)
        .collect();
    ensure_eq!(
        ids,
        vec![first.id.clone()],
        "trusted_issuers().list limit 1"
    );
    let page = ListPage {
        after: Some(first.id.clone()),
        limit: 10,
    };
    let ids: Vec<_> = uow
        .trusted_issuers()
        .list(&page)
        .await?
        .iter()
        .map(|i| i.to_record().id)
        .collect();
    ensure_eq!(
        ids,
        vec![issuer_id("https://b.example.com")],
        "trusted_issuers().list after the first id"
    );
    Ok(())
}

async fn resource_server_roundtrip(store: Store) -> CaseResult {
    let first = resource_server_record("https://a.example.com");
    let second = resource_server_record("https://b.example.com/v1");
    {
        let mut uow = store.begin().await?;
        uow.resource_servers()
            .insert(&ResourceServer::from_record(first.clone()))
            .await?;
        uow.resource_servers()
            .insert(&ResourceServer::from_record(second.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.resource_servers()
            .find(&first.uri)
            .await?
            .map(|r| r.to_record()),
        Some(first.clone()),
        "resource_servers().find"
    );
    ensure_eq!(
        uow.resource_servers()
            .find_for_update(&first.uri)
            .await?
            .map(|r| r.to_record()),
        Some(first.clone()),
        "resource_servers().find_for_update"
    );
    ensure!(
        uow.resource_servers()
            .find(&resource_uri("https://none.example.com"))
            .await?
            .is_none(),
        "resource_servers().find of an unknown URI returned a row"
    );
    ensure!(
        matches!(
            uow.resource_servers()
                .insert(&ResourceServer::from_record(first.clone()))
                .await,
            Err(StoreError::Conflict)
        ),
        "inserting a resource server with an existing URI must return StoreError::Conflict"
    );
    drop(uow);

    // find_many returns the registered ones in ascending URI order; empty input is empty.
    let mut uow = store.begin().await?;
    let found: Vec<_> = uow
        .resource_servers()
        .find_many(&[
            second.uri.clone(),
            resource_uri("https://none.example.com"),
            first.uri.clone(),
        ])
        .await?
        .iter()
        .map(|r| r.to_record().uri)
        .collect();
    ensure_eq!(
        found,
        vec![first.uri.clone(), second.uri.clone()],
        "resource_servers().find_many"
    );
    ensure!(
        uow.resource_servers().find_many(&[]).await?.is_empty(),
        "resource_servers().find_many of no URIs must be empty"
    );

    // update replaces the keys and the encryption settings
    let mut changed = first.clone();
    changed.keys =
        ClientKeys::JwksUri(JwksUri::try_new("https://a.example.com/jwks".to_owned()).unwrap());
    changed.encryption = JweSettings {
        alg: JweAlgorithm::RsaOaep256,
        enc: JweEncryption::A256Gcm,
    };
    changed.updated_at = t(5);
    uow.resource_servers()
        .update(&ResourceServer::from_record(changed.clone()))
        .await?;
    ensure_eq!(
        uow.resource_servers()
            .find(&first.uri)
            .await?
            .map(|r| r.to_record()),
        Some(changed.clone()),
        "resource_servers().find after update"
    );
    let uris = |rows: Vec<ResourceServer>| -> Vec<ResourceUri> {
        rows.iter().map(|r| r.uri().clone()).collect()
    };
    let rows = uow
        .resource_servers()
        .list(&ListPage {
            after: None,
            limit: 1,
        })
        .await?;
    ensure_eq!(
        uris(rows),
        vec![first.uri.clone()],
        "resource_servers().list limit 1"
    );
    let rows = uow
        .resource_servers()
        .list(&ListPage {
            after: Some(first.uri.clone()),
            limit: 10,
        })
        .await?;
    ensure_eq!(
        uris(rows),
        vec![second.uri.clone()],
        "resource_servers().list after the first URI"
    );

    // delete reports whether a row was removed
    ensure!(
        uow.resource_servers().delete(&first.uri).await?,
        "resource_servers().delete of an existing row must return true"
    );
    ensure!(
        !uow.resource_servers().delete(&first.uri).await?,
        "resource_servers().delete of a missing row must return false"
    );
    ensure!(
        uow.resource_servers().find(&first.uri).await?.is_none(),
        "resource_servers().find after delete"
    );
    Ok(())
}

async fn user_claims_roundtrip(store: Store) -> CaseResult {
    let record = |claims: serde_json::Value, at: i64| UserClaimsRecord {
        subject: subject("alice"),
        claims: claims.as_object().cloned().unwrap_or_default(),
        updated_at: t(at),
    };
    let first = record(
        serde_json::json!({
            "name": "Alice",
            "email_verified": true,
            "updated_at": 1_700_000_000,
            "address": {"country": "JP", "locality": ""},
            "custom": {"list": [1, "two", null, {"ok": false}]},
        }),
        0,
    );
    {
        let mut uow = store.begin().await?;
        uow.user_claims().upsert(&first).await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.user_claims().find(&subject("alice")).await?,
        Some(first),
        "user_claims().find"
    );
    ensure!(
        uow.user_claims().find(&subject("bob")).await?.is_none(),
        "user_claims().find of an unknown subject returned a row"
    );
    // Replaced as a whole: no member of the first value remains.
    let replaced = record(serde_json::json!({"nickname": "Al"}), 7);
    uow.user_claims().upsert(&replaced).await?;
    ensure_eq!(
        uow.user_claims().find(&subject("alice")).await?,
        Some(replaced),
        "user_claims().find after replacing upsert"
    );
    ensure!(
        uow.user_claims().delete(&subject("alice")).await?,
        "user_claims().delete of an existing row returned false"
    );
    ensure!(
        uow.user_claims().find(&subject("alice")).await?.is_none(),
        "user_claims().find after delete returned a row"
    );
    ensure!(
        !uow.user_claims().delete(&subject("alice")).await?,
        "user_claims().delete of a missing row returned true"
    );
    Ok(())
}

async fn subject_mapping_roundtrip(store: Store) -> CaseResult {
    let issuer = issuer_id("https://a.example.com");
    {
        let mut uow = store.begin().await?;
        seed_client_in(&mut *uow, "c1").await?;
        for (n, name) in [(1, "alice"), (2, "bob")] {
            uow.users()
                .insert(&User::from_record(user_record(n, name)))
                .await?;
        }
        uow.trusted_issuers()
            .insert(&TrustedIssuer::from_record(issuer_record(
                "https://a.example.com",
                &["c1"],
            )))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    let first = mapping("https://a.example.com", "sub-1", 1, 0);
    uow.subject_mappings().upsert(&first).await?;
    ensure_eq!(
        uow.subject_mappings()
            .find(&issuer, &external_subject("sub-1"))
            .await?,
        Some(first),
        "subject_mappings().find"
    );
    ensure!(
        uow.subject_mappings()
            .find(&issuer, &external_subject("other"))
            .await?
            .is_none(),
        "subject_mappings().find of an unknown subject returned a mapping"
    );
    let overwritten = mapping("https://a.example.com", "sub-1", 2, 7);
    uow.subject_mappings().upsert(&overwritten).await?;
    ensure_eq!(
        uow.subject_mappings()
            .find(&issuer, &external_subject("sub-1"))
            .await?,
        Some(overwritten.clone()),
        "subject_mappings().find after overwriting upsert"
    );
    let second = mapping("https://a.example.com", "sub-0", 1, 1);
    uow.subject_mappings().upsert(&second).await?;
    let page = ListPage {
        after: None,
        limit: 10,
    };
    ensure_eq!(
        uow.subject_mappings()
            .list_by_issuer(&issuer, &page)
            .await?,
        vec![second.clone(), overwritten.clone()],
        "subject_mappings().list_by_issuer"
    );
    let page = ListPage {
        after: Some(external_subject("sub-0")),
        limit: 10,
    };
    ensure_eq!(
        uow.subject_mappings()
            .list_by_issuer(&issuer, &page)
            .await?,
        vec![overwritten],
        "subject_mappings().list_by_issuer after sub-0"
    );
    ensure!(
        uow.subject_mappings()
            .delete(&issuer, &external_subject("sub-1"))
            .await?,
        "subject_mappings().delete of an existing mapping returned false"
    );
    ensure!(
        !uow.subject_mappings()
            .delete(&issuer, &external_subject("sub-1"))
            .await?,
        "subject_mappings().delete of a missing mapping returned true"
    );
    Ok(())
}

async fn used_assertion_replay(store: Store) -> CaseResult {
    let grant = used_assertion(AssertionKind::AuthorizationGrant, "j1", 100);
    let client_auth = used_assertion(AssertionKind::ClientAuthentication, "j1", 100);
    let dpop = used_assertion(AssertionKind::DpopProof, "j1", 100);
    let extension = used_assertion(AssertionKind::ExtensionClientAuthentication, "j1", 100);
    {
        let mut uow = store.begin().await?;
        ensure_eq!(
            uow.used_assertions().record(&grant).await?,
            RecordOutcome::Recorded,
            "first record"
        );
        ensure_eq!(
            uow.used_assertions().record(&grant).await?,
            RecordOutcome::Replayed,
            "second record of the same key"
        );
        ensure_eq!(
            uow.used_assertions().record(&client_auth).await?,
            RecordOutcome::Recorded,
            "record of the same issuer and jti with another kind"
        );
        ensure_eq!(
            uow.used_assertions().record(&dpop).await?,
            RecordOutcome::Recorded,
            "record of the same issuer and jti as a DPoP proof"
        );
        ensure_eq!(
            uow.used_assertions().record(&dpop).await?,
            RecordOutcome::Replayed,
            "second record of the DPoP proof"
        );
        ensure_eq!(
            uow.used_assertions().record(&extension).await?,
            RecordOutcome::Recorded,
            "record of the same issuer and jti as an extension client authentication"
        );
        ensure_eq!(
            uow.used_assertions().record(&extension).await?,
            RecordOutcome::Replayed,
            "second record of the extension client authentication"
        );
        // Dropped without commit.
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.used_assertions().record(&grant).await?,
        RecordOutcome::Recorded,
        "record after the first unit of work was dropped"
    );
    uow.commit().await?;
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.used_assertions().record(&grant).await?,
        RecordOutcome::Replayed,
        "record after the key was committed"
    );
    Ok(())
}

async fn signing_key_roundtrip_and_order(store: Store) -> CaseResult {
    // Inserted out of order; `B`, `b` and `a` share `activates_at`; `kid` breaks the
    // tie in byte order (`B` < `a` < `b`), independent of the DB collation.
    let keys = [
        signing_key_with(SigningAlgorithm::Rs256, "c", 20, 30, 40),
        signing_key("b", 10, 30, 40),
        signing_key("a", 10, 30, 40),
        signing_key("B", 10, 30, 40),
    ];
    let mut uow = store.begin().await?;
    for key in &keys {
        uow.signing_keys().insert(key).await?;
    }
    uow.commit().await?;
    let mut uow = store.begin().await?;
    let listed = uow.signing_keys().list().await?;
    let expected = vec![
        keys[3].clone(),
        keys[2].clone(),
        keys[1].clone(),
        keys[0].clone(),
    ];
    ensure_eq!(listed, expected, "signing_keys().list");
    Ok(())
}

async fn credential_signing_key_roundtrip_and_order(store: Store) -> CaseResult {
    // Inserted out of order; `B`, `a` and `b` share `created_at`, so `kid` breaks the tie in
    // byte order (`B` < `a` < `b`), independent of the DB collation.
    let keys = [
        credential_key("c", 20, Some(credential_certificate(5, 50))),
        credential_key("b", 10, None),
        credential_key("a", 10, Some(credential_certificate(1, 2))),
        credential_key("B", 10, None),
    ];
    let mut uow = store.begin().await?;
    for key in &keys {
        uow.credential_signing_keys().insert(key).await?;
    }
    uow.commit().await?;
    let mut uow = store.begin().await?;
    let expected = vec![
        keys[3].clone(),
        keys[2].clone(),
        keys[1].clone(),
        keys[0].clone(),
    ];
    ensure_eq!(
        uow.credential_signing_keys().list().await?,
        expected,
        "credential_signing_keys().list"
    );
    ensure_eq!(
        uow.credential_signing_keys()
            .get(&credential_kid("c"))
            .await?,
        Some(keys[0].clone()),
        "credential_signing_keys().get"
    );
    ensure_eq!(
        uow.credential_signing_keys()
            .get(&credential_kid("zz"))
            .await?,
        None,
        "get of a missing key"
    );
    Ok(())
}

async fn credential_signing_key_duplicate_kid_is_conflict(store: Store) -> CaseResult {
    let mut uow = store.begin().await?;
    uow.credential_signing_keys()
        .insert(&credential_key("a", 1, None))
        .await?;
    let result = uow
        .credential_signing_keys()
        .insert(&credential_key("a", 2, None))
        .await;
    ensure!(
        matches!(result, Err(StoreError::Conflict)),
        "duplicate kid: expected Conflict, got {result:?}"
    );
    Ok(())
}

async fn credential_signing_key_set_certificate_and_delete(store: Store) -> CaseResult {
    let mut uow = store.begin().await?;
    uow.credential_signing_keys()
        .insert(&credential_key("a", 1, None))
        .await?;
    uow.commit().await?;

    let mut uow = store.begin().await?;
    let certificate = credential_certificate(10, 20);
    ensure!(
        uow.credential_signing_keys()
            .set_certificate(&credential_kid("a"), &certificate)
            .await?,
        "set_certificate of an existing key returned false"
    );
    ensure!(
        !uow.credential_signing_keys()
            .set_certificate(&credential_kid("zz"), &certificate)
            .await?,
        "set_certificate of a missing key returned true"
    );
    uow.commit().await?;

    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.credential_signing_keys()
            .get(&credential_kid("a"))
            .await?,
        Some(credential_key("a", 1, Some(certificate))),
        "key after set_certificate"
    );
    ensure!(
        uow.credential_signing_keys()
            .delete(&credential_kid("a"))
            .await?,
        "delete of an existing key returned false"
    );
    ensure!(
        !uow.credential_signing_keys()
            .delete(&credential_kid("a"))
            .await?,
        "second delete returned true"
    );
    ensure!(
        uow.credential_signing_keys().list().await?.is_empty(),
        "list after delete is not empty"
    );
    Ok(())
}

async fn credential_signing_key_request_encryption_roundtrip(store: Store) -> CaseResult {
    // A `request-encryption` key has no certificate and is stored and read back as it is.
    let key = credential_key_for("e", CredentialKeyUsage::RequestEncryption, 5, None);
    let mut uow = store.begin().await?;
    uow.credential_signing_keys().insert(&key).await?;
    uow.commit().await?;

    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.credential_signing_keys().list().await?,
        vec![key.clone()],
        "list of a request-encryption key"
    );
    ensure_eq!(
        uow.credential_signing_keys()
            .get(&credential_kid("e"))
            .await?,
        Some(key),
        "get of a request-encryption key"
    );
    Ok(())
}

async fn signing_key_duplicate_kid_is_conflict(store: Store) -> CaseResult {
    let mut uow = store.begin().await?;
    uow.signing_keys()
        .insert(&signing_key("a", 1, 2, 3))
        .await?;
    uow.commit().await?;
    let mut uow = store.begin().await?;
    let result = uow.signing_keys().insert(&signing_key("a", 5, 6, 7)).await;
    ensure!(
        matches!(result, Err(StoreError::Conflict)),
        "duplicate kid: expected Conflict, got {result:?}"
    );
    Ok(())
}

async fn signing_key_update_schedule_and_delete(store: Store) -> CaseResult {
    let original = signing_key("a", 1, 2, 3);
    let mut uow = store.begin().await?;
    uow.signing_keys().insert(&original).await?;
    uow.commit().await?;

    // Only the three times may change, even when other fields differ.
    let mut record = original.to_record();
    record.activates_at = t(10);
    record.retires_at = t(20);
    record.deletes_at = t(30);
    let expected = ServerSigningKey::from_record(record.clone());
    record.sealed_private_key = SealedPrivateKey::new(vec![9, 9]).unwrap();
    record.public_jwk = PublicJwk::try_new(r#"{"kid":"other"}"#.to_owned()).unwrap();
    let mut uow = store.begin().await?;
    uow.signing_keys()
        .update_schedule(&ServerSigningKey::from_record(record))
        .await?;
    uow.commit().await?;
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.signing_keys().list().await?,
        vec![expected],
        "list after update_schedule"
    );

    let result = uow
        .signing_keys()
        .update_schedule(&signing_key("missing", 1, 2, 3))
        .await;
    ensure!(
        matches!(&result, Err(StoreError::Other(m)) if m == "signing key not found"),
        "update_schedule of a missing key: expected Other(\"signing key not found\"), got {result:?}"
    );

    ensure!(
        uow.signing_keys().delete(&signing_key_id("a")).await?,
        "delete of an existing key returned false"
    );
    ensure!(
        !uow.signing_keys().delete(&signing_key_id("a")).await?,
        "second delete returned true"
    );
    ensure!(
        uow.signing_keys().list().await?.is_empty(),
        "list after delete is not empty"
    );
    Ok(())
}

async fn signing_key_uncommitted_insert_is_invisible(store: Store) -> CaseResult {
    let mut writer = store.begin().await?;
    writer
        .signing_keys()
        .insert(&signing_key("a", 1, 2, 3))
        .await?;
    let mut reader = store.begin().await?;
    ensure!(
        reader.signing_keys().list().await?.is_empty(),
        "an uncommitted insert is visible to another unit of work"
    );
    drop(writer);
    let mut reader = store.begin().await?;
    ensure!(
        reader.signing_keys().list().await?.is_empty(),
        "a dropped insert is visible"
    );
    Ok(())
}

async fn client_dynamic_registration_roundtrip(store: Store) -> CaseResult {
    let record = dynamic_client_record("d1", 21, 0);
    {
        let mut uow = store.begin().await?;
        uow.clients()
            .insert(&Client::from_record(record.clone()))
            .await?;
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.clients().find(&record.id).await?.map(|c| c.to_record()),
        Some(record.clone()),
        "clients().find of a dynamic client"
    );
    ensure_eq!(
        uow.clients()
            .find_by_registration_token_for_update(&hash(21))
            .await?
            .map(|c| c.to_record()),
        Some(record.clone()),
        "clients().find_by_registration_token_for_update"
    );
    ensure!(
        uow.clients()
            .find_by_registration_token_for_update(&hash(22))
            .await?
            .is_none(),
        "an unknown registration token hash matched a client"
    );
    // The registration token hash is unique. A conflict aborts a PostgreSQL transaction, so
    // it gets a unit of work of its own.
    {
        let mut other = store.begin().await?;
        let clash = dynamic_client_record("d2", 21, 0);
        ensure!(
            matches!(
                other.clients().insert(&Client::from_record(clash)).await,
                Err(StoreError::Conflict)
            ),
            "a duplicate registration token hash was not a conflict"
        );
    }
    // mark_used keeps the first time, and `update` does not touch it.
    uow.clients().mark_used(&record.id, t(10)).await?;
    uow.clients().mark_used(&record.id, t(20)).await?;
    uow.clients().mark_used(&cid("none"), t(20)).await?;
    let used = uow.clients().find(&record.id).await?.unwrap();
    ensure_eq!(
        used.first_used_at(),
        Some(t(10)),
        "first_used_at after two mark_used"
    );
    uow.clients().update(&used).await?;
    // A deleted client is still found by its registration token hash.
    let mut deleted = record.clone();
    deleted.status = ClientStatus::Deleted;
    deleted.deleted_at = Some(t(30));
    deleted.first_used_at = Some(t(10));
    uow.clients()
        .update(&Client::from_record(deleted.clone()))
        .await?;
    ensure_eq!(
        uow.clients()
            .find_by_registration_token_for_update(&hash(21))
            .await?
            .map(|c| c.to_record()),
        Some(deleted),
        "deleted client found by registration token hash"
    );
    Ok(())
}

async fn client_delete_unused_dynamic(store: Store) -> CaseResult {
    let mut used = dynamic_client_record("used", 31, 0);
    used.first_used_at = Some(t(5));
    let mut disabled = dynamic_client_record("disabled", 32, 0);
    disabled.status = ClientStatus::Disabled;
    let mut uow = store.begin().await?;
    for record in [
        dynamic_client_record("old-b", 33, 0),
        dynamic_client_record("old-a", 34, 100),
        dynamic_client_record("new", 35, 101),
        used,
        disabled,
        client_record("admin"),
    ] {
        uow.clients().insert(&Client::from_record(record)).await?;
    }
    let ids = uow.clients().delete_unused_dynamic(t(100), t(200)).await?;
    ensure_eq!(
        ids,
        vec![cid("disabled"), cid("old-a"), cid("old-b")],
        "delete_unused_dynamic ids"
    );
    for (id, status, deleted_at) in [
        ("old-a", ClientStatus::Deleted, Some(t(200))),
        ("old-b", ClientStatus::Deleted, Some(t(200))),
        ("disabled", ClientStatus::Deleted, Some(t(200))),
        ("new", ClientStatus::Active, None),
        ("used", ClientStatus::Active, None),
        ("admin", ClientStatus::Active, None),
    ] {
        let record = uow.clients().find(&cid(id)).await?.unwrap().to_record();
        ensure_eq!(
            (record.status, record.deleted_at),
            (status, deleted_at),
            format!("status of {id}")
        );
    }
    // Deleted clients are not selected again.
    ensure!(
        uow.clients().delete_unused_dynamic(t(1000), t(300)).await? == vec![cid("new")],
        "a second delete_unused_dynamic did not select only the remaining unused client"
    );
    Ok(())
}

async fn client_metadata_document_roundtrip(store: Store) -> CaseResult {
    let record = metadata_document_client_record("https://app.example/c", 0);
    let mut uow = store.begin().await?;
    uow.clients()
        .insert(&Client::from_record(record.clone()))
        .await?;
    ensure_eq!(
        uow.clients()
            .find(&cid("https://app.example/c"))
            .await?
            .map(|c| c.to_record()),
        Some(record.clone()),
        "clients().find after insert of a metadata document client"
    );
    let mut next = record;
    next.updated_at = t(10);
    let state = next.metadata_document.as_mut().unwrap();
    state.fetched_at = t(10);
    state.expires_at = t(3610);
    state.metadata.contacts = vec!["new@app.example".to_owned()];
    uow.clients()
        .update(&Client::from_record(next.clone()))
        .await?;
    ensure_eq!(
        uow.clients()
            .find_for_update(&cid("https://app.example/c"))
            .await?
            .map(|c| c.to_record()),
        Some(next),
        "clients().find_for_update after update of a metadata document client"
    );
    Ok(())
}

async fn client_delete_unused_metadata_document(store: Store) -> CaseResult {
    let mut used = metadata_document_client_record("https://used.example/c", 0);
    used.first_used_at = Some(t(5));
    let mut deleted = metadata_document_client_record("https://deleted.example/c", 0);
    deleted.status = ClientStatus::Deleted;
    deleted.deleted_at = Some(t(6));
    let mut uow = store.begin().await?;
    for record in [
        metadata_document_client_record("https://old-b.example/c", 0),
        metadata_document_client_record("https://old-a.example/c", 100),
        metadata_document_client_record("https://new.example/c", 101),
        used,
        deleted,
        dynamic_client_record("dyn", 71, 0),
        client_record("admin"),
    ] {
        uow.clients().insert(&Client::from_record(record)).await?;
    }
    // Rows that refer to an old client.
    let old = "https://old-a.example/c";
    uow.grants()
        .insert(&Grant::from_record(grant_record(1, old)))
        .await?;
    uow.access_tokens()
        .insert(&AccessToken::from_record(AccessTokenRecord {
            x5t_s256: None,
            dpop_jkt: None,
            id: hash(81),
            grant_id: gid(1),
            client_id: cid(old),
            subject: None,
            scope: ScopeSet::empty(),
            audiences: Vec::new(),
            authorization_details: AuthorizationDetails::none(),
            issued_at: t(0),
            expires_at: t(5000),
            jti: None,
        }))
        .await?;
    uow.authorization_requests()
        .insert(&AuthorizationRequest::from_record(
            AuthorizationRequestRecord {
                authentication_requirements: AuthenticationRequirements::default(),
                login_completed_at: None,
                authentication: None,
                dpop_jkt: None,
                id: AuthorizationRequestId::new(uuid::Uuid::from_u128(1)),
                client_id: cid(old),
                redirect_uri: uri("https://a.example/cb"),
                redirect_uri_provided: true,
                scope: scope("read"),
                resources: Vec::new(),
                authorization_details: AuthorizationDetails::none(),
                state: None,
                csrf_token_hash: hash(9),
                issuer_state: None,
                request_uri_hash: None,
                signed_response: false,
                pkce: pkce(),
                status: AuthorizationRequestStatus::Pending,
                subject: None,
                created_at: t(0),
                updated_at: t(0),
                expires_at: t(5000),
            },
        ))
        .await?;
    uow.refresh_tokens()
        .insert(&RefreshToken::from_record(RefreshTokenRecord {
            x5t_s256: None,
            dpop_jkt: None,
            instance_jkt: None,
            id: hash(82),
            grant_id: gid(1),
            client_id: cid(old),
            status: RefreshTokenStatus::Active,
            issued_at: t(0),
            expires_at: t(5000),
        }))
        .await?;
    uow.authorization_codes()
        .insert(&AuthorizationCode::from_record(AuthorizationCodeRecord {
            authentication: None,
            dpop_jkt: None,
            id: hash(83),
            client_id: cid(old),
            subject: subject("alice"),
            redirect_uri: uri("https://a.example/cb"),
            redirect_uri_provided: true,
            scope: scope("read"),
            resources: Vec::new(),
            authorization_details: AuthorizationDetails::none(),
            issuer_state: None,
            pkce: pkce(),
            status: AuthorizationCodeStatus::Issued,
            issued_at: t(0),
            expires_at: t(5000),
        }))
        .await?;
    uow.deferred_authorization_errors()
        .insert(&DeferredAuthorizationError::from_record(
            DeferredAuthorizationErrorRecord {
                id: AuthorizationRequestId::new(uuid::Uuid::from_u128(2)),
                client_id: cid(old),
                redirect_uri: uri("https://a.example/cb"),
                state: None,
                error: "invalid_scope".to_owned(),
                error_description: "scope is not allowed".to_owned(),
                csrf_token_hash: hash(9),
                signed_response: false,
                created_at: t(0),
                expires_at: t(5000),
            },
        ))
        .await?;
    uow.pushed_authorization_requests()
        .insert(&pushed(84, old, 5000, 5000))
        .await?;
    uow.consents()
        .upsert(&Consent::from_record(ConsentRecord {
            id: ConsentId {
                subject: subject("alice"),
                client_id: cid(old),
            },
            scope: scope("read"),
            resources: Vec::new(),
            created_at: t(0),
            updated_at: t(0),
        }))
        .await?;
    uow.trusted_issuers()
        .insert(&TrustedIssuer::from_record(issuer_record(
            "https://issuer.example",
            &[old, "admin"],
        )))
        .await?;
    uow.device_authorizations()
        .insert(&DeviceAuthorization::from_record(
            DeviceAuthorizationRecord {
                client_id: cid(old),
                subject: Some(subject("alice")),
                status: DeviceAuthorizationStatus::Redeemed { grant_id: gid(1) },
                expires_at: t(5000),
                ..device_record(85, 86)
            },
        ))
        .await?;
    let ids = uow
        .clients()
        .delete_unused_metadata_document(t(100))
        .await?;
    ensure_eq!(
        ids,
        vec![
            cid("https://old-a.example/c"),
            cid("https://old-b.example/c")
        ],
        "delete_unused_metadata_document ids"
    );
    for (id, expected) in [
        ("https://old-a.example/c", false),
        ("https://old-b.example/c", false),
        ("https://new.example/c", true),
        ("https://used.example/c", true),
        ("https://deleted.example/c", true),
        ("dyn", true),
        ("admin", true),
    ] {
        ensure_eq!(
            uow.clients().find(&cid(id)).await?.is_some(),
            expected,
            format!("existence of {id}")
        );
    }
    ensure!(
        uow.grants().find(gid(1)).await?.is_none(),
        "a grant of a deleted metadata document client remains"
    );
    ensure!(
        uow.device_authorizations()
            .find_for_update(&hash(85))
            .await?
            .is_none(),
        "a device authorization of a deleted metadata document client remains"
    );
    ensure!(
        uow.refresh_tokens()
            .find_for_update(&hash(82))
            .await?
            .is_none(),
        "a refresh token of a deleted metadata document client remains"
    );
    ensure!(
        uow.authorization_codes()
            .find_for_update(&hash(83))
            .await?
            .is_none(),
        "an authorization code of a deleted metadata document client remains"
    );
    ensure!(
        uow.deferred_authorization_errors()
            .find(AuthorizationRequestId::new(uuid::Uuid::from_u128(2)))
            .await?
            .is_none(),
        "a deferred authorization error of a deleted metadata document client remains"
    );
    ensure!(
        uow.pushed_authorization_requests()
            .find(&hash(84))
            .await?
            .is_none(),
        "a pushed authorization request of a deleted metadata document client remains"
    );
    ensure!(
        uow.consents()
            .find(&subject("alice"), &cid(old))
            .await?
            .is_none(),
        "a consent of a deleted metadata document client remains"
    );
    ensure!(
        uow.authorization_requests()
            .find_for_update(AuthorizationRequestId::new(uuid::Uuid::from_u128(1)))
            .await?
            .is_none(),
        "an authorization request of a deleted metadata document client remains"
    );
    ensure_eq!(
        uow.trusted_issuers()
            .find(&issuer_id("https://issuer.example"))
            .await?
            .map(|i| i.to_record().allowed_clients),
        Some(vec![cid("admin")].into_iter().collect()),
        "trusted issuer links after delete_unused_metadata_document"
    );
    ensure!(
        uow.clients()
            .delete_unused_metadata_document(t(100))
            .await?
            .is_empty(),
        "a second delete_unused_metadata_document deleted something"
    );
    Ok(())
}

async fn grant_revoked_by_client_metadata_invalidated_roundtrip(store: Store) -> CaseResult {
    let id = "https://app.example/c";
    let mut uow = store.begin().await?;
    uow.clients()
        .insert(&Client::from_record(metadata_document_client_record(id, 0)))
        .await?;
    let mut grant = Grant::from_record(grant_record(1, id));
    uow.grants().insert(&grant).await?;
    grant.revoke(RevocationReason::ClientMetadataInvalidated, t(5));
    uow.grants().update(&grant).await?;
    ensure_eq!(
        uow.grants()
            .find(gid(1))
            .await?
            .map(|g| g.to_record().status),
        Some(GrantStatus::Revoked {
            revoked_at: t(5),
            reason: RevocationReason::ClientMetadataInvalidated,
        }),
        "grants().find after revoke(ClientMetadataInvalidated)"
    );
    Ok(())
}

async fn initial_access_token_roundtrip(store: Store) -> CaseResult {
    let record = |n: u128, hash_n: u8| InitialAccessTokenRecord {
        id: InitialAccessTokenId::new(uuid::Uuid::from_u128(n)),
        token_hash: hash(hash_n),
        label: format!("token {n}"),
        expires_at: Some(t(1000)),
        max_uses: Some(3),
        uses: 1,
        status: InitialAccessTokenStatus::Active,
        created_at: t(0),
        revoked_at: None,
    };
    let first = record(1, 41);
    let mut second = record(2, 42);
    second.expires_at = None;
    second.max_uses = None;
    second.uses = 0;
    {
        let mut uow = store.begin().await?;
        for r in [&second, &first] {
            uow.initial_access_tokens()
                .insert(&InitialAccessToken::from_record(r.clone()))
                .await?;
        }
        uow.commit().await?;
    }
    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.initial_access_tokens()
            .find_by_hash_for_update(&hash(41))
            .await?
            .map(|t| t.to_record()),
        Some(first.clone()),
        "find_by_hash_for_update"
    );
    ensure_eq!(
        uow.initial_access_tokens()
            .find_for_update(second.id)
            .await?
            .map(|t| t.to_record()),
        Some(second.clone()),
        "find_for_update"
    );
    ensure!(
        uow.initial_access_tokens()
            .find_by_hash_for_update(&hash(43))
            .await?
            .is_none(),
        "an unknown hash matched an initial access token"
    );
    // Conflicts abort a PostgreSQL transaction, so each gets a unit of work of its own.
    for clash in [record(3, 41), record(1, 44)] {
        let mut other = store.begin().await?;
        ensure!(
            matches!(
                other
                    .initial_access_tokens()
                    .insert(&InitialAccessToken::from_record(clash))
                    .await,
                Err(StoreError::Conflict)
            ),
            "a duplicate token hash or id was not a conflict"
        );
    }
    let mut changed = first.clone();
    changed.uses = 2;
    changed.status = InitialAccessTokenStatus::Revoked;
    changed.revoked_at = Some(t(5));
    uow.initial_access_tokens()
        .update(&InitialAccessToken::from_record(changed.clone()))
        .await?;
    ensure_eq!(
        uow.initial_access_tokens()
            .find_for_update(first.id)
            .await?
            .map(|t| t.to_record()),
        Some(changed.clone()),
        "find_for_update after update"
    );
    ensure!(
        uow.initial_access_tokens()
            .update(&InitialAccessToken::from_record(record(9, 49)))
            .await
            .is_err(),
        "updating a missing token succeeded"
    );
    let all = uow
        .initial_access_tokens()
        .list(&ListPage {
            after: None,
            limit: 10,
        })
        .await?;
    ensure_eq!(
        all.into_iter().map(|t| t.to_record()).collect::<Vec<_>>(),
        vec![changed.clone(), second.clone()],
        "list in ascending id order"
    );
    let rest = uow
        .initial_access_tokens()
        .list(&ListPage {
            after: Some(first.id),
            limit: 10,
        })
        .await?;
    ensure_eq!(
        rest.into_iter().map(|t| t.to_record()).collect::<Vec<_>>(),
        vec![second],
        "list after the first id"
    );
    Ok(())
}

async fn purge_expired_deletes_deleted_clients_with_related_rows(store: Store) -> CaseResult {
    let cutoff = t(1000);
    let mut gone = dynamic_client_record("gone", 51, 0);
    gone.status = ClientStatus::Deleted;
    gone.deleted_at = Some(t(1000));
    let mut recent = dynamic_client_record("recent", 52, 0);
    recent.status = ClientStatus::Deleted;
    recent.deleted_at = Some(t(1001));
    let mut uow = store.begin().await?;
    for record in [gone, recent, client_record("live")] {
        uow.clients().insert(&Client::from_record(record)).await?;
    }
    // Related rows of the deleted client, none of them expired.
    uow.grants()
        .insert(&Grant::from_record(grant_record(1, "gone")))
        .await?;
    uow.access_tokens()
        .insert(&AccessToken::from_record(AccessTokenRecord {
            x5t_s256: None,
            dpop_jkt: None,
            id: hash(61),
            grant_id: gid(1),
            client_id: cid("gone"),
            subject: None,
            scope: ScopeSet::empty(),
            audiences: Vec::new(),
            authorization_details: AuthorizationDetails::none(),
            issued_at: t(0),
            expires_at: t(5000),
            jti: None,
        }))
        .await?;
    uow.refresh_tokens()
        .insert(&RefreshToken::from_record(RefreshTokenRecord {
            x5t_s256: None,
            dpop_jkt: None,
            instance_jkt: None,
            id: hash(62),
            grant_id: gid(1),
            client_id: cid("gone"),
            status: RefreshTokenStatus::Active,
            issued_at: t(0),
            expires_at: t(5000),
        }))
        .await?;
    uow.authorization_codes()
        .insert(&AuthorizationCode::from_record(AuthorizationCodeRecord {
            authentication: None,
            dpop_jkt: None,
            id: hash(63),
            client_id: cid("gone"),
            subject: subject("alice"),
            redirect_uri: uri("https://a.example/cb"),
            redirect_uri_provided: true,
            scope: scope("read"),
            resources: Vec::new(),
            authorization_details: AuthorizationDetails::none(),
            issuer_state: None,
            pkce: pkce(),
            status: AuthorizationCodeStatus::Issued,
            issued_at: t(0),
            expires_at: t(5000),
        }))
        .await?;
    uow.authorization_requests()
        .insert(&AuthorizationRequest::from_record(
            AuthorizationRequestRecord {
                authentication_requirements: AuthenticationRequirements::default(),
                login_completed_at: None,
                authentication: None,
                dpop_jkt: None,
                id: AuthorizationRequestId::new(uuid::Uuid::from_u128(1)),
                client_id: cid("gone"),
                redirect_uri: uri("https://a.example/cb"),
                redirect_uri_provided: true,
                scope: scope("read"),
                resources: Vec::new(),
                authorization_details: AuthorizationDetails::none(),
                state: None,
                csrf_token_hash: hash(9),
                issuer_state: None,
                request_uri_hash: None,
                signed_response: false,
                pkce: pkce(),
                status: AuthorizationRequestStatus::Pending,
                subject: None,
                created_at: t(0),
                updated_at: t(0),
                expires_at: t(5000),
            },
        ))
        .await?;
    uow.deferred_authorization_errors()
        .insert(&DeferredAuthorizationError::from_record(
            DeferredAuthorizationErrorRecord {
                id: AuthorizationRequestId::new(uuid::Uuid::from_u128(2)),
                client_id: cid("gone"),
                redirect_uri: uri("https://a.example/cb"),
                state: None,
                error: "invalid_scope".to_owned(),
                error_description: "scope is not allowed".to_owned(),
                csrf_token_hash: hash(9),
                signed_response: false,
                created_at: t(0),
                expires_at: t(5000),
            },
        ))
        .await?;
    uow.pushed_authorization_requests()
        .insert(&pushed(31, "gone", 5000, 5000))
        .await?;
    uow.device_authorizations()
        .insert(&DeviceAuthorization::from_record(
            DeviceAuthorizationRecord {
                client_id: cid("gone"),
                subject: Some(subject("alice")),
                status: DeviceAuthorizationStatus::Redeemed { grant_id: gid(1) },
                expires_at: t(5000),
                ..device_record(64, 65)
            },
        ))
        .await?;
    uow.consents()
        .upsert(&Consent::from_record(ConsentRecord {
            id: ConsentId {
                subject: subject("alice"),
                client_id: cid("gone"),
            },
            scope: scope("read"),
            resources: Vec::new(),
            created_at: t(0),
            updated_at: t(0),
        }))
        .await?;
    uow.audit_log()
        .append(&AuditEvent {
            id: uuid::Uuid::from_u128(1),
            occurred_at: t(0),
            kind: AuditKind::ClientDeleted,
            outcome: AuditOutcome::Success,
            actor: AuditActor::System,
            request_id: "r".to_owned(),
            client_ip: None,
            client_id: Some(cid("gone")),
            subject: None,
            details: BTreeMap::new(),
        })
        .await?;
    // Rows of a client that is not purged must survive.
    // Created after the cutoff, so the generic grant purge keeps it too.
    let mut recent_grant = grant_record(2, "recent");
    recent_grant.created_at = t(2000);
    uow.grants()
        .insert(&Grant::from_record(recent_grant))
        .await?;
    uow.authorization_requests()
        .insert(&AuthorizationRequest::from_record(
            AuthorizationRequestRecord {
                authentication_requirements: AuthenticationRequirements::default(),
                login_completed_at: None,
                authentication: None,
                dpop_jkt: None,
                id: AuthorizationRequestId::new(uuid::Uuid::from_u128(3)),
                client_id: cid("recent"),
                redirect_uri: uri("https://a.example/cb"),
                redirect_uri_provided: true,
                scope: scope("read"),
                resources: Vec::new(),
                authorization_details: AuthorizationDetails::none(),
                state: None,
                csrf_token_hash: hash(9),
                issuer_state: None,
                request_uri_hash: None,
                signed_response: false,
                pkce: pkce(),
                status: AuthorizationRequestStatus::Pending,
                subject: None,
                created_at: t(0),
                updated_at: t(0),
                expires_at: t(5000),
            },
        ))
        .await?;
    uow.deferred_authorization_errors()
        .insert(&DeferredAuthorizationError::from_record(
            DeferredAuthorizationErrorRecord {
                id: AuthorizationRequestId::new(uuid::Uuid::from_u128(4)),
                client_id: cid("recent"),
                redirect_uri: uri("https://a.example/cb"),
                state: None,
                error: "invalid_scope".to_owned(),
                error_description: "scope is not allowed".to_owned(),
                csrf_token_hash: hash(9),
                signed_response: false,
                created_at: t(0),
                expires_at: t(5000),
            },
        ))
        .await?;
    uow.pushed_authorization_requests()
        .insert(&pushed(32, "recent", 5000, 5000))
        .await?;
    uow.consents()
        .upsert(&Consent::from_record(ConsentRecord {
            id: ConsentId {
                subject: subject("alice"),
                client_id: cid("recent"),
            },
            scope: scope("read"),
            resources: Vec::new(),
            created_at: t(0),
            updated_at: t(0),
        }))
        .await?;
    let counts = uow.purge().purge_expired(cutoff).await?;
    ensure_eq!(counts.clients, 1, "purged client count");
    ensure!(
        uow.clients().find(&cid("gone")).await?.is_none(),
        "the deleted client was not purged"
    );
    ensure!(
        uow.clients().find(&cid("recent")).await?.is_some(),
        "a client deleted after the cutoff was purged"
    );
    ensure!(
        uow.clients().find(&cid("live")).await?.is_some(),
        "a live client was purged"
    );
    ensure!(
        uow.grants().find(gid(1)).await?.is_none(),
        "the grant of the purged client remains"
    );
    ensure!(
        uow.device_authorizations()
            .find_for_update(&hash(64))
            .await?
            .is_none(),
        "the device authorization of the purged client remains"
    );
    ensure!(
        uow.access_tokens().find(&hash(61)).await?.is_none()
            && uow
                .refresh_tokens()
                .find_for_update(&hash(62))
                .await?
                .is_none()
            && uow
                .authorization_codes()
                .find_for_update(&hash(63))
                .await?
                .is_none(),
        "tokens or codes of the purged client remain"
    );
    let gone_request = AuthorizationRequestId::new(uuid::Uuid::from_u128(1));
    let gone_error = AuthorizationRequestId::new(uuid::Uuid::from_u128(2));
    ensure!(
        uow.authorization_requests()
            .find_for_update(gone_request)
            .await?
            .is_none(),
        "the authorization request of the purged client remains"
    );
    ensure!(
        uow.deferred_authorization_errors()
            .find(gone_error)
            .await?
            .is_none(),
        "the deferred error of the purged client remains"
    );
    ensure!(
        uow.pushed_authorization_requests()
            .find(&hash(31))
            .await?
            .is_none(),
        "the pushed authorization request of the purged client remains"
    );
    ensure!(
        uow.consents()
            .find(&subject("alice"), &cid("gone"))
            .await?
            .is_none(),
        "the consent of the purged client remains"
    );
    ensure!(
        uow.grants().find(gid(2)).await?.is_some()
            && uow
                .authorization_requests()
                .find_for_update(AuthorizationRequestId::new(uuid::Uuid::from_u128(3)))
                .await?
                .is_some()
            && uow
                .deferred_authorization_errors()
                .find(AuthorizationRequestId::new(uuid::Uuid::from_u128(4)))
                .await?
                .is_some()
            && uow
                .pushed_authorization_requests()
                .find(&hash(32))
                .await?
                .is_some()
            && uow
                .consents()
                .find(&subject("alice"), &cid("recent"))
                .await?
                .is_some(),
        "related rows of a client that was not purged were removed"
    );
    // The audit log keeps its row: it is still there to be purged by age.
    ensure_eq!(
        uow.purge().purge_audit_events(t(0)).await?,
        1,
        "audit events remaining after the client purge"
    );
    Ok(())
}

/// Round trip of every status, the grant that `Redeemed` references must exist, and purging.
async fn pre_authorized_code_roundtrip_and_purge(store: Store) -> CaseResult {
    seed_client(&store, "a").await?;
    let tx_code = TxCodeHash::new("12345678", TxCodeInputMode::Numeric, 8).unwrap();
    let active = PreAuthorizedCodeRecord {
        id: hash(1),
        subject: subject("alice"),
        client_id: Some(cid("a")),
        credential_configuration_ids: vec!["identity".to_owned(), "mdl".to_owned()],
        tx_code: Some(tx_code),
        tx_code_failures: 0,
        status: PreAuthorizedCodeStatus::Active,
        issued_at: t(0),
        expires_at: t(300),
    };
    let anonymous = PreAuthorizedCodeRecord {
        id: hash(2),
        client_id: None,
        credential_configuration_ids: vec!["identity".to_owned()],
        tx_code: None,
        ..active.clone()
    };
    {
        let mut uow = store.begin().await?;
        uow.pre_authorized_codes()
            .insert(&PreAuthorizedCode::from_record(active.clone()))
            .await?;
        uow.pre_authorized_codes()
            .insert(&PreAuthorizedCode::from_record(anonymous.clone()))
            .await?;
        uow.commit().await?;
    }
    {
        let mut uow = store.begin().await?;
        let duplicate = uow
            .pre_authorized_codes()
            .insert(&PreAuthorizedCode::from_record(active.clone()))
            .await;
        ensure!(
            matches!(duplicate, Err(StoreError::Conflict)),
            "duplicate insert: expected Conflict, got {duplicate:?}"
        );
    }
    let mut uow = store.begin().await?;
    for expected in [&active, &anonymous] {
        ensure_eq!(
            uow.pre_authorized_codes()
                .find_for_update(&expected.id)
                .await?
                .map(|c| c.to_record()),
            Some(expected.clone()),
            "pre_authorized_codes().find_for_update"
        );
    }
    ensure!(
        uow.pre_authorized_codes()
            .find_for_update(&hash(9))
            .await?
            .is_none(),
        "unknown code is found"
    );
    let locked = PreAuthorizedCodeRecord {
        tx_code_failures: 5,
        status: PreAuthorizedCodeStatus::Locked,
        ..active.clone()
    };
    uow.pre_authorized_codes()
        .update(&PreAuthorizedCode::from_record(locked.clone()))
        .await?;
    ensure_eq!(
        uow.pre_authorized_codes()
            .find_for_update(&active.id)
            .await?
            .map(|c| c.to_record()),
        Some(locked),
        "pre_authorized_codes().find_for_update after Locked"
    );
    let redeemed = PreAuthorizedCodeRecord {
        status: PreAuthorizedCodeStatus::Redeemed { grant_id: gid(1) },
        ..anonymous.clone()
    };
    // The grant is inserted first: the code references it.
    let missing_grant = uow
        .pre_authorized_codes()
        .update(&PreAuthorizedCode::from_record(redeemed.clone()))
        .await;
    ensure!(
        missing_grant.is_err(),
        "Redeemed without its grant must be rejected"
    );
    drop(uow);
    let mut uow = store.begin().await?;
    uow.grants()
        .insert(&Grant::from_record(grant_record(1, "a")))
        .await?;
    uow.pre_authorized_codes()
        .update(&PreAuthorizedCode::from_record(redeemed.clone()))
        .await?;
    ensure_eq!(
        uow.pre_authorized_codes()
            .find_for_update(&redeemed.id)
            .await?
            .map(|c| c.to_record()),
        Some(redeemed),
        "pre_authorized_codes().find_for_update after Redeemed"
    );
    uow.commit().await?;

    let mut uow = store.begin().await?;
    let none = uow.purge().purge_expired(t(100)).await?;
    ensure_eq!(none.pre_authorized_codes, 0, "nothing expired yet");
    let counts = uow.purge().purge_expired(t(1000)).await?;
    ensure_eq!(counts.pre_authorized_codes, 2, "expired codes purged");
    ensure_eq!(counts.grants, 1, "the grant goes after its code");
    Ok(())
}

/// A pending device authorization of client "a" with every optional field empty.
fn device_record(id: u8, user_code: u8) -> DeviceAuthorizationRecord {
    DeviceAuthorizationRecord {
        id: hash(id),
        user_code_hash: hash(user_code),
        client_id: cid("a"),
        scope: scope("read"),
        resources: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        requested_ip: None,
        interval_secs: 5,
        last_polled_at: None,
        subject: None,
        status: DeviceAuthorizationStatus::Pending,
        authentication: None,
        issued_at: t(0),
        expires_at: t(600),
    }
}

/// Every field, address family and status survives; `update` needs the row and, for
/// `Redeemed`, the grant. A grant with a device code origin survives too.
async fn device_authorization_roundtrip(store: Store) -> CaseResult {
    seed_client(&store, "a").await?;
    let full = DeviceAuthorizationRecord {
        scope: scope("read write"),
        resources: vec![
            resource_uri("https://b.example"),
            resource_uri("https://a.example"),
        ],
        authorization_details: AuthorizationDetails::parse(r#"[{"type":"payment","amount":"1"}]"#)
            .map_err(|e| CaseFailure::new(e.to_string()))?,
        requested_ip: Some([192, 0, 2, 1].into()),
        interval_secs: 10,
        last_polled_at: Some(t(7)),
        subject: Some(subject("alice")),
        status: DeviceAuthorizationStatus::Approved,
        authentication: Some(auth_context()),
        ..device_record(1, 11)
    };
    let ipv6 = DeviceAuthorizationRecord {
        requested_ip: Some([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1].into()),
        subject: Some(subject("alice")),
        status: DeviceAuthorizationStatus::Denied,
        ..device_record(2, 12)
    };
    let pending = device_record(3, 13);
    let grant = GrantRecord {
        origin: GrantOrigin::DeviceCode { code_hash: hash(3) },
        ..grant_record(1, "a")
    };
    {
        let mut uow = store.begin().await?;
        for record in [&full, &ipv6, &pending] {
            let inserted = uow
                .device_authorizations()
                .insert(&DeviceAuthorization::from_record(record.clone()))
                .await?;
            ensure!(inserted, "a new device authorization was not stored");
        }
        uow.commit().await?;
    }
    {
        let mut uow = store.begin().await?;
        let taken_id = uow
            .device_authorizations()
            .insert(&DeviceAuthorization::from_record(device_record(1, 19)))
            .await;
        ensure!(
            matches!(taken_id, Err(StoreError::Conflict)),
            "duplicate id: expected Conflict, got {taken_id:?}"
        );
    }
    let mut uow = store.begin().await?;
    for expected in [&full, &ipv6, &pending] {
        ensure_eq!(
            uow.device_authorizations()
                .find_for_update(&expected.id)
                .await?
                .map(|a| a.to_record()),
            Some(expected.clone()),
            "device_authorizations().find_for_update"
        );
        ensure_eq!(
            uow.device_authorizations()
                .find_by_user_code_for_update(&expected.user_code_hash)
                .await?
                .map(|a| a.to_record()),
            Some(expected.clone()),
            "device_authorizations().find_by_user_code_for_update"
        );
    }
    ensure!(
        uow.device_authorizations()
            .find_for_update(&hash(9))
            .await?
            .is_none()
            && uow
                .device_authorizations()
                .find_by_user_code_for_update(&hash(9))
                .await?
                .is_none(),
        "unknown device authorization is found"
    );
    let unknown = uow
        .device_authorizations()
        .update(&DeviceAuthorization::from_record(device_record(9, 19)))
        .await;
    ensure!(unknown.is_err(), "update of an unknown row must fail");
    drop(uow);

    let redeemed = DeviceAuthorizationRecord {
        interval_secs: 15,
        last_polled_at: Some(t(9)),
        subject: Some(subject("bob")),
        status: DeviceAuthorizationStatus::Redeemed { grant_id: gid(1) },
        authentication: Some(auth_context()),
        ..pending.clone()
    };
    let mut uow = store.begin().await?;
    let missing_grant = uow
        .device_authorizations()
        .update(&DeviceAuthorization::from_record(redeemed.clone()))
        .await;
    ensure!(
        missing_grant.is_err(),
        "Redeemed without its grant must be rejected"
    );
    drop(uow);
    let mut uow = store.begin().await?;
    uow.grants()
        .insert(&Grant::from_record(grant.clone()))
        .await?;
    uow.device_authorizations()
        .update(&DeviceAuthorization::from_record(redeemed.clone()))
        .await?;
    uow.commit().await?;

    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.device_authorizations()
            .find_for_update(&redeemed.id)
            .await?
            .map(|a| a.to_record()),
        Some(redeemed),
        "device_authorizations().find_for_update after Redeemed"
    );
    ensure_eq!(
        uow.grants().find(gid(1)).await?.map(|g| g.to_record()),
        Some(grant),
        "grants().find device_code"
    );
    Ok(())
}

/// A taken `user_code_hash` is reported without spoiling the unit of work.
async fn device_authorization_duplicate_user_code(store: Store) -> CaseResult {
    seed_client(&store, "a").await?;
    let mut uow = store.begin().await?;
    ensure!(
        uow.device_authorizations()
            .insert(&DeviceAuthorization::from_record(device_record(1, 11)))
            .await?,
        "a new device authorization was not stored"
    );
    ensure!(
        !uow.device_authorizations()
            .insert(&DeviceAuthorization::from_record(device_record(2, 11)))
            .await?,
        "a taken user_code_hash was stored"
    );
    ensure!(
        uow.device_authorizations()
            .insert(&DeviceAuthorization::from_record(device_record(2, 12)))
            .await?,
        "another user_code_hash was not stored"
    );
    uow.commit().await?;

    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.device_authorizations()
            .find_by_user_code_for_update(&hash(11))
            .await?
            .map(|a| a.to_record().id),
        Some(hash(1)),
        "the holder of the user_code_hash"
    );
    ensure!(
        uow.device_authorizations()
            .find_for_update(&hash(2))
            .await?
            .is_some(),
        "the second insert was not committed"
    );
    Ok(())
}

/// Only expired rows go, and a redeemed row frees its grant in the same run.
async fn device_authorization_purge(store: Store) -> CaseResult {
    seed_client(&store, "a").await?;
    let redeemed = DeviceAuthorizationRecord {
        subject: Some(subject("alice")),
        status: DeviceAuthorizationStatus::Redeemed { grant_id: gid(1) },
        ..device_record(1, 11)
    };
    let live = DeviceAuthorizationRecord {
        subject: Some(subject("alice")),
        status: DeviceAuthorizationStatus::Redeemed { grant_id: gid(2) },
        expires_at: t(2000),
        ..device_record(2, 12)
    };
    let mut uow = store.begin().await?;
    for n in [1, 2] {
        uow.grants()
            .insert(&Grant::from_record(grant_record(n, "a")))
            .await?;
    }
    for record in [redeemed, live] {
        uow.device_authorizations()
            .insert(&DeviceAuthorization::from_record(record))
            .await?;
    }
    uow.commit().await?;

    let mut uow = store.begin().await?;
    let counts = uow.purge().purge_expired(t(1000)).await?;
    ensure_eq!(counts.device_authorizations, 1, "expired rows purged");
    ensure_eq!(counts.grants, 1, "the grant goes after its row");
    ensure!(
        uow.device_authorizations()
            .find_for_update(&hash(2))
            .await?
            .is_some()
            && uow.grants().find(gid(2)).await?.is_some(),
        "a live row or its grant was purged"
    );
    Ok(())
}

async fn user_code_attempts_lock_update_and_purge(store: Store) -> CaseResult {
    let alice = subject("alice");
    let mut uow = store.begin().await?;
    let mut attempts = uow.user_code_attempts().lock(&alice, t(0)).await?;
    ensure_eq!(
        attempts,
        UserCodeAttempts::new(alice.clone(), t(0)),
        "user_code_attempts().lock of a new user"
    );
    attempts.record_failure(t(1));
    uow.user_code_attempts().update(&attempts).await?;
    uow.commit().await?;

    let mut uow = store.begin().await?;
    ensure_eq!(
        uow.user_code_attempts().lock(&alice, t(5)).await?,
        attempts,
        "user_code_attempts().lock after update"
    );
    // Another user's window ends later.
    uow.user_code_attempts()
        .lock(&subject("bob"), t(500))
        .await?;
    let end = attempts.window_ends_at;
    let early = uow
        .purge()
        .purge_expired(end - time::Duration::seconds(1))
        .await?;
    ensure_eq!(early.user_code_attempts, 0, "nothing ended yet");
    let counts = uow.purge().purge_expired(end).await?;
    ensure_eq!(counts.user_code_attempts, 1, "ended windows purged");
    drop(uow);

    let mut uow = store.begin().await?;
    let mut attempts = uow.user_code_attempts().lock(&alice, t(5)).await?;
    attempts.failures = UserCodeAttempts::MAX_FAILURES + 1;
    let too_many = uow.user_code_attempts().update(&attempts).await;
    ensure!(
        matches!(too_many, Err(StoreError::Other(_))),
        "failures above the maximum: expected Other, got {too_many:?}"
    );
    Ok(())
}
