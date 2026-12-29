//! The in-memory store passes the conformance cases, and a deliberately broken store does not.

use std::sync::Arc;

use komainu_application::*;
use komainu_domain::*;
use komainu_testkit::InMemoryUnitOfWorkFactory;
use komainu_testkit::conformance::{run_store_conformance, store_cases};
use time::OffsetDateTime;

fn in_memory() -> Arc<dyn UnitOfWorkFactory> {
    Arc::new(InMemoryUnitOfWorkFactory::new())
}

#[tokio::test]
async fn in_memory_store_passes() {
    run_store_conformance(|| async { in_memory() }).await;
}

#[test]
fn fifty_three_cases_with_the_documented_names() {
    let names: Vec<_> = store_cases().iter().map(|case| case.name).collect();
    assert_eq!(
        names,
        [
            "client_user_session_roundtrip",
            "authorization_flow_records_roundtrip",
            "resource_indicator_records_roundtrip",
            "authorization_details_roundtrip",
            "authentication_context_roundtrip",
            "grant_revoked_by_client_request_roundtrip",
            "audit_append_commits",
            "dropped_uow_is_rolled_back",
            "unique_violation_is_conflict",
            "client_duplicate_id_is_conflict",
            "client_allowed_origins_roundtrip",
            "client_frame_ancestors_roundtrip",
            "client_access_token_format_roundtrip",
            "client_introspection_allowed_roundtrip",
            "client_introspection_signed_response_alg_roundtrip",
            "client_introspection_encryption_roundtrip",
            "client_introspection_resources_roundtrip",
            "client_require_pushed_authorization_requests_roundtrip",
            "deferred_authorization_error_roundtrip",
            "pushed_authorization_request_roundtrip",
            "purge_expired_deletes_only_expired_rows",
            "client_dynamic_registration_roundtrip",
            "client_delete_unused_dynamic",
            "client_metadata_document_roundtrip",
            "client_delete_unused_metadata_document",
            "grant_revoked_by_client_metadata_invalidated_roundtrip",
            "initial_access_token_roundtrip",
            "purge_expired_deletes_deleted_clients_with_related_rows",
            "purge_audit_events_deletes_old_events",
            "concurrent_code_redemption_has_one_winner",
            "concurrent_mark_used_has_one_winner",
            "private_key_jwt_client_and_jwt_bearer_grant_roundtrip",
            "trusted_issuer_roundtrip",
            "subject_mapping_roundtrip",
            "user_claims_roundtrip",
            "resource_server_roundtrip",
            "used_assertion_replay",
            "dpop_client_and_jkt_updates_roundtrip",
            "certificate_bound_client_and_tokens_roundtrip",
            "signing_key_roundtrip_and_order",
            "signing_key_duplicate_kid_is_conflict",
            "signing_key_update_schedule_and_delete",
            "signing_key_uncommitted_insert_is_invisible",
            "authorization_code_exists_with_challenge",
            "pre_authorized_code_roundtrip_and_purge",
            "credential_signing_key_roundtrip_and_order",
            "credential_signing_key_duplicate_kid_is_conflict",
            "credential_signing_key_set_certificate_and_delete",
            "credential_signing_key_request_encryption_roundtrip",
            "device_authorization_roundtrip",
            "device_authorization_duplicate_user_code",
            "device_authorization_purge",
            "user_code_attempts_lock_update_and_purge",
        ]
    );
}

#[tokio::test]
async fn cases_can_run_one_by_one() {
    for case in store_cases() {
        (case.run)(in_memory())
            .await
            .unwrap_or_else(|failure| panic!("{}: {failure}", case.name));
    }
}

#[tokio::test]
async fn a_broken_store_is_reported_by_name() {
    let result = tokio::spawn(run_store_conformance(|| async {
        Arc::new(BrokenFactory(InMemoryUnitOfWorkFactory::new())) as Arc<dyn UnitOfWorkFactory>
    }))
    .await;
    let error = result.expect_err("the broken store must fail the conformance run");
    let message = error
        .into_panic()
        .downcast::<String>()
        .map(|message| *message)
        .unwrap_or_default();
    assert!(
        message.contains("client_duplicate_id_is_conflict"),
        "{message}"
    );
}

/// Wraps the in-memory store; `clients().insert` swallows `Conflict`.
struct BrokenFactory(InMemoryUnitOfWorkFactory);

impl UnitOfWorkFactory for BrokenFactory {
    fn begin(&self) -> BoxFuture<'_, Result<Box<dyn UnitOfWork>, StoreError>> {
        Box::pin(async move {
            let inner = self.0.begin().await?;
            Ok(Box::new(BrokenUow { inner }) as Box<dyn UnitOfWork>)
        })
    }

    fn ping(&self) -> BoxFuture<'_, Result<(), StoreError>> {
        self.0.ping()
    }
}

struct BrokenUow {
    inner: Box<dyn UnitOfWork>,
}

impl UnitOfWork for BrokenUow {
    fn clients(&mut self) -> &mut dyn ClientRepository {
        self
    }
    fn users(&mut self) -> &mut dyn UserRepository {
        self.inner.users()
    }
    fn login_sessions(&mut self) -> &mut dyn LoginSessionRepository {
        self.inner.login_sessions()
    }
    fn authorization_requests(&mut self) -> &mut dyn AuthorizationRequestRepository {
        self.inner.authorization_requests()
    }
    fn deferred_authorization_errors(&mut self) -> &mut dyn DeferredAuthorizationErrorRepository {
        self.inner.deferred_authorization_errors()
    }
    fn pushed_authorization_requests(&mut self) -> &mut dyn PushedAuthorizationRequestRepository {
        self.inner.pushed_authorization_requests()
    }
    fn authorization_codes(&mut self) -> &mut dyn AuthorizationCodeRepository {
        self.inner.authorization_codes()
    }
    fn pre_authorized_codes(&mut self) -> &mut dyn PreAuthorizedCodeRepository {
        self.inner.pre_authorized_codes()
    }
    fn device_authorizations(&mut self) -> &mut dyn DeviceAuthorizationRepository {
        self.inner.device_authorizations()
    }
    fn user_code_attempts(&mut self) -> &mut dyn UserCodeAttemptRepository {
        self.inner.user_code_attempts()
    }
    fn consents(&mut self) -> &mut dyn ConsentRepository {
        self.inner.consents()
    }
    fn grants(&mut self) -> &mut dyn GrantRepository {
        self.inner.grants()
    }
    fn access_tokens(&mut self) -> &mut dyn AccessTokenRepository {
        self.inner.access_tokens()
    }
    fn refresh_tokens(&mut self) -> &mut dyn RefreshTokenRepository {
        self.inner.refresh_tokens()
    }
    fn audit_log(&mut self) -> &mut dyn AuditLogRepository {
        self.inner.audit_log()
    }
    fn initial_access_tokens(&mut self) -> &mut dyn InitialAccessTokenRepository {
        self.inner.initial_access_tokens()
    }
    fn trusted_issuers(&mut self) -> &mut dyn TrustedIssuerRepository {
        self.inner.trusted_issuers()
    }
    fn subject_mappings(&mut self) -> &mut dyn SubjectMappingRepository {
        self.inner.subject_mappings()
    }
    fn user_claims(&mut self) -> &mut dyn UserClaimsRepository {
        self.inner.user_claims()
    }
    fn resource_servers(&mut self) -> &mut dyn ResourceServerRepository {
        self.inner.resource_servers()
    }
    fn used_assertions(&mut self) -> &mut dyn UsedAssertionRepository {
        self.inner.used_assertions()
    }
    fn signing_keys(&mut self) -> &mut dyn SigningKeyRepository {
        self.inner.signing_keys()
    }
    fn credential_signing_keys(&mut self) -> &mut dyn CredentialSigningKeyRepository {
        self.inner.credential_signing_keys()
    }
    fn purge(&mut self) -> &mut dyn PurgeRepository {
        self.inner.purge()
    }
    fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), StoreError>> {
        self.inner.commit()
    }
}

impl ClientRepository for BrokenUow {
    fn find(&mut self, id: &ClientId) -> BoxFuture<'_, Result<Option<Client>, StoreError>> {
        self.inner.clients().find(id)
    }
    fn find_for_update(
        &mut self,
        id: &ClientId,
    ) -> BoxFuture<'_, Result<Option<Client>, StoreError>> {
        self.inner.clients().find_for_update(id)
    }
    fn insert(&mut self, client: &Client) -> BoxFuture<'_, Result<(), StoreError>> {
        let result = self.inner.clients().insert(client);
        Box::pin(async move {
            match result.await {
                Err(StoreError::Conflict) => Ok(()),
                other => other,
            }
        })
    }
    fn update(&mut self, client: &Client) -> BoxFuture<'_, Result<(), StoreError>> {
        self.inner.clients().update(client)
    }
    fn list(
        &mut self,
        page: &ListPage<ClientId>,
    ) -> BoxFuture<'_, Result<Vec<Client>, StoreError>> {
        self.inner.clients().list(page)
    }
    fn find_by_registration_token_for_update(
        &mut self,
        hash: &TokenHash,
    ) -> BoxFuture<'_, Result<Option<Client>, StoreError>> {
        self.inner
            .clients()
            .find_by_registration_token_for_update(hash)
    }
    fn mark_used(
        &mut self,
        id: &ClientId,
        now: OffsetDateTime,
    ) -> BoxFuture<'_, Result<(), StoreError>> {
        self.inner.clients().mark_used(id, now)
    }
    fn delete_unused_dynamic(
        &mut self,
        created_before: OffsetDateTime,
        now: OffsetDateTime,
    ) -> BoxFuture<'_, Result<Vec<ClientId>, StoreError>> {
        self.inner
            .clients()
            .delete_unused_dynamic(created_before, now)
    }
    fn delete_unused_metadata_document(
        &mut self,
        created_before: OffsetDateTime,
    ) -> BoxFuture<'_, Result<Vec<ClientId>, StoreError>> {
        self.inner
            .clients()
            .delete_unused_metadata_document(created_before)
    }
}
