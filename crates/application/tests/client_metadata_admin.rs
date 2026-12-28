//! Client ID metadata documents in administration, maintenance and the screens
//! (design client-id-metadata-document §4.6 second half, T5).

mod common;

use std::sync::Arc;

use common::*;
use komainu_application::{
    AdminError, ApplicationConfig, AuditActor, AuditKind, AuthorizeError, AuthorizeOutcome,
    ClientMetadataDocumentPolicy, FetchedMetadataDocument, HostPattern, MetadataDocumentFetchError,
    NonRedirectableError, RegistrationMode, RegistrationPolicy,
};
use komainu_domain::{
    ClientId, ClientOrigin, ClientStatus, ClientUpdate, GrantStatus, RevocationReason,
};
use komainu_testkit::{StaticMetadataDocumentFetcher, TestEnv};
use serde_json::json;
use time::Duration;

const URL: &str = "https://app.example.com/client.json";
const CB: &str = "https://app.example.com/cb";

fn id() -> ClientId {
    ClientId::try_new(URL.to_owned()).unwrap()
}

fn base_config() -> ApplicationConfig {
    config()
        .with_allow_public_clients(true)
        .with_client_metadata_document(ClientMetadataDocumentPolicy::new(true))
}

struct Flow {
    fx: Fixture,
    fetcher: StaticMetadataDocumentFetcher,
    redirect_uri: String,
}

fn flow_with(config: ApplicationConfig) -> Flow {
    flow_with_redirect(config, CB)
}

fn flow_with_redirect(config: ApplicationConfig, redirect_uri: &str) -> Flow {
    let fetcher = StaticMetadataDocumentFetcher::new();
    let env = TestEnv::new(config).with_metadata_document_fetcher(Arc::new(fetcher.clone()));
    let fx = Fixture::with_env(env);
    create_user(&fx, "alice");
    let doc = json!({
        "client_id": URL,
        "client_name": "Example App",
        "redirect_uris": [redirect_uri],
        "grant_types": ["authorization_code", "refresh_token"],
        "software_id": "sw-1",
        "software_version": "1.2",
    })
    .to_string();
    fetcher.set(
        &id(),
        Ok::<_, MetadataDocumentFetchError>(FetchedMetadataDocument {
            body: doc,
            max_age: None,
        }),
    );
    Flow {
        fx,
        fetcher,
        redirect_uri: redirect_uri.to_owned(),
    }
}

fn flow() -> Flow {
    flow_with(base_config())
}

impl Flow {
    fn start_with(
        &self,
        extra: &[(&str, &str)],
        session: Option<&komainu_domain::OpaqueToken>,
    ) -> Result<komainu_application::StartResult, AuthorizeError> {
        let mut extra = extra.to_vec();
        extra.push(("redirect_uri", &self.redirect_uri));
        block_on(self.fx.authz.start(&ctx(), params(&id(), &extra), session))
    }

    /// Creates the row and returns a logged-in session.
    fn session(&self) -> komainu_domain::OpaqueToken {
        let started = self.start_with(&[], None).unwrap();
        let rid = request_id(&started.outcome);
        let csrf = started.csrf_token.unwrap();
        block_on(
            self.fx
                .authz
                .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
        )
        .unwrap()
        .session_token
    }

    fn client_status(&self) -> ClientStatus {
        self.fx.env.store.state().clients[&id()].status
    }

    /// An issued grant of the client.
    fn issue_grant(&self) {
        let code = obtain_code(
            &self.fx,
            &id(),
            "alice",
            &[("redirect_uri", &self.redirect_uri)],
        );
        let mut request = code_request(&code);
        request.redirect_uri = Some(self.redirect_uri.clone());
        exchange(
            &self.fx,
            komainu_application::ClientAuthentication::PublicId {
                client_id: URL.to_owned(),
            },
            request,
        )
        .unwrap();
    }
}

// ---- AdminService ---------------------------------------------------------------------------

#[test]
fn update_and_rotate_secret_conflict_for_a_metadata_document_client() {
    let f = flow();
    f.session();
    let err = block_on(
        f.fx.admin
            .update_client(&ctx(), &id(), ClientUpdate::default()),
    )
    .unwrap_err();
    assert!(matches!(err, AdminError::Conflict), "{err:?}");
    let err = block_on(f.fx.admin.rotate_client_secret(&ctx(), &id())).unwrap_err();
    assert!(matches!(err, AdminError::Conflict), "{err:?}");
}

#[test]
fn deleted_metadata_document_client_is_client_deleted_before_the_origin_check() {
    let f = flow();
    f.session();
    block_on(f.fx.admin.delete_client(&ctx(), &id())).unwrap();
    assert_eq!(f.client_status(), ClientStatus::Deleted);
    let err = block_on(
        f.fx.admin
            .update_client(&ctx(), &id(), ClientUpdate::default()),
    )
    .unwrap_err();
    assert!(matches!(err, AdminError::ClientDeleted), "{err:?}");
    let err = block_on(f.fx.admin.rotate_client_secret(&ctx(), &id())).unwrap_err();
    assert!(matches!(err, AdminError::ClientDeleted), "{err:?}");
}

#[test]
fn admin_view_shows_the_origin_and_the_documents_software_metadata() {
    let f = flow();
    f.session();
    let view = block_on(f.fx.admin.disable_client(&ctx(), &id())).unwrap();
    assert_eq!(view.origin, ClientOrigin::MetadataDocument);
    assert_eq!(view.software_id.as_deref(), Some("sw-1"));
    assert_eq!(view.software_version.as_deref(), Some("1.2"));
}

#[test]
fn disable_revokes_grants_and_stays_disabled_after_a_refetch_then_enable_restores() {
    let f = flow();
    f.issue_grant();
    block_on(f.fx.admin.disable_client(&ctx(), &id())).unwrap();
    assert_eq!(f.client_status(), ClientStatus::Disabled);
    assert!(f.fx.env.store.state().grants.values().all(|g| matches!(
        g.status,
        GrantStatus::Revoked {
            reason: RevocationReason::ClientDisabled,
            ..
        }
    )));

    // The cached document expires and is fetched again: the client stays disabled.
    f.fx.env.clock.advance(Duration::hours(25));
    let calls = f.fetcher.calls(&id());
    assert!(matches!(
        f.start_with(&[], None),
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::UnknownClient
        ))
    ));
    assert!(f.fetcher.calls(&id()) > calls, "the document was refetched");
    assert_eq!(f.client_status(), ClientStatus::Disabled);

    block_on(f.fx.admin.enable_client(&ctx(), &id())).unwrap();
    assert_eq!(f.client_status(), ClientStatus::Active);
    let started = f.start_with(&[], None);
    assert!(started.is_ok(), "{started:?}");
}

#[test]
fn deleted_metadata_document_client_cannot_be_used_until_purged() {
    let f = flow();
    f.session();
    block_on(f.fx.admin.delete_client(&ctx(), &id())).unwrap();
    assert!(matches!(
        f.start_with(&[], None),
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::UnknownClient
        ))
    ));
}

// ---- MaintenanceService ---------------------------------------------------------------------

fn purge(f: &Flow) -> komainu_application::PurgeReport {
    block_on(f.fx.maintenance.purge_expired(&ctx())).unwrap()
}

#[test]
fn purge_deletes_unused_metadata_document_clients_with_their_rows() {
    // Registration is disabled with no TTL: the CIMD purge is independent of it.
    let f = flow_with(base_config().with_registration(
        RegistrationPolicy::new(RegistrationMode::Disabled).with_unused_client_ttl(None),
    ));
    // Creates the client row and an authorization request that refers to it.
    f.start_with(&[], None).unwrap();
    assert!(!f.fx.env.store.state().authorization_requests.is_empty());
    f.fx.env.clock.advance(Duration::hours(25));

    let report = purge(&f);
    assert_eq!(report.unused_metadata_document_clients_deleted, 1);
    assert_eq!(report.unused_clients_deleted, 0);
    let state = f.fx.env.store.state();
    assert!(!state.clients.contains_key(&id()));
    assert!(state.authorization_requests.is_empty());
    let event = state
        .audit_events
        .iter()
        .find(|e| e.kind == AuditKind::ClientDeleted)
        .unwrap();
    assert_eq!(event.actor, AuditActor::System);
    assert_eq!(event.details["reason"], "unused");
    assert_eq!(event.details["origin"], "metadata_document");
    assert_eq!(event.client_id, Some(id()));

    // The same URL is created again.
    f.start_with(&[], None).unwrap();
    assert!(f.fx.env.store.state().clients.contains_key(&id()));
}

#[test]
fn one_purge_handles_both_dynamic_and_metadata_document_clients() {
    let f = flow_with(
        base_config().with_registration(
            RegistrationPolicy::new(RegistrationMode::Open)
                .with_unused_client_ttl(Some(Duration::hours(24))),
        ),
    );
    let dynamic = insert_dynamic_client(&f.fx, "dyn", "https://dyn.example/cb");
    f.start_with(&[], None).unwrap();
    f.fx.env.clock.advance(Duration::hours(25));

    let report = purge(&f);
    assert_eq!(report.unused_clients_deleted, 1);
    assert_eq!(report.unused_metadata_document_clients_deleted, 1);
    let clients = f.fx.env.store.state().clients;
    assert_eq!(clients[&dynamic].status, ClientStatus::Deleted);
    assert!(!clients.contains_key(&id()));
}

#[test]
fn deleted_metadata_document_client_is_recreated_after_the_deleted_client_purge() {
    let f = flow();
    f.session();
    block_on(f.fx.admin.delete_client(&ctx(), &id())).unwrap();
    assert!(matches!(
        f.start_with(&[], None),
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::UnknownClient
        ))
    ));

    f.fx.env
        .clock
        .advance(f.fx.env.deps.config.purge_grace + Duration::hours(1));
    purge(&f);
    assert!(!f.fx.env.store.state().clients.contains_key(&id()));

    let calls = f.fetcher.calls(&id());
    f.start_with(&[], None).unwrap();
    assert!(
        f.fetcher.calls(&id()) > calls,
        "the document was fetched again"
    );
    assert_eq!(f.client_status(), ClientStatus::Active);
}

#[test]
fn purge_keeps_used_and_young_metadata_document_clients() {
    let f = flow();
    f.issue_grant();
    f.fx.env.clock.advance(Duration::hours(25));
    let report = purge(&f);
    assert_eq!(report.unused_metadata_document_clients_deleted, 0);
    assert!(f.fx.env.store.state().clients.contains_key(&id()));

    let f = flow();
    f.start_with(&[], None).unwrap();
    f.fx.env.clock.advance(Duration::hours(23));
    assert_eq!(purge(&f).unused_metadata_document_clients_deleted, 0);
}

#[test]
fn purge_leaves_metadata_document_clients_when_disabled_or_ttl_is_off() {
    let off = base_config().with_client_metadata_document(
        ClientMetadataDocumentPolicy::new(true).with_unused_client_ttl(None),
    );
    let f = flow_with(off);
    f.start_with(&[], None).unwrap();
    f.fx.env.clock.advance(Duration::days(30));
    assert_eq!(purge(&f).unused_metadata_document_clients_deleted, 0);
    assert!(f.fx.env.store.state().clients.contains_key(&id()));

    // A row left behind by a policy that is now disabled is not touched either.
    let f = flow();
    f.start_with(&[], None).unwrap();
    let mut deps = f.fx.env.deps.clone();
    deps.config = Arc::new(
        base_config().with_client_metadata_document(ClientMetadataDocumentPolicy::new(false)),
    );
    let maintenance = komainu_application::MaintenanceService::new(deps);
    f.fx.env.clock.advance(Duration::days(30));
    let report = block_on(maintenance.purge_expired(&ctx())).unwrap();
    assert_eq!(report.unused_metadata_document_clients_deleted, 0);
    assert!(f.fx.env.store.state().clients.contains_key(&id()));
}

// ---- Screens --------------------------------------------------------------------------------

#[test]
fn consent_and_login_views_carry_the_client_id_host() {
    let f = flow();
    let started = f.start_with(&[], None).unwrap();
    let rid = request_id(&started.outcome);
    let view = block_on(f.fx.authz.login_form(&ctx(), rid, None)).unwrap();
    assert!(view.unverified);
    assert_eq!(view.client_id_host.as_deref(), Some("app.example.com"));
    assert_eq!(view.redirect_host, "app.example.com");
    assert!(!view.loopback_redirect);

    let session = f.session();
    let started = f.start_with(&[], Some(&session)).unwrap();
    let AuthorizeOutcome::ConsentRequired { prompt, .. } = started.outcome else {
        panic!("expected consent, got {:?}", started.outcome);
    };
    assert!(prompt.unverified);
    assert_eq!(prompt.client_id_host.as_deref(), Some("app.example.com"));
    assert_eq!(prompt.client_name, "Example App");
    assert!(!prompt.loopback_redirect);
}

#[test]
fn registered_clients_have_no_client_id_host() {
    let fx = Fixture::new();
    create_user(&fx, "alice");
    let client = register(&fx, confidential(&ALL_GRANTS));
    let started = block_on(fx.authz.start(&ctx(), params(&client.id, &[]), None)).unwrap();
    let view = block_on(
        fx.authz
            .login_form(&ctx(), request_id(&started.outcome), None),
    )
    .unwrap();
    assert!(!view.unverified);
    assert_eq!(view.client_id_host, None);
}

#[test]
fn signed_in_scope_error_of_a_metadata_document_client_asks_for_confirmation() {
    let f = flow();
    let session = f.session();
    let result = f
        .start_with(&[("scope", "undefined-scope")], Some(&session))
        .unwrap();
    let AuthorizeOutcome::ErrorRedirectConfirmation { prompt, .. } = result.outcome else {
        panic!("expected a confirmation, got {:?}", result.outcome);
    };
    assert_eq!(prompt.redirect_host, "app.example.com");
    assert_eq!(prompt.error, "invalid_scope");
}

#[test]
fn purge_skips_metadata_document_clients_when_the_ttl_overflows() {
    // Not validated: `Fixture` does not call `ApplicationConfig::validate`.
    let f = flow_with(base_config().with_client_metadata_document(
        ClientMetadataDocumentPolicy::new(true).with_unused_client_ttl(Some(Duration::MAX)),
    ));
    f.start_with(&[], None).unwrap();
    f.fx.env.clock.advance(Duration::hours(25));
    assert_eq!(purge(&f).unused_metadata_document_clients_deleted, 0);
    assert!(f.fx.env.store.state().clients.contains_key(&id()));
}

#[test]
fn metadata_document_loopback_redirect_is_flagged() {
    let f = flow_with_redirect(base_config(), "http://localhost:3000/cb");
    let started = f.start_with(&[], None).unwrap();
    let view = block_on(
        f.fx.authz
            .login_form(&ctx(), request_id(&started.outcome), None),
    )
    .unwrap();
    assert!(view.loopback_redirect);

    let session = f.session();
    let started = f.start_with(&[], Some(&session)).unwrap();
    let AuthorizeOutcome::ConsentRequired { prompt, .. } = started.outcome else {
        panic!("expected consent, got {:?}", started.outcome);
    };
    assert!(prompt.loopback_redirect);
}

#[test]
fn an_administrator_registered_url_client_is_not_resolved() {
    // The policy does not allow the URL's host, so a metadata document client would be refused.
    let policy = ClientMetadataDocumentPolicy::new(true)
        .with_allowed_hosts(vec![HostPattern::parse("other.example").unwrap()]);
    let f = flow_with_redirect(
        config()
            .with_allow_public_clients(true)
            .with_client_metadata_document(policy),
        REDIRECT,
    );
    let mut input = confidential(&ALL_GRANTS);
    input.client_id = Some(id());
    let registered = block_on(f.fx.admin.register_client(&ctx(), input)).unwrap();
    assert_eq!(registered.client.origin, ClientOrigin::Admin);
    // The fetcher serves a document, but the stored admin client wins: nothing is fetched or
    // replaced, and the client keeps working.
    let stored = || {
        block_on(async {
            let mut uow = f.fx.env.deps.store.begin().await.unwrap();
            uow.clients().find(&id()).await.unwrap().unwrap()
        })
    };
    let before = stored();
    let started = f.start_with(&[], None);
    assert!(started.is_ok(), "{started:?}");
    let after = stored();
    assert_eq!(after.origin(), ClientOrigin::Admin);
    assert_eq!(after.name(), before.name());
    assert_eq!(f.client_status(), ClientStatus::Active);
}
