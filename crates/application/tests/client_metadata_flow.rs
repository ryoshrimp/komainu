//! Client ID metadata documents in the authorization and token endpoints
//! (design client-id-metadata-document §4.6).

mod common;

use std::sync::Arc;

use common::*;
use komainu_application::{
    ApplicationConfig, AuditKind, AuthorizeError, AuthorizeOutcome, ClientAuthentication,
    ClientMetadataDocumentPolicy, FetchedMetadataDocument, IntrospectionRequest,
    MetadataDocumentFetchError, NonRedirectableError, RevocationRequest, TokenError, TokenResponse,
};
use komainu_domain::{AccessTokenFormat, ClientId, ResourceUri, Secret, SigningAlgorithm};
use komainu_testkit::{StaticMetadataDocumentFetcher, TestEnv};
use serde_json::{Value, json};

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
}

fn flow_with(config: ApplicationConfig) -> Flow {
    let fetcher = StaticMetadataDocumentFetcher::new();
    let env = TestEnv::new(config).with_metadata_document_fetcher(Arc::new(fetcher.clone()));
    let fx = Fixture::with_env(env);
    create_user(&fx, "alice");
    Flow { fx, fetcher }
}

fn flow() -> Flow {
    flow_with(base_config())
}

fn doc(extra: Value) -> String {
    let mut doc = json!({
        "client_id": URL,
        "client_name": "Example App",
        "redirect_uris": [CB],
        "grant_types": ["authorization_code", "refresh_token"],
    });
    for (k, v) in extra.as_object().unwrap() {
        doc[k] = v.clone();
    }
    doc.to_string()
}

fn ok(body: String) -> Result<FetchedMetadataDocument, MetadataDocumentFetchError> {
    Ok(FetchedMetadataDocument {
        body,
        max_age: None,
    })
}

impl Flow {
    fn set(&self, response: Result<FetchedMetadataDocument, MetadataDocumentFetchError>) {
        self.fetcher.set(&id(), response);
    }

    fn expire(&self) {
        self.fx.env.clock.advance(time::Duration::hours(25));
    }

    fn start(&self) -> Result<AuthorizeOutcome, AuthorizeError> {
        block_on(
            self.fx
                .authz
                .start(&ctx(), params(&id(), &[("redirect_uri", CB)]), None),
        )
        .map(|started| started.outcome)
    }

    fn code(&self) -> String {
        obtain_code(&self.fx, &id(), "alice", &[("redirect_uri", CB)])
    }

    fn tokens(&self, auth: ClientAuthentication) -> TokenResponse {
        let mut request = code_request(&self.code());
        request.redirect_uri = Some(CB.to_owned());
        exchange(&self.fx, auth, request).unwrap()
    }

    fn public(&self) -> ClientAuthentication {
        ClientAuthentication::PublicId {
            client_id: URL.to_owned(),
        }
    }
}

fn refresh_of(tokens: &TokenResponse) -> String {
    tokens.refresh_token.as_ref().unwrap().expose().to_string()
}

fn transient() -> Result<FetchedMetadataDocument, MetadataDocumentFetchError> {
    Err(MetadataDocumentFetchError::Status(503))
}

fn invalid() -> Result<FetchedMetadataDocument, MetadataDocumentFetchError> {
    ok("not json".to_owned())
}

// ---- /authorize -----------------------------------------------------------------------------

#[test]
fn start_with_a_valid_document_shows_the_consent_screen() {
    let f = flow();
    f.set(ok(doc(json!({}))));
    let outcome = f.start().unwrap();
    assert!(matches!(outcome, AuthorizeOutcome::LoginRequired { .. }));
    assert_eq!(f.fetcher.calls(&id()), 1);

    // With a logged-in session the consent screen follows.
    let started = block_on(
        f.fx.authz
            .start(&ctx(), params(&id(), &[("redirect_uri", CB)]), None),
    )
    .unwrap();
    let rid = request_id(&started.outcome);
    let csrf = started.csrf_token.unwrap();
    let logged_in = block_on(
        f.fx.authz
            .login(&ctx(), rid, &csrf, credentials("alice", PASSWORD)),
    )
    .unwrap();
    let started = block_on(f.fx.authz.start(
        &ctx(),
        params(&id(), &[("redirect_uri", CB)]),
        Some(&logged_in.session_token),
    ))
    .unwrap();
    assert!(matches!(
        started.outcome,
        AuthorizeOutcome::ConsentRequired { .. }
    ));
}

#[test]
fn start_is_an_unknown_client_when_the_policy_is_disabled() {
    let f = flow_with(
        base_config().with_client_metadata_document(ClientMetadataDocumentPolicy::new(false)),
    );
    f.set(ok(doc(json!({}))));
    assert!(matches!(
        f.start(),
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::UnknownClient
        ))
    ));
    assert_eq!(f.fetcher.calls(&id()), 0);
}

#[test]
fn start_reports_temporary_and_terminal_failures_without_redirecting() {
    let f = flow();
    f.set(transient());
    assert!(matches!(
        f.start(),
        Err(AuthorizeError::ClientMetadataUnavailable)
    ));
    // The failure is remembered for a few seconds; wait it out.
    f.fx.env.clock.advance(time::Duration::seconds(11));
    f.set(invalid());
    assert!(matches!(
        f.start(),
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::InvalidClientMetadataDocument
        ))
    ));
}

// ---- /token ---------------------------------------------------------------------------------

#[test]
fn public_cimd_client_runs_the_code_flow_and_refreshes() {
    let f = flow();
    f.set(ok(doc(json!({}))));
    let tokens = f.tokens(f.public());
    let refreshed = exchange(
        &f.fx,
        f.public(),
        refresh_request(&refresh_of(&tokens), None),
    )
    .unwrap();
    assert!(refreshed.refresh_token.is_some());
}

#[test]
fn a_jwt_policy_issues_jwt_access_tokens_to_metadata_document_clients() {
    let policy = ClientMetadataDocumentPolicy::new(true)
        .with_access_token_audiences(vec![ResourceUri::try_new("https://api.example").unwrap()])
        .with_access_token_format(AccessTokenFormat::Jwt)
        .with_access_token_signing_alg(SigningAlgorithm::Es256);
    let config = base_config().with_client_metadata_document(policy);
    let fetcher = StaticMetadataDocumentFetcher::new();
    let env = rotated_signing_env(config).with_metadata_document_fetcher(Arc::new(fetcher.clone()));
    let fx = Fixture::with_env(env);
    create_user(&fx, "alice");
    let f = Flow { fx, fetcher };
    f.set(ok(doc(json!({}))));
    let tokens = f.tokens(f.public());
    let token = tokens.access_token.expose().to_string();
    let header = jws_part(&token, 0);
    assert_eq!(header["typ"], "at+jwt");
    assert_eq!(header["alg"], "ES256");
    assert_eq!(jws_part(&token, 1)["aud"], "https://api.example");
}

#[test]
fn public_cimd_client_sending_a_secret_is_rejected() {
    let f = flow();
    f.set(ok(doc(json!({}))));
    f.start().unwrap();
    for auth in [
        ClientAuthentication::Post {
            client_id: URL.to_owned(),
            secret: Secret::new("whatever".to_owned()),
        },
        ClientAuthentication::Basic {
            client_id: URL.to_owned(),
            secret: Secret::new("whatever".to_owned()),
        },
    ] {
        let err = exchange(&f.fx, auth, unissued_code_request("x")).unwrap_err();
        assert_eq!(err.code(), "invalid_client");
    }
}

fn pkj_flow() -> (Flow, komainu_jose::SigningKey, komainu_jose::SigningKey) {
    let f = flow();
    let key = key_with_kid("k1");
    let other = key_with_kid("k2");
    let jwks: Value = serde_json::from_str(&jwks_json(&[&key])).unwrap();
    f.set(ok(doc(json!({
        "token_endpoint_auth_method": "private_key_jwt",
        "grant_types": ["authorization_code", "refresh_token"],
        "jwks": jwks,
    }))));
    (f, key, other)
}

#[test]
fn private_key_jwt_cimd_client_authenticates_with_the_documents_key() {
    let (f, key, other) = pkj_flow();
    let auth = |k: &_, jti: &str| assertion_auth(Some(&id()), assertion(&f.fx, k, &id(), jti));
    let code = f.code();
    let mut request = code_request(&code);
    request.redirect_uri = Some(CB.to_owned());
    // A key that is not in the document.
    let err = exchange(&f.fx, auth(&other, "j0"), request.clone()).unwrap_err();
    assert_eq!(err.code(), "invalid_client");
    exchange(&f.fx, auth(&key, "j1"), request).unwrap();
}

#[test]
fn assertion_path_transient_failure_is_unavailable_without_audit() {
    let (f, key, _) = pkj_flow();
    f.start().unwrap();
    f.expire();
    f.set(transient());
    let mut request = unissued_code_request("x");
    request.redirect_uri = Some(CB.to_owned());
    let auth = assertion_auth(Some(&id()), assertion(&f.fx, &key, &id(), "j1"));
    let err = exchange(&f.fx, auth, request).unwrap_err();
    assert!(matches!(err, TokenError::TemporarilyUnavailable));
    assert_eq!(err.code(), "temporarily_unavailable");
    assert!(failure_reasons(&f.fx).is_empty());
}

#[test]
fn assertion_path_terminal_failure_audits_metadata_document_rejected() {
    let (f, key, _) = pkj_flow();
    f.start().unwrap();
    f.expire();
    f.set(invalid());
    let auth = assertion_auth(Some(&id()), assertion(&f.fx, &key, &id(), "j1"));
    let err = exchange(&f.fx, auth, unissued_code_request("x")).unwrap_err();
    assert_eq!(err.code(), "invalid_client");
    assert_eq!(
        failure_reasons(&f.fx),
        vec!["metadata_document_rejected".to_owned()]
    );
}

#[test]
fn transient_failure_after_expiry_keeps_the_refresh_token_usable() {
    let f = flow();
    f.set(ok(doc(json!({}))));
    let tokens = f.tokens(f.public());
    f.expire();
    f.set(transient());
    let err = exchange(
        &f.fx,
        f.public(),
        refresh_request(&refresh_of(&tokens), None),
    )
    .unwrap_err();
    assert!(matches!(err, TokenError::TemporarilyUnavailable));

    // /revoke and /introspect report it too.
    let revoke = block_on(f.fx.token.revoke(
        &ctx(),
        f.public(),
        RevocationRequest {
            token: Some("t".to_owned()),
            ..RevocationRequest::default()
        },
    ));
    assert!(matches!(
        revoke,
        Err(komainu_application::RevocationError::TemporarilyUnavailable)
    ));
    let introspect = block_on(f.fx.token.introspect(
        &ctx(),
        f.public(),
        IntrospectionRequest {
            token: Some("t".to_owned()),
            ..IntrospectionRequest::default()
        },
    ));
    assert!(matches!(
        introspect,
        Err(komainu_application::IntrospectionError::TemporarilyUnavailable)
    ));

    f.fx.env.clock.advance(time::Duration::seconds(11));
    f.set(ok(doc(json!({}))));
    exchange(
        &f.fx,
        f.public(),
        refresh_request(&refresh_of(&tokens), None),
    )
    .unwrap();
}

#[test]
fn terminal_failure_after_expiry_kills_the_old_refresh_token() {
    let f = flow();
    f.set(ok(doc(json!({}))));
    let tokens = f.tokens(f.public());
    f.expire();
    f.set(invalid());
    let err = exchange(
        &f.fx,
        f.public(),
        refresh_request(&refresh_of(&tokens), None),
    )
    .unwrap_err();
    assert_eq!(err.code(), "invalid_client");

    f.fx.env.clock.advance(time::Duration::seconds(11));
    f.set(ok(doc(json!({}))));
    let err = exchange(
        &f.fx,
        f.public(),
        refresh_request(&refresh_of(&tokens), None),
    )
    .unwrap_err();
    assert_eq!(err.code(), "invalid_grant");
}

#[test]
fn token_endpoint_does_not_fetch_for_an_unregistered_url() {
    let f = flow();
    f.set(ok(doc(json!({}))));
    let err = exchange(&f.fx, f.public(), unissued_code_request("x")).unwrap_err();
    assert_eq!(err.code(), "invalid_client");
    assert_eq!(f.fetcher.calls(&id()), 0);
    let row = block_on(async {
        let mut uow = f.fx.env.deps.store.begin().await.unwrap();
        uow.clients().find(&id()).await.unwrap()
    });
    assert!(row.is_none());
}

// ---- disabled policy with stored clients ------------------------------------------------------

/// A stored metadata document client with its tokens; the returned flow shares its store but
/// runs with `config` and, unless `with_fetcher`, without a fetcher.
fn stored_then_disabled(config: ApplicationConfig, with_fetcher: bool) -> (Flow, TokenResponse) {
    let f = flow();
    f.set(ok(doc(json!({}))));
    let tokens = f.tokens(f.public());
    let mut deps = f.fx.env.deps.clone();
    deps.config = Arc::new(config.clone());
    if !with_fetcher {
        deps.client_metadata_documents = TestEnv::new(config).deps.client_metadata_documents;
    }
    let fx = Fixture {
        admin: komainu_application::AdminService::new(deps.clone()),
        authz: komainu_application::AuthorizationService::new(deps.clone()),
        token: komainu_application::TokenService::new(deps.clone()),
        maintenance: komainu_application::MaintenanceService::new(deps),
        env: f.fx.env,
    };
    (
        Flow {
            fx,
            fetcher: f.fetcher,
        },
        tokens,
    )
}

fn assert_stored_client_unusable(f: &Flow, tokens: &TokenResponse) {
    assert!(matches!(
        f.start(),
        Err(AuthorizeError::NonRedirectable(
            NonRedirectableError::UnknownClient
        ))
    ));
    let err = exchange(
        &f.fx,
        f.public(),
        refresh_request(&refresh_of(tokens), None),
    )
    .unwrap_err();
    assert_eq!(err.code(), "invalid_client");
    // Nothing was revoked.
    assert!(
        f.fx.env
            .store
            .audit_events()
            .iter()
            .all(|e| e.kind != AuditKind::ClientMetadataInvalidated)
    );
}

#[test]
fn stored_clients_are_unusable_when_the_policy_is_disabled() {
    let (f, tokens) = stored_then_disabled(
        base_config().with_client_metadata_document(ClientMetadataDocumentPolicy::new(false)),
        true,
    );
    assert_stored_client_unusable(&f, &tokens);
}

#[test]
fn stored_clients_are_unusable_without_a_fetcher() {
    let (f, tokens) = stored_then_disabled(base_config(), false);
    assert_stored_client_unusable(&f, &tokens);
}

#[test]
fn pending_requests_of_cimd_clients_do_not_resume_after_the_policy_is_disabled() {
    for with_fetcher in [true, false] {
        let f = flow();
        f.set(ok(doc(json!({}))));
        let started = block_on(f.fx.authz.start(
            &ctx(),
            params(&id(), &[("redirect_uri", CB)]),
            None,
        ))
        .unwrap();
        let rid = request_id(&started.outcome);
        let csrf = started.csrf_token.unwrap();
        let mut deps = f.fx.env.deps.clone();
        deps.config = Arc::new(
            base_config().with_client_metadata_document(ClientMetadataDocumentPolicy::new(false)),
        );
        if !with_fetcher {
            deps.config = Arc::new(base_config());
            deps.client_metadata_documents =
                TestEnv::new(base_config()).deps.client_metadata_documents;
        }
        let authz = komainu_application::AuthorizationService::new(deps);
        let not_found = |e: AuthorizeError| {
            matches!(
                e,
                AuthorizeError::NonRedirectable(NonRedirectableError::RequestNotFound)
            )
        };
        assert!(not_found(
            block_on(authz.resume(&ctx(), rid, None)).unwrap_err()
        ));
        assert!(not_found(
            block_on(authz.decide(&ctx(), rid, &csrf, None, true)).unwrap_err()
        ));
    }
}
