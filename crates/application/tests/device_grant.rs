//! The `device_code` grant at the token endpoint (RFC 8628 §3.4 and §3.5): the table of design
//! 4.3 and the acceptance tests of 5.4.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use komainu_application::{
    ApplicationConfig, AuditKind, AuditOutcome, AuthenticatedUser, AuthenticationOutcome,
    AuthorizationDetailTypeDefinition, AuthorizeError, AuthorizeOutcome, BoxFuture,
    ClientAuthentication, ClientCertificate, Clock, DeviceAuthorizationConfig,
    DeviceAuthorizationRequest, DeviceAuthorizationResponse, DeviceAuthorizationService,
    Introspection, IntrospectionRequest, LoginCredentials, LoginError, LoginMode,
    NonRedirectableError, ResourceOwnerAuthenticator, RevocationRequest, StoreError, TokenError,
    TokenRequest, TokenResponse, UnitOfWork,
};
use komainu_domain::{
    AccessTokenUpdate, Amr, AuthenticationContext, AuthorizationDetailType, ClientId, ClientUpdate,
    DeviceAuthorizationRecord, DeviceAuthorizationStatus, GrantStatus, GrantType, OpaqueToken,
    RedirectUri, ResourceUri, Subject, Username, X5tS256,
};
use komainu_jose::SigningKey;
use komainu_jose::x509::test_util::{ClientCertOptions, TestCa, TestCurve};
use komainu_testkit::TestEnv;
use time::Duration;

const URN: &str = "urn:ietf:params:oauth:grant-type:device_code";
const RESOURCE: &str = "https://api.example/a";
const OTHER_RESOURCE: &str = "https://api.example/b";

/// The client has two audiences, so a request names the one it wants.
const ONE: &[(&str, &str)] = &[("resource", RESOURCE)];

fn device_config() -> ApplicationConfig {
    let mut config = config()
        .with_allow_public_clients(true)
        .with_authorization_details_types(vec![AuthorizationDetailTypeDefinition {
            detail_type: AuthorizationDetailType::try_new("payment").unwrap(),
            description: "Make a payment".to_owned(),
        }]);
    config.device_authorization = Some(DeviceAuthorizationConfig::new());
    config
}

struct Setup {
    fx: Fixture,
    service: DeviceAuthorizationService,
    client: ClientId,
}

fn device_client() -> komainu_application::RegisterClient {
    let mut input = public(&[GrantType::DeviceCode, GrantType::RefreshToken]);
    input.redirect_uris = Vec::new();
    input.access_token.audiences = vec![
        ResourceUri::try_new(RESOURCE).unwrap(),
        ResourceUri::try_new(OTHER_RESOURCE).unwrap(),
    ];
    input
}

fn setup() -> Setup {
    setup_with(device_config())
}

fn setup_with(config: ApplicationConfig) -> Setup {
    let fx = Fixture::with_env(TestEnv::new(config));
    let client = register_public(&fx, device_client());
    block_on(fx.admin.update_client(
        &ctx(),
        &client,
        ClientUpdate {
            authorization_details_types: Some(
                [AuthorizationDetailType::try_new("payment").unwrap()].into(),
            ),
            ..ClientUpdate::default()
        },
    ))
    .unwrap();
    create_user(&fx, "alice");
    let service = DeviceAuthorizationService::new(fx.authz.clone(), fx.token.clone());
    Setup {
        fx,
        service,
        client,
    }
}

fn public_id(client: &ClientId) -> ClientAuthentication {
    ClientAuthentication::PublicId {
        client_id: client.as_inner().to_string(),
    }
}

fn poll_request(device_code: &str) -> TokenRequest {
    TokenRequest {
        grant_type: Some(URN.to_owned()),
        device_code: Some(device_code.to_owned()),
        ..TokenRequest::default()
    }
}

impl Setup {
    fn issue(&self, pairs: &[(&str, &str)]) -> DeviceAuthorizationResponse {
        let request = DeviceAuthorizationRequest::from_pairs(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
        );
        block_on(
            self.service
                .authorize(&ctx(), public_id(&self.client), request),
        )
        .unwrap()
    }

    fn decide(&self, code: &DeviceAuthorizationResponse, approve: bool) {
        let session: OpaqueToken =
            block_on(self.service.login(&ctx(), credentials("alice", PASSWORD)))
                .unwrap()
                .session_token;
        block_on(self.service.verify(&ctx(), Some(&session), &code.user_code)).unwrap();
        block_on(
            self.service
                .decide(&ctx(), Some(&session), &code.user_code, approve),
        )
        .unwrap();
    }

    fn approved(&self, pairs: &[(&str, &str)]) -> DeviceAuthorizationResponse {
        let code = self.issue(pairs);
        self.decide(&code, true);
        code
    }

    fn send(&self, request: TokenRequest) -> Result<TokenResponse, TokenError> {
        exchange(&self.fx, public_id(&self.client), request)
    }

    fn poll(&self, code: &DeviceAuthorizationResponse) -> Result<TokenResponse, TokenError> {
        self.send(poll_request(code.device_code.expose()))
    }

    #[track_caller]
    fn assert_error(&self, request: TokenRequest, expected: &str) {
        assert_eq!(self.send(request).unwrap_err().code(), expected);
    }

    #[track_caller]
    fn assert_poll(&self, code: &DeviceAuthorizationResponse, expected: &str) {
        self.assert_error(poll_request(code.device_code.expose()), expected);
    }

    fn row(&self, code: &DeviceAuthorizationResponse) -> DeviceAuthorizationRecord {
        self.fx.env.store.state().device_authorizations[&code.device_code.hash()].clone()
    }

    fn advance(&self, seconds: i64) {
        self.fx.env.clock.advance(Duration::seconds(seconds));
    }

    /// Introspection by a resource server that owns [`RESOURCE`].
    fn introspect(&self, rs: &Registered, token: &str) -> Introspection {
        let request = IntrospectionRequest::from_pairs([("token".to_owned(), token.to_owned())]);
        block_on(self.fx.token.introspect(&ctx(), rs.basic(), request)).unwrap()
    }

    fn resource_server(&self) -> Registered {
        let mut input = confidential(&[GrantType::ClientCredentials]);
        input.redirect_uris = Vec::new();
        input.introspection.allowed = true;
        input.introspection.resources = vec![ResourceUri::try_new(RESOURCE).unwrap()];
        register(&self.fx, input)
    }
}

// ---- the rows of design 4.3, in order ----

#[test]
fn the_grant_is_unsupported_when_off() {
    for config in [
        config(),
        device_config().with_disabled_grant_types(grants(&[GrantType::DeviceCode])),
    ] {
        let fx = Fixture::with_config(config.with_allow_public_clients(true));
        let auth = ClientAuthentication::None;
        let result = exchange(&fx, auth, poll_request("anything"));
        assert!(matches!(result, Err(TokenError::UnsupportedGrantType)));
    }
}

#[test]
fn a_client_without_device_code_is_unauthorized() {
    let s = setup();
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris = Vec::new();
    let other = register(&s.fx, input);
    let result = exchange(&s.fx, other.basic(), poll_request("anything"));
    assert!(matches!(result, Err(TokenError::UnauthorizedClient)));
}

#[test]
fn device_code_is_required() {
    let s = setup();
    let request = TokenRequest {
        grant_type: Some(URN.to_owned()),
        ..TokenRequest::default()
    };
    s.assert_error(request, "invalid_request");
}

#[test]
fn an_unknown_code_and_another_clients_code_are_invalid_grant() {
    let s = setup();
    s.assert_error(poll_request("not a token"), "invalid_grant");
    s.assert_error(poll_request(&"a".repeat(43)), "invalid_grant");

    let code = s.issue(ONE);
    s.assert_poll(&code, "authorization_pending");
    let before = s.row(&code);
    let other = register_public(&s.fx, device_client());
    for _ in 0..2 {
        let result = exchange(
            &s.fx,
            public_id(&other),
            poll_request(code.device_code.expose()),
        );
        assert!(matches!(result, Err(TokenError::InvalidGrant)));
        s.advance(1);
    }
    assert!(s.row(&code) == before);
    s.decide(&code, true);
    assert!(matches!(
        exchange(
            &s.fx,
            public_id(&other),
            poll_request(code.device_code.expose())
        ),
        Err(TokenError::InvalidGrant)
    ));
    assert_eq!(s.row(&code).status, DeviceAuthorizationStatus::Approved);
}

#[test]
fn a_used_code_is_audited_and_the_issued_tokens_stay_active() {
    let s = setup();
    let rs = s.resource_server();
    let code = s.approved(ONE);
    let response = s.poll(&code).unwrap();
    s.assert_poll(&code, "invalid_grant");
    // Still a replay, not an expiry, after the code's lifetime.
    s.advance(600);
    s.assert_poll(&code, "invalid_grant");

    let replayed: Vec<_> =
        s.fx.env
            .store
            .audit_events()
            .into_iter()
            .filter(|e| e.kind == AuditKind::DeviceAuthorizationReplayed)
            .collect();
    assert_eq!(replayed.len(), 2);
    assert_eq!(replayed[0].outcome, AuditOutcome::Failure);
    assert_eq!(replayed[0].client_id.as_ref(), Some(&s.client));
    assert!(replayed[0].subject.is_some());
    assert!(replayed[0].details.contains_key("grant_id"));
    let state = s.fx.env.store.state();
    assert_eq!(state.grants.len(), 1);
    assert!(
        state
            .grants
            .values()
            .all(|g| g.status == GrantStatus::Active)
    );
    assert!(matches!(
        s.introspect(&rs, response.access_token.expose()),
        Introspection::Active(_)
    ));
}

#[test]
fn an_expired_code_is_expired_token() {
    let s = setup();
    let pending = s.issue(ONE);
    let approved = s.approved(ONE);
    s.advance(600);
    s.assert_poll(&pending, "expired_token");
    s.assert_poll(&approved, "expired_token");
}

#[test]
fn a_denied_code_is_access_denied() {
    let s = setup();
    let code = s.issue(ONE);
    s.decide(&code, false);
    s.assert_poll(&code, "access_denied");
    s.assert_poll(&code, "access_denied");
}

#[test]
fn an_approved_code_issues_tokens_without_an_interval() {
    let s = setup();
    let code = s.issue(ONE);
    s.assert_poll(&code, "authorization_pending");
    s.decide(&code, true);
    let response = s.poll(&code).unwrap();
    assert_eq!(response.token_type, "Bearer");
    assert!(response.refresh_token.is_some());
    assert_eq!(response.scope, scopes("read"));
    assert!(matches!(
        s.row(&code).status,
        DeviceAuthorizationStatus::Redeemed { .. }
    ));
    let issued: Vec<_> =
        s.fx.env
            .store
            .audit_events()
            .into_iter()
            .filter(|e| e.kind == AuditKind::TokenIssued)
            .collect();
    assert_eq!(issued.len(), 1);
    assert_eq!(issued[0].details["grant_type"], URN);
}

#[test]
fn a_user_disabled_after_approval_is_invalid_grant() {
    let s = setup();
    let code = s.approved(ONE);
    let name = Username::try_new("alice".to_owned()).unwrap();
    block_on(s.fx.admin.disable_user(&ctx(), &name)).unwrap();
    s.assert_poll(&code, "invalid_grant");
    assert_eq!(s.row(&code).status, DeviceAuthorizationStatus::Approved);
    assert!(s.fx.env.store.state().grants.is_empty());
}

#[test]
fn polling_too_fast_is_slow_down_and_the_interval_grows() {
    let s = setup();
    let code = s.issue(ONE);
    let start = s.fx.env.store.state().device_authorizations[&code.device_code.hash()].issued_at;
    s.assert_poll(&code, "authorization_pending");
    assert_eq!(s.row(&code).last_polled_at, Some(start));
    // One second of leeway: 4 seconds after the last poll is not too soon.
    s.advance(4);
    s.assert_poll(&code, "authorization_pending");
    s.advance(3);
    s.assert_poll(&code, "slow_down");
    let row = s.row(&code);
    assert_eq!(row.interval_secs, 10);
    assert_eq!(row.last_polled_at, Some(start + Duration::seconds(7)));
    s.advance(8);
    s.assert_poll(&code, "slow_down");
    assert_eq!(s.row(&code).interval_secs, 15);
    s.advance(14);
    s.assert_poll(&code, "authorization_pending");
    assert_eq!(
        s.row(&code).last_polled_at,
        Some(start + Duration::seconds(29))
    );
    // Neither answer is audited.
    let kinds: Vec<_> =
        s.fx.env
            .store
            .audit_events()
            .into_iter()
            .map(|e| e.kind)
            .filter(|k| *k != AuditKind::DeviceAuthorizationIssued)
            .collect();
    assert!(
        !kinds.contains(&AuditKind::TokenRejected) && !kinds.contains(&AuditKind::TokenIssued),
        "{kinds:?}"
    );
}

// ---- 5.4 ----

#[test]
fn a_failed_issue_does_not_use_up_the_code() {
    let s = setup();
    let code = s.approved(ONE);
    let request = with_resources(poll_request(code.device_code.expose()), &[OTHER_RESOURCE]);
    s.assert_error(request, "invalid_target");
    let mut request = poll_request(code.device_code.expose());
    request.authorization_details = Some(r#"[{"type":"payment"}]"#.to_owned());
    s.assert_error(request, "invalid_authorization_details");
    assert_eq!(s.row(&code).status, DeviceAuthorizationStatus::Approved);
    assert!(s.fx.env.store.state().grants.is_empty());
    let response = s
        .send(with_resources(
            poll_request(code.device_code.expose()),
            &[RESOURCE],
        ))
        .unwrap();
    assert_eq!(
        response.audiences,
        [ResourceUri::try_new(RESOURCE).unwrap()]
    );
}

#[test]
fn resource_and_authorization_details_narrow_the_tokens_only() {
    let s = setup();
    let details = r#"[{"type":"payment","actions":["a"]},{"type":"payment","actions":["b"]}]"#;
    let code = s.approved(&[("authorization_details", details)]);
    let mut request = with_resources(poll_request(code.device_code.expose()), &[RESOURCE]);
    request.authorization_details = Some(r#"[{"type":"payment","actions":["a"]}]"#.to_owned());
    let response = s.send(request).unwrap();
    assert_eq!(
        response.audiences,
        [ResourceUri::try_new(RESOURCE).unwrap()]
    );
    assert_eq!(response.authorization_details.iter().count(), 1);
    let state = s.fx.env.store.state();
    let grant = state.grants.values().next().unwrap();
    assert_eq!(grant.resources.len(), 2);
    assert_eq!(grant.authorization_details.iter().count(), 2);
}

#[test]
fn a_location_of_the_authorization_details_is_an_allowed_resource() {
    let s = setup();
    let details = format!(r#"[{{"type":"payment","locations":["{OTHER_RESOURCE}"]}}]"#);
    let code = s.approved(&[("resource", RESOURCE), ("authorization_details", &details)]);
    let request = with_resources(poll_request(code.device_code.expose()), &[OTHER_RESOURCE]);
    let response = s.send(request).unwrap();
    assert_eq!(
        response.audiences,
        [ResourceUri::try_new(OTHER_RESOURCE).unwrap()]
    );
}

#[test]
fn a_certificate_binds_the_tokens() {
    let s = setup_with(device_config().with_client_certificates(true));
    block_on(s.fx.admin.update_client(
        &ctx(),
        &s.client,
        ClientUpdate {
            access_token: AccessTokenUpdate {
                tls_client_certificate_bound: Some(true),
                ..Default::default()
            },
            ..ClientUpdate::default()
        },
    ))
    .unwrap();
    let now = s.fx.env.clock.now();
    let key = SigningKey::generate_es256().unwrap();
    let chain = TestCa::iaca(TestCurve::P256, now).issue_client(
        &key.verifying_key(),
        &ClientCertOptions::new("CN=device-1"),
        now,
    );
    let ders = chain.certificates();
    let cert = ClientCertificate::from_der(ders[0].clone(), ders[1..].to_vec()).unwrap();
    let thumbprint = X5tS256::of_der(cert.leaf_der());
    let code = s.approved(ONE);
    let mut context = ctx();
    context.client_certificate = Some(Arc::new(cert));
    let response = block_on(s.fx.token.exchange(
        &context,
        public_id(&s.client),
        poll_request(code.device_code.expose()),
    ))
    .unwrap();
    assert_eq!(response.token_type, "Bearer");
    let info = block_on(
        s.fx.token
            .verify_access_token(response.access_token.expose()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(info.x5t_s256, Some(thumbprint));
}

#[test]
fn a_dpop_proof_binds_the_tokens_and_is_required_of_a_bound_client() {
    let s = setup();
    let key = DpopKey::new();
    let iat = || s.fx.env.deps.clock.now().unix_timestamp();
    require_dpop(&s.fx, &s.client);
    let code = s.issue(ONE);
    // The common check comes first, even before the user has decided.
    s.assert_poll(&code, "invalid_dpop_proof");
    assert_eq!(s.row(&code).last_polled_at, None);
    s.decide(&code, true);
    let request = with_dpop(
        poll_request(code.device_code.expose()),
        key.proof("j1", iat(), None),
    );
    let response = s.send(request).unwrap();
    assert_eq!(response.token_type, "DPoP");
    let info = block_on(
        s.fx.token
            .verify_access_token(response.access_token.expose()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(info.dpop_jkt.unwrap().as_str(), key.jkt);
}

#[test]
fn refresh_introspection_and_revocation_work_as_for_other_grants() {
    let s = setup();
    let rs = s.resource_server();
    let code = s.approved(ONE);
    let first = s.poll(&code).unwrap();
    let refresh = first.refresh_token.unwrap();
    let second = s.send(refresh_request(refresh.expose(), None)).unwrap();
    let token = second.access_token.expose();
    assert!(matches!(s.introspect(&rs, token), Introspection::Active(_)));
    let revoke = RevocationRequest::from_pairs([("token".to_owned(), token.to_owned())]);
    block_on(s.fx.token.revoke(&ctx(), public_id(&s.client), revoke)).unwrap();
    assert_eq!(s.introspect(&rs, token), Introspection::Inactive);
    let next = second.refresh_token.unwrap();
    s.assert_error(refresh_request(next.expose(), None), "invalid_grant");
}

#[test]
fn a_client_without_refresh_token_gets_none() {
    let s = setup();
    block_on(s.fx.admin.update_client(
        &ctx(),
        &s.client,
        ClientUpdate {
            grant_types: Some(grants(&[GrantType::DeviceCode])),
            redirect_uris: Some(Vec::<RedirectUri>::new()),
            ..ClientUpdate::default()
        },
    ))
    .unwrap();
    let code = s.approved(ONE);
    assert!(s.poll(&code).unwrap().refresh_token.is_none());
}

#[test]
fn the_device_code_is_not_shown_or_audited() {
    let s = setup();
    let code = s.approved(ONE);
    let secret = code.device_code.expose();
    let debug = format!("{:?}", poll_request(secret));
    assert!(!debug.contains(secret));
    assert!(debug.contains("device_code: Some([REDACTED])"));
    s.poll(&code).unwrap();
    s.assert_poll(&code, "invalid_grant");
    for event in s.fx.env.store.audit_events() {
        assert!(!format!("{event:?}").contains(secret));
    }
}

// ---- the authentication context and the ways to sign in ----

#[test]
fn the_built_in_login_reaches_the_grant_and_survives_refresh() {
    let s = setup();
    let signed_in_at = s.fx.env.deps.clock.now();
    let code = s.approved(ONE);
    let pwd = Amr::try_new("pwd".to_owned()).unwrap();
    let expected = AuthenticationContext::try_new(signed_in_at, None, vec![pwd]).unwrap();
    assert_eq!(s.row(&code).authentication.as_ref(), Some(&expected));

    s.advance(30);
    let first = s.poll(&code).unwrap();
    let refresh = first.refresh_token.unwrap();
    s.advance(30);
    s.send(refresh_request(refresh.expose(), None)).unwrap();
    let state = s.fx.env.store.state();
    let grant = state.grants.values().next().unwrap();
    assert_eq!(grant.authentication.as_ref(), Some(&expected));

    let events = s.fx.env.store.audit_events();
    let login = events
        .iter()
        .find(|e| e.kind.as_str() == "login.succeeded")
        .unwrap();
    assert_eq!(login.details["method"], "password");
    assert_eq!(login.client_id, None);
}

#[test]
fn a_denied_code_records_no_authentication() {
    let s = setup();
    let code = s.issue(ONE);
    s.decide(&code, false);
    assert_eq!(s.row(&code).authentication, None);
}

/// Accepts every password and counts how often it is asked.
#[derive(Default)]
struct CountingAuthenticator(AtomicUsize);

impl ResourceOwnerAuthenticator for CountingAuthenticator {
    fn authenticate<'a>(
        &'a self,
        _uow: &'a mut dyn UnitOfWork,
        _credentials: &'a LoginCredentials,
    ) -> BoxFuture<'a, Result<AuthenticationOutcome, StoreError>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        let subject = Subject::try_new("ext-user".to_owned()).unwrap();
        Box::pin(async {
            Ok(AuthenticationOutcome::Authenticated(
                AuthenticatedUser::new(subject),
            ))
        })
    }

    fn is_active<'a>(
        &'a self,
        _uow: &'a mut dyn UnitOfWork,
        _subject: &'a Subject,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async { Ok(true) })
    }
}

#[test]
fn each_login_of_the_device_screens_is_only_for_its_mode() {
    let external = device_config().with_login(LoginMode::External {
        login_url: "https://auth.example.com/signin".to_owned(),
    });
    let mut env = TestEnv::new(external);
    let authenticator = Arc::new(CountingAuthenticator::default());
    env.deps.authenticator = authenticator.clone();
    let fx = Fixture::with_env(env);
    let service = DeviceAuthorizationService::new(fx.authz.clone(), fx.token.clone());
    let result = block_on(service.login(&ctx(), credentials("alice", PASSWORD)));
    assert!(matches!(
        result,
        Err(LoginError::Authorize(AuthorizeError::NonRedirectable(
            NonRedirectableError::RequestNotFound
        )))
    ));
    assert_eq!(authenticator.0.load(Ordering::SeqCst), 0);
    assert!(fx.env.store.state().login_sessions.is_empty());

    let s = setup();
    let user = AuthenticatedUser::new(Subject::try_new("ext-user".to_owned()).unwrap());
    let result = block_on(s.service.complete_login(&ctx(), user));
    assert!(matches!(
        result,
        Err(LoginError::InvalidAuthentication(
            "external login is not enabled"
        ))
    ));
    let events = s.fx.env.store.audit_events();
    assert!(
        events
            .iter()
            .all(|e| !e.kind.as_str().starts_with("login."))
    );
}

#[test]
fn an_external_device_login_keeps_the_reported_auth_time() {
    let mut env = TestEnv::new(device_config().with_login(LoginMode::External {
        login_url: "https://auth.example.com/signin".to_owned(),
    }));
    env.deps.authenticator = Arc::new(CountingAuthenticator::default());
    let fx = Fixture::with_env(env);
    let service = DeviceAuthorizationService::new(fx.authz.clone(), fx.token.clone());
    let user = || AuthenticatedUser::new(Subject::try_new("ext-user".to_owned()).unwrap());

    let result = block_on(service.complete_login(&ctx(), user()));
    assert!(matches!(
        result,
        Err(LoginError::InvalidAuthentication("auth_time is required"))
    ));
    assert!(fx.env.store.state().login_sessions.is_empty());
    let events = fx.env.store.audit_events();
    let failed: Vec<_> = events
        .iter()
        .filter(|e| e.kind.as_str() == "login.failed")
        .collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].details["reason"], "invalid_authentication");

    let an_hour_ago = fx.env.deps.clock.now() - Duration::hours(1);
    let logged =
        block_on(service.complete_login(&ctx(), user().with_auth_time(an_hour_ago))).unwrap();
    let client = register(&fx, confidential(&[GrantType::AuthorizationCode]));
    let request = params(&client.id, &[("max_age", "60")]);
    let started = block_on(fx.authz.start(&ctx(), request, Some(&logged.session_token))).unwrap();
    assert!(matches!(
        started.outcome,
        AuthorizeOutcome::LoginRequired { .. }
    ));
}
