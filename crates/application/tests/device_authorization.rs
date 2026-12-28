//! `DeviceAuthorizationService` (RFC 8628): issuing codes and the user's side of the flow.

mod common;

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use komainu_application::{
    AuditEvent, AuditKind, AuditOutcome, AuthorizationDetailTypeDefinition,
    DeviceAuthorizationConfig, DeviceAuthorizationRequest, DeviceAuthorizationResponse,
    DeviceAuthorizationService, DeviceNetwork, DevicePrompt, DeviceVerificationError,
    RequestContext, SecureRandom, TokenError,
};
use komainu_domain::{
    AuthorizationDetailType, ClientId, ClientUpdate, DeviceAuthorizationStatus, GrantType,
    OpaqueToken, RedirectUri, ResourceUri, Secret, UserCode, Username,
};
use komainu_testkit::{SequenceRandom, TestEnv};
use time::Duration;

const RESOURCE: &str = "https://api.example/a";

/// Gives the queued bytes to one-byte draws (the characters of a `user_code`), and counts
/// up otherwise.
#[derive(Default)]
struct QueuedRandom {
    bytes: Mutex<VecDeque<u8>>,
    /// Used for a one-byte draw when the queue is empty.
    fallback: Option<u8>,
    rest: SequenceRandom,
}

impl SecureRandom for QueuedRandom {
    fn fill_bytes(&self, dest: &mut [u8]) {
        if dest.len() == 1
            && let Some(byte) = self.bytes.lock().unwrap().pop_front().or(self.fallback)
        {
            dest[0] = byte;
            return;
        }
        self.rest.fill_bytes(dest);
    }
}

fn device_config() -> komainu_application::ApplicationConfig {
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

fn setup_env(env: TestEnv) -> Setup {
    let fx = Fixture::with_env(env);
    let mut input = public(&[GrantType::DeviceCode]);
    input.redirect_uris = Vec::new();
    input.skip_consent = true;
    input.access_token.audiences = vec![ResourceUri::try_new(RESOURCE).unwrap()];
    let client = register_public(&fx, input);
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
    create_user(&fx, "bob");
    let service = DeviceAuthorizationService::new(fx.authz.clone(), fx.token.clone());
    Setup {
        fx,
        service,
        client,
    }
}

fn setup() -> Setup {
    setup_env(TestEnv::new(device_config()))
}

fn setup_random(random: QueuedRandom) -> (Setup, Arc<QueuedRandom>) {
    let random = Arc::new(random);
    let mut env = TestEnv::new(device_config());
    env.deps.random = random.clone();
    (setup_env(env), random)
}

fn from_ip(ip: Option<&str>) -> RequestContext {
    let mut ctx = ctx();
    ctx.client_ip = ip.map(|ip| ip.parse::<IpAddr>().unwrap());
    ctx
}

impl Setup {
    fn request(
        &self,
        ctx: &RequestContext,
        pairs: &[(&str, &str)],
    ) -> Result<DeviceAuthorizationResponse, TokenError> {
        let request = DeviceAuthorizationRequest::from_pairs(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
        );
        let auth = komainu_application::ClientAuthentication::PublicId {
            client_id: self.client.as_inner().to_string(),
        };
        block_on(self.service.authorize(ctx, auth, request))
    }

    fn issue(&self) -> DeviceAuthorizationResponse {
        self.request(&ctx(), &[]).unwrap()
    }

    fn sign_in(&self, user: &str) -> OpaqueToken {
        block_on(self.service.login(&ctx(), credentials(user, PASSWORD)))
            .unwrap()
            .session_token
    }

    fn verify(
        &self,
        session: &OpaqueToken,
        code: &str,
    ) -> Result<DevicePrompt, DeviceVerificationError> {
        block_on(self.service.verify(&ctx(), Some(session), code))
    }

    fn decide(
        &self,
        session: &OpaqueToken,
        code: &str,
        approve: bool,
    ) -> Result<(), DeviceVerificationError> {
        block_on(self.service.decide(&ctx(), Some(session), code, approve))
    }

    fn fail_times(&self, session: &OpaqueToken, times: usize) {
        for _ in 0..times {
            assert_invalid(self.verify(session, "nonsense"));
        }
    }

    fn events(&self, kind: AuditKind) -> Vec<AuditEvent> {
        let mut events = self.fx.env.store.audit_events();
        events.retain(|e| e.kind == kind);
        events
    }
}

#[track_caller]
fn assert_invalid<T: std::fmt::Debug>(result: Result<T, DeviceVerificationError>) {
    assert!(
        matches!(result, Err(DeviceVerificationError::InvalidCode)),
        "{result:?}"
    );
}

#[test]
fn authorize_returns_codes_and_stores_only_hashes() {
    let s = setup();
    let response = s.issue();
    assert_eq!(response.device_code.expose().len(), 43);
    assert_eq!(
        UserCode::parse(&response.user_code).unwrap().formatted(),
        response.user_code
    );
    assert_eq!(response.verification_uri, format!("{ISSUER}/device"));
    assert_eq!(response.verification_uri_complete, None);
    assert_eq!((response.expires_in, response.interval), (600, 5));
    assert!(!format!("{response:?}").contains(&response.user_code));
    let state = s.fx.env.store.state();
    assert!(
        state
            .device_authorizations
            .contains_key(&response.device_code.hash())
    );
    let issued = s.events(AuditKind::DeviceAuthorizationIssued);
    assert_eq!(issued.len(), 1);
    assert_eq!(issued[0].outcome, AuditOutcome::Success);
    assert_eq!(issued[0].client_id.as_ref(), Some(&s.client));
    assert_eq!(issued[0].details["scope"], "read");
}

#[test]
fn authorize_returns_the_complete_uri_when_on() {
    let mut config = device_config();
    config.issuer = format!("{ISSUER}/");
    config.device_authorization =
        Some(DeviceAuthorizationConfig::new().with_verification_uri_complete(true));
    let s = setup_env(TestEnv::new(config));
    let response = s.issue();
    assert!(s.service.accepts_prefilled_code());
    assert_eq!(
        response.verification_uri_complete,
        Some(format!("{ISSUER}/device?user_code={}", response.user_code))
    );
}

#[test]
fn authorize_refuses_bad_requests() {
    let s = setup();
    let error = |pairs: &[(&str, &str)]| s.request(&ctx(), pairs).unwrap_err().code();
    assert_eq!(
        error(&[("scope", "read"), ("scope", "read")]),
        "invalid_request"
    );
    assert_eq!(error(&[("scope", "admin")]), "invalid_scope");
    assert_eq!(error(&[("resource", "not a uri")]), "invalid_target");
    assert_eq!(
        error(&[("resource", "https://api.example/other")]),
        "invalid_target"
    );
    assert_eq!(
        error(&[("authorization_details", "[{\"type\":\"other\"}]")]),
        "invalid_authorization_details"
    );

    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris = Vec::new();
    let other = register(&s.fx, input);
    let result = block_on(
        s.service
            .authorize(&ctx(), other.basic(), Default::default()),
    );
    assert!(matches!(result, Err(TokenError::UnauthorizedClient)));
    let result = block_on(s.service.authorize(
        &ctx(),
        komainu_application::ClientAuthentication::None,
        Default::default(),
    ));
    assert!(matches!(result, Err(TokenError::InvalidClient { .. })));
    assert!(s.fx.env.store.state().device_authorizations.is_empty());
}

#[test]
fn off_by_default() {
    let fx = Fixture::new();
    let service = DeviceAuthorizationService::new(fx.authz.clone(), fx.token.clone());
    assert!(!service.is_enabled());
    assert!(!service.accepts_prefilled_code());
    let result = block_on(service.authorize(
        &ctx(),
        komainu_application::ClientAuthentication::None,
        Default::default(),
    ));
    assert!(matches!(result, Err(TokenError::UnsupportedGrantType)));
    assert_invalid(block_on(service.verify(&ctx(), None, "WDJB-MJHT")));
    assert_invalid(block_on(service.decide(&ctx(), None, "WDJB-MJHT", true)));
}

#[test]
fn ttl_and_disabled_grant_types_are_checked() {
    for (secs, ok) in [(59, false), (60, true), (1800, true), (1801, false)] {
        let config = config().with_device_authorization(
            DeviceAuthorizationConfig::new().with_ttl(Duration::seconds(secs)),
        );
        assert_eq!(config.validate().is_ok(), ok, "{secs}");
    }
    let disabled = device_config().with_disabled_grant_types(grants(&[GrantType::DeviceCode]));
    assert!(disabled.active_device_authorization().is_none());
    assert!(!caps_of(&disabled).device_authorization);
    assert!(caps_of(&device_config()).device_authorization);
}

#[test]
fn verify_and_decide_require_a_session() {
    let s = setup();
    let code = s.issue().user_code;
    for result in [
        block_on(s.service.verify(&ctx(), None, &code)).map(|_| ()),
        block_on(s.service.decide(&ctx(), None, &code, true)),
    ] {
        assert!(matches!(
            result,
            Err(DeviceVerificationError::LoginRequired)
        ));
    }
    assert!(!block_on(s.service.is_signed_in(None)).unwrap());
    let alice = s.sign_in("alice");
    assert!(block_on(s.service.is_signed_in(Some(&alice))).unwrap());
    let logins = s.events(AuditKind::LoginSucceeded);
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].client_id, None);
}

#[test]
fn a_skip_consent_client_still_asks_and_stores_no_consent() {
    let s = setup();
    let code = s.issue().user_code;
    let alice = s.sign_in("alice");
    let typed = code.to_lowercase().replace('-', " ");
    let prompt = s.verify(&alice, &typed).unwrap();
    assert_eq!(prompt.client_name, "Example App");
    assert_eq!(prompt.user_code, code);
    assert_eq!(prompt.scopes[0].description, "Read your data");
    assert!(!format!("{prompt:?}").contains(&code));
    // Reloading the confirmation screen is fine for the same user.
    s.verify(&alice, &code).unwrap();
    s.decide(&alice, &code, true).unwrap();
    assert!(s.fx.env.store.state().consents.is_empty());
    assert_invalid(s.decide(&alice, &code, true));
    assert_invalid(s.verify(&alice, &code));

    let approved = s.events(AuditKind::DeviceAuthorizationApproved);
    assert_eq!(approved.len(), 1);
    assert_eq!(approved[0].outcome, AuditOutcome::Success);
    assert!(approved[0].subject.is_some());
    assert_eq!(approved[0].details["scope"], "read");
    assert_eq!(approved[0].details["network"], "unknown");
    assert!(!approved[0].details.contains_key("requested_ip"));
}

#[test]
fn a_denial_is_audited_as_a_failure() {
    let s = setup();
    let details = "[{\"type\":\"payment\",\"locations\":[\"https://api.example/a\"]}]";
    let code = s
        .request(
            &from_ip(Some("203.0.113.5")),
            &[("resource", ""), ("authorization_details", details)],
        )
        .unwrap()
        .user_code;
    let alice = s.sign_in("alice");
    let prompt = s.verify(&alice, &code).unwrap();
    assert_eq!(prompt.resources, [RESOURCE]);
    assert_eq!(prompt.authorization_details[0].detail_type, "payment");
    s.fx.env.clock.advance(Duration::seconds(150));
    assert_eq!(s.verify(&alice, &code).unwrap().requested_minutes_ago, 2);
    s.decide(&alice, &code, false).unwrap();

    let denied = s.events(AuditKind::DeviceAuthorizationDenied);
    assert_eq!(denied[0].outcome, AuditOutcome::Failure);
    assert_eq!(denied[0].details["requested_ip"], "203.0.113.5");
    assert_eq!(denied[0].details["authorization_details_types"], "payment");
}

#[test]
fn another_user_cannot_use_a_claimed_code() {
    let s = setup();
    let code = s.issue().user_code;
    let (alice, bob) = (s.sign_in("alice"), s.sign_in("bob"));
    // Not entered yet, so it cannot be decided.
    assert_invalid(s.decide(&alice, &code, true));
    s.verify(&alice, &code).unwrap();
    assert_invalid(s.verify(&bob, &code));
    assert_invalid(s.decide(&bob, &code, true));
    let failed = s.events(AuditKind::UserCodeFailed);
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].client_id.as_ref(), Some(&s.client));
    s.decide(&alice, &code, true).unwrap();
}

#[test]
fn an_expired_code_is_not_accepted() {
    let s = setup();
    let code = s.issue().user_code;
    let alice = s.sign_in("alice");
    s.fx.env.clock.advance(Duration::seconds(600));
    assert_invalid(s.verify(&alice, &code));
}

#[test]
fn a_disabled_client_cannot_be_decided() {
    let s = setup();
    let code = s.issue().user_code;
    let alice = s.sign_in("alice");
    s.verify(&alice, &code).unwrap();
    block_on(s.fx.admin.disable_client(&ctx(), &s.client)).unwrap();
    assert_invalid(s.decide(&alice, &code, true));
    assert_invalid(s.verify(&alice, &code));
}

#[test]
fn a_client_that_lost_device_code_cannot_be_used() {
    let s = setup();
    let response = s.issue();
    let alice = s.sign_in("alice");
    s.verify(&alice, &response.user_code).unwrap();
    block_on(s.fx.admin.update_client(
        &ctx(),
        &s.client,
        ClientUpdate {
            grant_types: Some(grants(&[GrantType::AuthorizationCode])),
            redirect_uris: Some(vec![RedirectUri::try_new(REDIRECT.to_owned()).unwrap()]),
            ..ClientUpdate::default()
        },
    ))
    .unwrap();
    assert_invalid(s.decide(&alice, &response.user_code, true));
    assert_undecided(&s, &response);
    assert_invalid(s.verify(&alice, &response.user_code));
}

#[test]
fn a_code_that_expired_after_verify_cannot_be_decided() {
    let s = setup();
    let response = s.issue();
    let alice = s.sign_in("alice");
    s.verify(&alice, &response.user_code).unwrap();
    s.fx.env.clock.advance(Duration::seconds(600));
    assert_invalid(s.decide(&alice, &response.user_code, true));
    assert_undecided(&s, &response);
}

/// A refused decision leaves the status and the audit log as they were.
#[track_caller]
fn assert_undecided(s: &Setup, response: &DeviceAuthorizationResponse) {
    let row = &s.fx.env.store.state().device_authorizations[&response.device_code.hash()];
    assert_eq!(row.status, DeviceAuthorizationStatus::Pending);
    assert!(s.events(AuditKind::DeviceAuthorizationApproved).is_empty());
}

#[test]
fn a_disabled_user_is_signed_out() {
    let s = setup();
    let alice = s.sign_in("alice");
    let name = Username::try_new("alice".to_owned()).unwrap();
    block_on(s.fx.admin.disable_user(&ctx(), &name)).unwrap();
    assert!(matches!(
        s.verify(&alice, "nonsense"),
        Err(DeviceVerificationError::LoginRequired)
    ));
}

#[test]
fn the_fifth_failure_blocks_the_user_for_the_window() {
    let s = setup();
    let code = s.issue().user_code;
    let (alice, bob) = (s.sign_in("alice"), s.sign_in("bob"));
    s.fail_times(&alice, 4);
    s.verify(&alice, &code).unwrap();
    // Success does not reset the count.
    s.fail_times(&alice, 1);

    let fresh = s.issue();
    s.fx.env.clock.advance(Duration::seconds(60));
    match s.verify(&alice, &fresh.user_code) {
        Err(DeviceVerificationError::TooManyAttempts { retry_after }) => {
            assert_eq!(retry_after, Duration::minutes(14));
        }
        other => panic!("{other:?}"),
    }
    let row = &s.fx.env.store.state().device_authorizations[&fresh.device_code.hash()];
    assert_eq!(row.subject, None);
    // Another user is not affected.
    assert_invalid(s.verify(&bob, "nonsense"));

    let failed = s.events(AuditKind::UserCodeFailed);
    assert_eq!(failed.len(), 6);
    assert_eq!(failed[4].details["failures"], "5");
    assert_eq!(failed[4].details["locked"], "true");
    assert_eq!(failed[3].details["locked"], "false");
    assert_eq!(failed[0].client_id, None);

    s.fx.env.clock.advance(Duration::minutes(14));
    let fresh = s.issue();
    s.verify(&alice, &fresh.user_code).unwrap();
}

#[test]
fn blank_input_is_a_failure() {
    let s = setup();
    let alice = s.sign_in("alice");
    assert_invalid(s.verify(&alice, "   "));
    assert_eq!(s.events(AuditKind::UserCodeFailed).len(), 1);
}

#[test]
fn network_compares_addresses() {
    use DeviceNetwork::{Different, Same, Unknown};
    let s = setup();
    let alice = s.sign_in("alice");
    for (requested, current, expected) in [
        (Some("203.0.113.5"), Some("203.0.113.5"), Same),
        (Some("203.0.113.5"), Some("::ffff:203.0.113.5"), Same),
        (Some("203.0.113.5"), Some("203.0.113.6"), Different),
        (Some("2001:db8:1:2::1"), Some("2001:db8:1:2:ffff::9"), Same),
        (Some("2001:db8:1:2::1"), Some("2001:db8:1:3::1"), Different),
        (Some("203.0.113.5"), Some("2001:db8::1"), Different),
        (None, Some("203.0.113.5"), Unknown),
        (Some("203.0.113.5"), None, Unknown),
    ] {
        let code = s.request(&from_ip(requested), &[]).unwrap().user_code;
        let prompt = block_on(s.service.verify(&from_ip(current), Some(&alice), &code)).unwrap();
        assert_eq!(prompt.network, expected, "{requested:?} {current:?}");
    }
}

#[test]
fn csrf_token_depends_on_the_session() {
    let s = setup();
    let (alice, bob) = (s.sign_in("alice"), s.sign_in("bob"));
    let token = s.service.csrf_token(&alice);
    assert_eq!(token.len(), 43);
    assert_eq!(token, s.service.csrf_token(&alice));
    assert_ne!(token, s.service.csrf_token(&bob));
    assert_ne!(token, alice.expose());
    let fixed = OpaqueToken::try_new(Secret::new("a".repeat(43))).unwrap();
    // base64url(SHA-256("komainu:device-csrf:" + token))
    assert_eq!(s.service.csrf_token(&fixed), CSRF_OF_A);
}

const CSRF_OF_A: &str = "sgRiiNGcKBxsn1eg3LcuxP7FbJHXKmyd3ogc0yTGhrw";

#[test]
fn user_code_skips_biased_bytes_and_uses_the_whole_alphabet() {
    let (s, random) = setup_random(QueuedRandom::default());
    let mut seen = String::new();
    // 240 and above would bias the choice (256 is not a multiple of 20).
    for bytes in [
        [240, 255, 0, 1, 2, 3, 4, 5, 6, 7].as_slice(),
        &[8, 9, 10, 11, 12, 13, 14, 15],
        &[236, 237, 238, 239, 0, 0, 0, 0],
    ] {
        random.bytes.lock().unwrap().extend(bytes);
        seen.push_str(&s.issue().user_code.replace('-', ""));
    }
    assert_eq!(&seen[..8], "BCDFGHJK");
    for c in UserCode::ALPHABET {
        assert!(seen.contains(char::from(*c)), "{seen}");
    }
}

#[test]
fn a_taken_user_code_is_drawn_again() {
    let (s, random) = setup_random(QueuedRandom::default());
    random.bytes.lock().unwrap().extend([0; 8]);
    let first = s.issue();
    random.bytes.lock().unwrap().extend([0; 8]);
    random.bytes.lock().unwrap().extend([1; 8]);
    let second = s.issue();
    assert_eq!(first.user_code, "BBBB-BBBB");
    assert_eq!(second.user_code, "CCCC-CCCC");
    assert_eq!(s.events(AuditKind::DeviceAuthorizationIssued).len(), 2);
}

#[test]
fn five_collisions_are_a_server_error() {
    let (s, random) = setup_random(QueuedRandom {
        fallback: Some(0),
        ..QueuedRandom::default()
    });
    s.issue();
    assert!(matches!(s.request(&ctx(), &[]), Err(TokenError::Server(_))));
    // Four collisions and then a free code still succeed.
    let mut bytes = random.bytes.lock().unwrap();
    bytes.extend([0; 32]);
    bytes.extend([1; 8]);
    drop(bytes);
    assert_eq!(s.issue().user_code, "CCCC-CCCC");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn audit_never_records_a_code() {
    let s = setup();
    let response = s.issue();
    let alice = s.sign_in("alice");
    s.fail_times(&alice, 1);
    s.verify(&alice, &response.user_code).unwrap();
    s.decide(&alice, &response.user_code, true).unwrap();
    let denied = s.issue();
    s.verify(&alice, &denied.user_code).unwrap();
    s.decide(&alice, &denied.user_code, false).unwrap();
    assert_eq!(s.events(AuditKind::DeviceAuthorizationDenied).len(), 1);
    let audit = format!("{:?}", s.fx.env.store.audit_events());
    let mut secrets = vec!["nonsense".to_owned()];
    for response in [&response, &denied] {
        let user_code = UserCode::parse(&response.user_code).unwrap();
        secrets.extend([
            response.user_code.clone(),
            response.user_code.replace('-', ""),
            response.device_code.expose().to_owned(),
        ]);
        for hash in [user_code.hash(), response.device_code.hash()] {
            secrets.extend([
                hex(hash.as_bytes()),
                // What `Debug` of `TokenHash` shows.
                hex(&hash.as_bytes()[..4]),
                URL_SAFE_NO_PAD.encode(hash.as_bytes()),
            ]);
        }
    }
    for secret in secrets {
        assert!(!audit.contains(&secret), "{secret}");
    }
}

#[test]
fn private_key_jwt_accepts_the_device_authorization_endpoint_as_aud() {
    let fx = Fixture::with_env(TestEnv::new(device_config()));
    let key = key_with_kid("k1");
    let mut input = private_key_jwt(jwks_keys(&[&key]));
    input.grant_types = [GrantType::DeviceCode].into();
    input.redirect_uris = Vec::new();
    let client = block_on(fx.admin.register_client(&ctx(), input))
        .unwrap()
        .client
        .id;
    let service = DeviceAuthorizationService::new(fx.authz.clone(), fx.token.clone());
    for (jti, path, ok) in [
        ("j1", "device_authorization", true),
        ("j2", "revoke", false),
    ] {
        let id = client.as_inner();
        let aud = format!("{ISSUER}/{path}");
        let assertion = assertion_with(&fx, &key, id, id, jti, &aud, 60);
        let result = block_on(service.authorize(
            &ctx(),
            assertion_auth(Some(&client), assertion),
            DeviceAuthorizationRequest::default(),
        ));
        assert_eq!(result.is_ok(), ok, "{aud}: {result:?}");
    }
}
