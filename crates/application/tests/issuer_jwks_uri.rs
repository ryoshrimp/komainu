//! A trusted issuer with a `jwks_uri`: the jwt-bearer grant and software statements
//! (docs/design/changes/external-jwks).

mod common;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::*;
use komainu_application::*;
use komainu_domain::{
    ClientId, ClientKeys, ClientUpdate, ExternalSubject, GrantType, IssuerId, JwksDocument,
    JwksUri, OpaqueToken, Secret, TrustedIssuerUpdate, Username,
};
use komainu_jose::SigningKey;
use komainu_jose::jws::{self, SignOptions};
use komainu_testkit::{StaticJwksFetcher, TestEnv};
use serde_json::{Value, json};
use time::Duration;

const IDP: &str = "https://idp.example.com";
const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const BASE: &str = "https://as.example.com/register";

fn idp_uri() -> JwksUri {
    JwksUri::try_new(format!("{IDP}/jwks")).unwrap()
}

fn issuer_id() -> IssuerId {
    IssuerId::try_new(IDP.to_owned()).unwrap()
}

// ---- counting the open units of work ----

struct CountingStore {
    inner: Arc<dyn UnitOfWorkFactory>,
    open: Arc<AtomicUsize>,
}

/// One open unit of work, counted until dropped.
struct Open(Arc<AtomicUsize>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl UnitOfWorkFactory for CountingStore {
    fn begin(&self) -> BoxFuture<'_, Result<Box<dyn UnitOfWork>, StoreError>> {
        Box::pin(async move {
            let inner = self.inner.begin().await?;
            self.open.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(CountingUow {
                inner,
                open: Open(Arc::clone(&self.open)),
            }) as Box<dyn UnitOfWork>)
        })
    }

    fn ping(&self) -> BoxFuture<'_, Result<(), StoreError>> {
        self.inner.ping()
    }
}

struct CountingUow {
    inner: Box<dyn UnitOfWork>,
    open: Open,
}

macro_rules! delegate {
    ($($name:ident: $repository:ident),* $(,)?) => {
        impl UnitOfWork for CountingUow {
            $(fn $name(&mut self) -> &mut dyn $repository {
                self.inner.$name()
            })*
            fn commit(self: Box<Self>) -> BoxFuture<'static, Result<(), StoreError>> {
                let Self { inner, open } = *self;
                drop(open);
                inner.commit()
            }
        }
    };
}

delegate!(
    clients: ClientRepository,
    initial_access_tokens: InitialAccessTokenRepository,
    users: UserRepository,
    login_sessions: LoginSessionRepository,
    authorization_requests: AuthorizationRequestRepository,
    deferred_authorization_errors: DeferredAuthorizationErrorRepository,
    pushed_authorization_requests: PushedAuthorizationRequestRepository,
    authorization_codes: AuthorizationCodeRepository,
    pre_authorized_codes: PreAuthorizedCodeRepository,
    consents: ConsentRepository,
    grants: GrantRepository,
    access_tokens: AccessTokenRepository,
    refresh_tokens: RefreshTokenRepository,
    audit_log: AuditLogRepository,
    trusted_issuers: TrustedIssuerRepository,
    subject_mappings: SubjectMappingRepository,
    user_claims: UserClaimsRepository,
    used_assertions: UsedAssertionRepository,
    signing_keys: SigningKeyRepository,
    credential_signing_keys: CredentialSigningKeyRepository,
    resource_servers: ResourceServerRepository,
    purge: PurgeRepository,
    device_authorizations: DeviceAuthorizationRepository,
    user_code_attempts: UserCodeAttemptRepository,
);

// ---- the fetcher ----

type Hook = Box<dyn FnOnce() + Send>;

/// Answers from a [`StaticJwksFetcher`]. Records how many units of work were open at each fetch,
/// and runs a hook during the next one (a concurrent change).
struct ProbeFetcher {
    responses: StaticJwksFetcher,
    open: Arc<AtomicUsize>,
    open_at_fetch: Mutex<Vec<usize>>,
    during: Mutex<Option<Hook>>,
}

impl JwksFetcher for ProbeFetcher {
    fn fetch<'a>(&'a self, uri: &'a JwksUri) -> BoxFuture<'a, Result<String, JwksFetchError>> {
        self.open_at_fetch
            .lock()
            .unwrap()
            .push(self.open.load(Ordering::SeqCst));
        let hook = self.during.lock().unwrap().take();
        if let Some(hook) = hook {
            hook();
        }
        self.responses.fetch(uri)
    }
}

// ---- setup ----

struct Env {
    fx: Fixture,
    probe: Arc<ProbeFetcher>,
    registration: RegistrationService,
    /// The issuer's key, published at [`idp_uri`].
    key: SigningKey,
}

impl Env {
    fn calls(&self) -> usize {
        self.probe.responses.calls(&idp_uri())
    }

    fn serve(&self, response: Result<String, JwksFetchError>) {
        self.probe.responses.set(&idp_uri(), response);
    }

    fn during_fetch(&self, hook: impl FnOnce() + Send + 'static) {
        *self.probe.during.lock().unwrap() = Some(Box::new(hook));
    }

    /// An admin service and the clock, for a hook.
    fn concurrent(&self) -> (AdminService, komainu_testkit::FixedClock) {
        (
            AdminService::new(self.fx.env.deps.clone()),
            self.fx.env.clock.clone(),
        )
    }
}

/// An environment that trusts `IDP` (with a `jwks_uri`) for software statements.
fn env_with(mode: RegistrationMode) -> Env {
    let config = config()
        .with_client_certificates(true)
        .with_registration(RegistrationPolicy::new(mode));
    let mut env = TestEnv::new(config);
    let open = Arc::new(AtomicUsize::new(0));
    env.deps.store = Arc::new(CountingStore {
        inner: env.deps.store.clone(),
        open: Arc::clone(&open),
    });
    let probe = Arc::new(ProbeFetcher {
        responses: StaticJwksFetcher::new(),
        open,
        open_at_fetch: Mutex::new(Vec::new()),
        during: Mutex::new(None),
    });
    let env = env.with_jwks_fetcher(probe.clone());
    let fx = Fixture::with_env(env);
    let registration = RegistrationService::new(fx.env.deps.clone());
    let env = Env {
        fx,
        probe,
        registration,
        key: key_with_kid("idp-1"),
    };
    env.serve(Ok(jwks_json(&[&env.key])));
    block_on(env.fx.admin.register_issuer(
        &ctx(),
        RegisterIssuer {
            id: issuer_id(),
            keys: ClientKeys::JwksUri(idp_uri()),
            allowed_clients: BTreeSet::new(),
            software_statements_allowed: true,
        },
    ))
    .unwrap();
    env
}

/// [`env_with`] plus a jwt-bearer client that the issuer allows, and the user `alice` as `u-1`.
fn bearer_env() -> (Env, Registered) {
    let env = env_with(RegistrationMode::Open);
    let client = register(
        &env.fx,
        RegisterClient {
            redirect_uris: vec![],
            ..confidential(&[GrantType::JwtBearer, GrantType::ClientCredentials])
        },
    );
    allow(&env, &client.id);
    create_user(&env.fx, "alice");
    block_on(env.fx.admin.map_subject(
        &ctx(),
        &issuer_id(),
        ExternalSubject::try_new("u-1".to_owned()).unwrap(),
        &Username::try_new("alice".to_owned()).unwrap(),
    ))
    .unwrap();
    (env, client)
}

fn update_issuer(admin: &AdminService, update: TrustedIssuerUpdate) {
    block_on(admin.update_issuer(&ctx(), &issuer_id(), update)).unwrap();
}

fn allow(env: &Env, client: &ClientId) {
    update_issuer(
        &env.fx.admin,
        TrustedIssuerUpdate {
            allowed_clients: Some([client.clone()].into()),
            ..Default::default()
        },
    );
}

fn other_keys() -> TrustedIssuerUpdate {
    TrustedIssuerUpdate {
        keys: Some(ClientKeys::JwksUri(
            JwksUri::try_new(format!("{IDP}/other")).unwrap(),
        )),
        ..Default::default()
    }
}

/// A confidential client without redirect URIs, for `client_credentials` only.
fn machine_client() -> RegisterClient {
    RegisterClient {
        redirect_uris: vec![],
        ..confidential(&[GrantType::ClientCredentials])
    }
}

// ---- jwt-bearer ----

fn request(assertion: String) -> TokenRequest {
    TokenRequest {
        assertion: Some(assertion),
        ..grant_request(GRANT, None)
    }
}

fn signed(env: &Env, key: &SigningKey, jti: &str) -> TokenRequest {
    request(assertion_with(&env.fx, key, IDP, "u-1", jti, ISSUER, 60))
}

fn assertion_reasons(env: &Env) -> Vec<String> {
    env.fx
        .env
        .store
        .audit_events()
        .into_iter()
        .filter(|e| e.kind == AuditKind::AssertionRejected)
        .map(|e| e.details["reason"].clone())
        .collect()
}

/// Exchanges and expects `invalid_grant` audited with `reason`.
fn refused(env: &Env, client: &Registered, request: TokenRequest, reason: &str) {
    let err = exchange(&env.fx, client.basic(), request).unwrap_err();
    assert!(matches!(err, TokenError::InvalidGrant), "{reason}: {err:?}");
    assert_eq!(assertion_reasons(env).last().unwrap(), reason);
}

#[test]
fn an_assertion_is_verified_with_fetched_and_then_cached_keys() {
    let (env, client) = bearer_env();
    exchange(&env.fx, client.basic(), signed(&env, &env.key, "1")).unwrap();
    exchange(&env.fx, client.basic(), signed(&env, &env.key, "2")).unwrap();
    assert_eq!(env.calls(), 1);
    assert!(assertion_reasons(&env).is_empty());
    // The jti is still recorded.
    refused(&env, &client, signed(&env, &env.key, "2"), "replay");
}

#[test]
fn an_unknown_kid_refetches_once_a_minute() {
    let (env, client) = bearer_env();
    exchange(&env.fx, client.basic(), signed(&env, &env.key, "1")).unwrap();
    let new = key_with_kid("idp-2");
    env.serve(Ok(jwks_json(&[&new])));
    // Too soon to fetch again.
    refused(&env, &client, signed(&env, &new, "2"), "key_not_found");
    assert_eq!(env.calls(), 1);
    env.fx.env.clock.advance(Duration::seconds(60));
    exchange(&env.fx, client.basic(), signed(&env, &new, "3")).unwrap();
    assert_eq!(env.calls(), 2);
    // Still unknown after the refetch.
    env.fx.env.clock.advance(Duration::seconds(60));
    let unknown = key_with_kid("idp-3");
    refused(&env, &client, signed(&env, &unknown, "4"), "key_not_found");
    assert_eq!(env.calls(), 3);
}

#[test]
fn a_failed_fetch_is_key_fetch_failed() {
    let (env, client) = bearer_env();
    env.serve(Err(JwksFetchError::Timeout));
    refused(
        &env,
        &client,
        signed(&env, &env.key, "1"),
        "key_fetch_failed",
    );
    // Too soon to fetch again, and there are no keys.
    refused(
        &env,
        &client,
        signed(&env, &env.key, "2"),
        "key_fetch_failed",
    );
    assert_eq!(env.calls(), 1);
}

#[test]
fn a_body_without_usable_keys_is_invalid_jwks() {
    let (env, client) = bearer_env();
    for (jti, body) in [("1", "not json"), ("2", r#"{"keys":[]}"#)] {
        env.serve(Ok(body.to_owned()));
        refused(&env, &client, signed(&env, &env.key, jti), "invalid_jwks");
        env.fx.env.clock.advance(Duration::seconds(60));
    }
}

#[test]
fn too_many_candidate_keys_are_refused() {
    let (env, client) = bearer_env();
    let keys: Vec<SigningKey> = (0..11)
        .map(|_| SigningKey::generate_es256().unwrap())
        .collect();
    env.serve(Ok(jwks_json(&keys.iter().collect::<Vec<_>>())));
    refused(&env, &client, signed(&env, &keys[0], "1"), "too_many_keys");
    assert_eq!(env.calls(), 1);
}

#[test]
fn keys_changed_during_the_fetch_are_issuer_changed() {
    let (env, client) = bearer_env();
    let (admin, _) = env.concurrent();
    env.during_fetch(move || update_issuer(&admin, other_keys()));
    refused(&env, &client, signed(&env, &env.key, "1"), "issuer_changed");
}

#[test]
fn an_issuer_switched_to_an_inline_jwks_during_the_fetch_is_verified_with_it() {
    for in_new_set in [true, false] {
        let (env, client) = bearer_env();
        let new = key_with_kid("idp-2");
        let document = JwksDocument::try_new(jwks_json(&[&new])).unwrap();
        let (admin, _) = env.concurrent();
        env.during_fetch(move || {
            let update = TrustedIssuerUpdate {
                keys: Some(ClientKeys::Jwks(document)),
                ..Default::default()
            };
            update_issuer(&admin, update);
        });
        // `env.key` is what the `jwks_uri` served.
        let key = if in_new_set { &new } else { &env.key };
        let assertion = signed(&env, key, "1");
        if in_new_set {
            exchange(&env.fx, client.basic(), assertion).unwrap();
            assert!(assertion_reasons(&env).is_empty());
        } else {
            refused(&env, &client, assertion, "key_not_found");
        }
        assert_eq!(env.calls(), 1);
    }
}

#[test]
fn an_issuer_is_checked_again_after_the_fetch() {
    for (disable, reason) in [(true, "issuer_disabled"), (false, "client_not_allowed")] {
        let (env, client) = bearer_env();
        let (admin, _) = env.concurrent();
        env.during_fetch(move || {
            if disable {
                block_on(admin.disable_issuer(&ctx(), &issuer_id())).unwrap();
            } else {
                let update = TrustedIssuerUpdate {
                    allowed_clients: Some(BTreeSet::new()),
                    ..Default::default()
                };
                update_issuer(&admin, update);
            }
        });
        refused(&env, &client, signed(&env, &env.key, "1"), reason);
        assert_eq!(env.calls(), 1);
    }
}

#[test]
fn a_client_changed_during_the_fetch_is_invalid_client() {
    for (basic, disable) in [(true, false), (false, true)] {
        let (env, client) = bearer_env();
        let auth = if basic {
            client.basic()
        } else {
            // The same client registered for `client_secret_post`.
            let posted = register(
                &env.fx,
                RegisterClient {
                    auth_method: komainu_domain::TokenEndpointAuthMethod::ClientSecretPost,
                    redirect_uris: vec![],
                    ..confidential(&[GrantType::JwtBearer])
                },
            );
            allow(&env, &posted.id);
            posted.post()
        };
        let id = match &auth {
            ClientAuthentication::Basic { client_id, .. }
            | ClientAuthentication::Post { client_id, .. } => {
                ClientId::try_new(client_id.clone()).unwrap()
            }
            _ => unreachable!(),
        };
        let (admin, clock) = env.concurrent();
        env.during_fetch(move || {
            clock.advance(Duration::seconds(1));
            if disable {
                block_on(admin.disable_client(&ctx(), &id)).unwrap();
            } else {
                let update = ClientUpdate {
                    skip_consent: Some(true),
                    ..Default::default()
                };
                block_on(admin.update_client(&ctx(), &id, update)).unwrap();
            }
        });
        let err = exchange(&env.fx, auth, signed(&env, &env.key, "1")).unwrap_err();
        assert!(
            matches!(err, TokenError::InvalidClient { basic_attempted } if basic_attempted == basic),
            "{err:?}"
        );
        assert_eq!(failure_reasons(&env.fx), ["client_changed"]);
        assert!(assertion_reasons(&env).is_empty());
    }
}

#[test]
fn a_request_that_fails_an_earlier_check_does_not_fetch() {
    let (env, client) = bearer_env();
    let jwt = |jti: &str| signed(&env, &env.key, jti);
    let registered = |input: RegisterClient| {
        let registered = register(&env.fx, input);
        allow(&env, &registered.id);
        registered
    };
    let bearer = || RegisterClient {
        redirect_uris: vec![],
        ..confidential(&[GrantType::JwtBearer])
    };

    // Client authentication.
    let wrong = ClientAuthentication::Basic {
        client_id: client.id.as_inner().to_string(),
        secret: Secret::new("x".repeat(43)),
    };
    let err = exchange(&env.fx, wrong, jwt("1")).unwrap_err();
    assert!(matches!(err, TokenError::InvalidClient { .. }));
    // A DPoP proof is required.
    let dpop_bound = registered(bearer());
    require_dpop(&env.fx, &dpop_bound.id);
    let err = exchange(&env.fx, dpop_bound.basic(), jwt("2")).unwrap_err();
    assert!(matches!(err, TokenError::InvalidDpopProof));
    // A certificate is required (binding).
    let mut input = bearer();
    input.access_token.tls_client_certificate_bound = true;
    let cert_bound = registered(input);
    let err = exchange(&env.fx, cert_bound.basic(), jwt("3")).unwrap_err();
    assert!(matches!(err, TokenError::InvalidRequest));
    // supports_grant.
    let other = registered(machine_client());
    let err = exchange(&env.fx, other.basic(), jwt("4")).unwrap_err();
    assert!(matches!(err, TokenError::UnauthorizedClient));
    // The issuer: unknown, not allowing the client, disabled.
    allow(&env, &other.id);
    refused(&env, &client, jwt("5"), "client_not_allowed");
    allow(&env, &client.id);
    let unknown = assertion_with(
        &env.fx,
        &env.key,
        "https://other.example.com",
        "u-1",
        "6",
        ISSUER,
        60,
    );
    refused(&env, &client, request(unknown), "unknown_issuer");
    block_on(env.fx.admin.disable_issuer(&ctx(), &issuer_id())).unwrap();
    refused(&env, &client, jwt("7"), "issuer_disabled");

    assert_eq!(env.calls(), 0);
}

// ---- software statements ----

fn statement(key: &SigningKey) -> String {
    let claims = json!({ "iss": IDP, "software_id": "app-1" });
    jws::sign(claims.to_string().as_bytes(), key, &SignOptions::new()).unwrap()
}

fn members(value: Value) -> RegistrationRequest {
    RegistrationRequest {
        members: value.as_object().cloned().unwrap(),
    }
}

fn metadata(statement: &str) -> Value {
    json!({ "redirect_uris": [REDIRECT], "software_statement": statement })
}

fn register_with(
    env: &Env,
    initial: Option<&OpaqueToken>,
    statement: &str,
) -> Result<ClientInformation, RegistrationError> {
    block_on(
        env.registration
            .register(&ctx(), members(metadata(statement)), initial, BASE),
    )
}

/// PUT /register/{client_id} of the client in `info`, with `statement`.
fn update_with(
    env: &Env,
    info: &ClientInformation,
    statement: &str,
) -> Result<ClientInformation, RegistrationError> {
    let text = |name: &str| info.body[name].as_str().unwrap().to_owned();
    let mut value = metadata(statement);
    value["client_id"] = json!(text("client_id"));
    let token = OpaqueToken::try_new(Secret::new(text("registration_access_token"))).unwrap();
    block_on(
        env.registration
            .update(&ctx(), &text("client_id"), &token, members(value), BASE),
    )
}

/// A registered client without a software statement, so no fetch happened yet.
fn plain_client(env: &Env) -> ClientInformation {
    let value = json!({ "redirect_uris": [REDIRECT] });
    block_on(
        env.registration
            .register(&ctx(), members(value), None, BASE),
    )
    .unwrap()
}

fn rejection_reasons(env: &Env) -> Vec<String> {
    env.fx
        .env
        .store
        .audit_events()
        .into_iter()
        .filter(|e| e.kind == AuditKind::RegistrationRejected)
        .map(|e| e.details["reason"].clone())
        .collect()
}

fn assert_refused(
    env: &Env,
    result: Result<ClientInformation, RegistrationError>,
    code: RegistrationErrorCode,
    reason: &str,
) {
    match result {
        Err(RegistrationError::Invalid { code: got, .. }) => assert_eq!(got, code, "{reason}"),
        other => panic!("{reason}: {other:?}"),
    }
    assert_eq!(rejection_reasons(env).last().unwrap(), reason);
}

#[test]
fn a_software_statement_registers_and_updates_with_fetched_keys() {
    let env = env_with(RegistrationMode::Open);
    let info = register_with(&env, None, &statement(&env.key)).unwrap();
    update_with(&env, &info, &statement(&env.key)).unwrap();
    assert_eq!(env.calls(), 1);

    // An update fetches too, and refetches for a rotated key.
    let new = key_with_kid("idp-2");
    env.serve(Ok(jwks_json(&[&new])));
    env.fx.env.clock.advance(Duration::seconds(60));
    let info = plain_client(&env);
    update_with(&env, &info, &statement(&new)).unwrap();
    assert_eq!(env.calls(), 2);
    assert!(rejection_reasons(&env).is_empty());
}

#[test]
fn unavailable_keys_refuse_the_software_statement() {
    for response in [
        Err(JwksFetchError::Timeout),
        Ok("not json".to_owned()),
        Ok(r#"{"keys":[]}"#.to_owned()),
    ] {
        let env = env_with(RegistrationMode::Open);
        let info = plain_client(&env);
        env.serve(response);
        let refused = [
            register_with(&env, None, &statement(&env.key)),
            // Too soon to fetch again, and there are no keys.
            update_with(&env, &info, &statement(&env.key)),
        ];
        for result in refused {
            assert_refused(
                &env,
                result,
                RegistrationErrorCode::InvalidSoftwareStatement,
                "software_statement_key_fetch_failed",
            );
        }
        assert_eq!(env.calls(), 1);
    }
}

#[test]
fn a_bad_signature_or_changed_keys_are_an_invalid_software_statement() {
    let env = env_with(RegistrationMode::Open);
    let info = plain_client(&env);
    let forged = statement(&key_with_kid("idp-1"));
    for result in [
        register_with(&env, None, &forged),
        update_with(&env, &info, &forged),
    ] {
        assert_refused(
            &env,
            result,
            RegistrationErrorCode::InvalidSoftwareStatement,
            "software_statement_invalid",
        );
    }

    let env = env_with(RegistrationMode::Open);
    let (admin, _) = env.concurrent();
    env.during_fetch(move || update_issuer(&admin, other_keys()));
    assert_refused(
        &env,
        register_with(&env, None, &statement(&env.key)),
        RegistrationErrorCode::InvalidSoftwareStatement,
        "software_statement_invalid",
    );
}

#[test]
fn an_issuer_disabled_during_the_fetch_is_unapproved() {
    let env = env_with(RegistrationMode::Open);
    let (admin, _) = env.concurrent();
    env.during_fetch(move || {
        block_on(admin.disable_issuer(&ctx(), &issuer_id())).unwrap();
    });
    assert_refused(
        &env,
        register_with(&env, None, &statement(&env.key)),
        RegistrationErrorCode::UnapprovedSoftwareStatement,
        "software_statement_unapproved",
    );
}

fn initial_token(env: &Env, max_uses: u32) -> OpaqueToken {
    block_on(env.fx.admin.issue_initial_access_token(
        &ctx(),
        IssueInitialAccessToken {
            label: "ci".to_owned(),
            expires_at: None,
            max_uses: Some(max_uses),
        },
    ))
    .unwrap()
    .token
}

#[test]
fn an_initial_access_token_is_used_once_around_the_fetch() {
    let env = env_with(RegistrationMode::InitialAccessToken);
    let token = initial_token(&env, 2);
    register_with(&env, Some(&token), &statement(&env.key)).unwrap();
    assert_eq!(env.calls(), 1);
    let state = env.fx.env.store.state();
    let uses: Vec<u32> = state
        .initial_access_tokens
        .values()
        .map(|t| t.uses)
        .collect();
    assert_eq!(uses, [1]);
}

#[test]
fn a_token_revoked_during_the_fetch_is_refused() {
    let env = env_with(RegistrationMode::InitialAccessToken);
    let token = initial_token(&env, 2);
    let id = *env
        .fx
        .env
        .store
        .state()
        .initial_access_tokens
        .keys()
        .next()
        .unwrap();
    let (admin, _) = env.concurrent();
    env.during_fetch(move || {
        block_on(admin.revoke_initial_access_token(&ctx(), id)).unwrap();
    });
    let result = register_with(&env, Some(&token), &statement(&env.key));
    assert!(matches!(result, Err(RegistrationError::InvalidToken)));
    assert_eq!(rejection_reasons(&env), ["revoked"]);

    // The same for the registration access token of an update.
    let env = env_with(RegistrationMode::Open);
    let info = plain_client(&env);
    let id = ClientId::try_new(info.body["client_id"].as_str().unwrap().to_owned()).unwrap();
    let (admin, _) = env.concurrent();
    env.during_fetch(move || {
        block_on(admin.disable_client(&ctx(), &id)).unwrap();
    });
    let result = update_with(&env, &info, &statement(&env.key));
    assert!(matches!(result, Err(RegistrationError::InvalidToken)));
}

#[test]
fn a_registration_that_fails_an_earlier_check_does_not_fetch() {
    let env = env_with(RegistrationMode::InitialAccessToken);
    let unknown = OpaqueToken::try_new(Secret::new("b".repeat(43))).unwrap();
    for initial in [None, Some(&unknown)] {
        let result = register_with(&env, initial, &statement(&env.key));
        assert!(matches!(result, Err(RegistrationError::InvalidToken)));
    }
    // The issuer may no longer issue software statements.
    let client = register(&env.fx, machine_client());
    update_issuer(
        &env.fx.admin,
        TrustedIssuerUpdate {
            allowed_clients: Some([client.id].into()),
            software_statements_allowed: Some(false),
            ..Default::default()
        },
    );
    let token = initial_token(&env, 1);
    assert_refused(
        &env,
        register_with(&env, Some(&token), &statement(&env.key)),
        RegistrationErrorCode::UnapprovedSoftwareStatement,
        "software_statement_unapproved",
    );
    assert_eq!(env.calls(), 0);
}

// ---- N-1 ----

#[test]
fn no_unit_of_work_is_open_while_the_keys_are_fetched() {
    let open = |env: &Env| env.probe.open_at_fetch.lock().unwrap().clone();

    let (env, client) = bearer_env();
    // The wrapper counts.
    let uow = block_on(env.fx.env.deps.store.begin()).unwrap();
    assert_eq!(env.probe.open.load(Ordering::SeqCst), 1);
    drop(uow);
    exchange(&env.fx, client.basic(), signed(&env, &env.key, "1")).unwrap();
    assert_eq!(open(&env), [0]);

    let env = env_with(RegistrationMode::Open);
    register_with(&env, None, &statement(&env.key)).unwrap();
    assert_eq!(open(&env), [0]);

    let env = env_with(RegistrationMode::Open);
    let info = plain_client(&env);
    update_with(&env, &info, &statement(&env.key)).unwrap();
    assert_eq!(open(&env), [0]);
    assert_eq!(env.probe.open.load(Ordering::SeqCst), 0);
}
