//! Shared helpers for the integration tests.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use komainu_application::{
    AdminService, ApplicationConfig, AuthorizationService, AuthorizeOutcome, AuthorizeParams,
    ClientAuthentication, LoginCredentials, MaintenanceService, RegisterClient, RequestContext,
    ScopeDefinition, TokenRequest, TokenResponse, TokenService,
};
use komainu_domain::{
    AccessTokenFormat, AccessTokenSettings, AccessTokenUpdate, AuthorizationRequestId,
    AuthorizationSettings, Client, ClientId, ClientName, ClientType, DynamicRegistration,
    GrantType, IntrospectionSettings, NewClient, NewPassword, OpaqueToken, RedirectUri,
    RegistrationMetadata, ScopeSet, ScopeToken, Secret, SigningAlgorithm, TokenEndpointAuthMethod,
    Username,
};
use komainu_testkit::TestEnv;

pub const REDIRECT: &str = "https://app.example/cb";
pub const CODE_VERIFIER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// The S256 challenge of [`CODE_VERIFIER`] (RFC 7636 §4.2).
pub const CODE_CHALLENGE: &str = "ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA";
pub const PASSWORD: &str = "correct horse";

/// Polls a future that never suspends (the in-memory adapters are synchronous).
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut future = pin!(future);
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("in-memory adapters must never suspend"),
    }
}

pub fn assert_send<T: Send>(_: &T) {}

pub fn ctx() -> RequestContext {
    RequestContext {
        request_id: "req-1".to_owned(),
        client_ip: None,
        client_certificate: None,
    }
}

pub fn config() -> ApplicationConfig {
    let scope = |name: &str, description: &str| ScopeDefinition {
        name: ScopeToken::try_new(name.to_owned()).unwrap(),
        description: description.to_owned(),
    };
    ApplicationConfig::new(ISSUER).with_scopes(vec![
        scope("read", "Read your data"),
        scope("write", "Write your data"),
    ])
}

pub struct Fixture {
    pub env: TestEnv,
    pub admin: AdminService,
    pub authz: AuthorizationService,
    pub token: TokenService,
    pub maintenance: MaintenanceService,
}

impl Fixture {
    pub fn new() -> Self {
        Self::with_config(config())
    }

    pub fn with_config(config: ApplicationConfig) -> Self {
        Self::with_env(TestEnv::new(config))
    }

    pub fn with_env(env: TestEnv) -> Self {
        let deps = env.deps.clone();
        Self {
            admin: AdminService::new(deps.clone()),
            authz: AuthorizationService::new(deps.clone()),
            token: TokenService::new(deps.clone()),
            maintenance: MaintenanceService::new(deps),
            env,
        }
    }
}

pub fn scopes(s: &str) -> ScopeSet {
    ScopeSet::parse(s).unwrap()
}

pub fn grants(list: &[GrantType]) -> BTreeSet<GrantType> {
    list.iter().cloned().collect()
}

/// Registration input of a confidential client using `client_secret_basic`.
pub fn confidential(grant_types: &[GrantType]) -> RegisterClient {
    RegisterClient {
        client_id: None,
        authorization_details_types: Vec::new(),
        name: ClientName::try_new("Example App".to_owned()).unwrap(),
        client_type: ClientType::Confidential,
        auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
        redirect_uris: vec![RedirectUri::try_new(REDIRECT.to_owned()).unwrap()],
        grant_types: grants(grant_types),
        allowed_scopes: scopes("read write"),
        default_scopes: scopes("read"),
        skip_consent: false,
        keys: None,
        allowed_origins: Vec::new(),
        frame_ancestors: Vec::new(),
        tls_client_auth_subject: None,
        security_profile: None,
        access_token: AccessTokenSettings {
            tls_client_certificate_bound: false,
            format: AccessTokenFormat::Opaque,
            audiences: Vec::new(),
            signing_alg: SigningAlgorithm::Rs256,
            dpop_bound: false,
        },
        introspection: IntrospectionSettings {
            allowed: false,
            signed_response_alg: SigningAlgorithm::Rs256,
            encryption: None,
            resources: Vec::new(),
        },
        authorization: AuthorizationSettings {
            require_pushed_requests: false,
            require_signed_request_object: false,
            response_modes: None,
            signed_response_alg: SigningAlgorithm::Es256,
        },
    }
}

/// Registration input of a public client (no secret, `none` authentication).
pub fn public(grant_types: &[GrantType]) -> RegisterClient {
    RegisterClient {
        client_id: None,
        authorization_details_types: Vec::new(),
        client_type: ClientType::Public,
        auth_method: TokenEndpointAuthMethod::None,
        ..confidential(grant_types)
    }
}

pub struct Registered {
    pub id: ClientId,
    pub secret: OpaqueToken,
}

impl Registered {
    pub fn basic(&self) -> ClientAuthentication {
        ClientAuthentication::Basic {
            client_id: self.id.as_inner().to_string(),
            secret: Secret::new(self.secret.expose().to_string()),
        }
    }

    pub fn post(&self) -> ClientAuthentication {
        ClientAuthentication::Post {
            client_id: self.id.as_inner().to_string(),
            secret: Secret::new(self.secret.expose().to_string()),
        }
    }
}

pub fn register(fx: &Fixture, input: RegisterClient) -> Registered {
    let registered = block_on(fx.admin.register_client(&ctx(), input)).unwrap();
    Registered {
        id: registered.client.id,
        secret: registered.secret.expect("confidential client has a secret"),
    }
}

/// Stores a dynamically registered client (RFC 7591) with the one redirect URI: confidential
/// for an `https` URI, public otherwise (loopback and private-use URIs are for native apps).
pub fn insert_dynamic_client(fx: &Fixture, id: &str, redirect_uri: &str) -> ClientId {
    insert_dynamic(fx, id, &[redirect_uri], redirect_uri.starts_with("https:"))
}

/// A dynamically registered public client with these redirect URIs.
pub fn insert_dynamic_public_client(fx: &Fixture, id: &str, redirect_uris: &[&str]) -> ClientId {
    insert_dynamic(fx, id, redirect_uris, false)
}

fn insert_dynamic(
    fx: &Fixture,
    id: &str,
    redirect_uris: &[&str],
    confidential_client: bool,
) -> ClientId {
    let hash = |seed: &str| {
        OpaqueToken::try_new(Secret::new(format!("{seed:0<43}")))
            .unwrap()
            .hash()
    };
    let template = if confidential_client {
        confidential(&ALL_GRANTS)
    } else {
        public(&[GrantType::AuthorizationCode])
    };
    let secret = (template.client_type == ClientType::Confidential).then(|| hash("secret"));
    let id = ClientId::try_new(id.to_owned()).unwrap();
    let client = Client::register_dynamic(
        NewClient {
            id: id.clone(),
            name: ClientName::try_new("Dynamic App".to_owned()).unwrap(),
            client_type: template.client_type,
            auth_method: template.auth_method,
            redirect_uris: redirect_uris
                .iter()
                .map(|u| RedirectUri::try_new((*u).to_owned()).unwrap())
                .collect(),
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
                signed_response_alg: SigningAlgorithm::Es256,
            },
        },
        secret,
        DynamicRegistration {
            metadata: RegistrationMetadata::default(),
            registration_token_hash: hash(id.as_inner()),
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

pub fn register_public(fx: &Fixture, input: RegisterClient) -> ClientId {
    block_on(fx.admin.register_client(&ctx(), input))
        .unwrap()
        .client
        .id
}

pub fn create_user(fx: &Fixture, name: &str) {
    block_on(fx.admin.create_user(
        &ctx(),
        Username::try_new(name.to_owned()).unwrap(),
        NewPassword::try_new(Secret::new(PASSWORD.to_owned())).unwrap(),
    ))
    .unwrap();
}

pub fn credentials(name: &str, password: &str) -> LoginCredentials {
    LoginCredentials {
        username: name.to_owned(),
        password: Secret::new(password.to_owned()),
    }
}

/// A new challenge (a reused one is rejected, RFC 9700 §2.1.1); its verifier is remembered.
fn fresh_challenge() -> String {
    let (verifier, challenge) = komainu_testkit::pkce::fresh_pair();
    VERIFIERS.with_borrow_mut(|m| m.insert(challenge.clone(), verifier));
    challenge
}

thread_local! {
    // Per test thread: the in-memory random source repeats codes across fixtures.
    static VERIFIERS: std::cell::RefCell<std::collections::HashMap<String, String>> =
        Default::default();
}

pub fn params(client_id: &ClientId, extra: &[(&str, &str)]) -> AuthorizeParams {
    let mut pairs = vec![
        ("response_type".to_owned(), "code".to_owned()),
        ("client_id".to_owned(), client_id.as_inner().to_string()),
        ("redirect_uri".to_owned(), REDIRECT.to_owned()),
        ("state".to_owned(), "xyz".to_owned()),
        ("code_challenge_method".to_owned(), "S256".to_owned()),
    ];
    // A caller that overrides the challenge brings its own; no pair is made for it.
    if !extra.iter().any(|(k, _)| *k == "code_challenge") {
        pairs.push(("code_challenge".to_owned(), fresh_challenge()));
    }
    for (k, v) in extra {
        pairs.retain(|(name, _)| name != k);
        pairs.push(((*k).to_owned(), (*v).to_owned()));
    }
    AuthorizeParams::from_pairs(pairs)
}

pub fn query_param(location: &str, name: &str) -> Option<String> {
    let query = location.split_once('?')?.1;
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_owned())
}

pub fn request_id(outcome: &AuthorizeOutcome) -> AuthorizationRequestId {
    match outcome {
        AuthorizeOutcome::LoginRequired { request_id }
        | AuthorizeOutcome::ConsentRequired { request_id, .. } => *request_id,
        AuthorizeOutcome::ErrorRedirectConfirmation { request_id, .. } => *request_id,
        AuthorizeOutcome::Redirect { .. } => panic!("expected a screen, got a redirect"),
    }
}

/// The `Location` of a redirect outcome.
pub fn location_of(outcome: AuthorizeOutcome) -> String {
    match outcome {
        AuthorizeOutcome::Redirect { location } => location,
        other => panic!("expected a redirect, got {other:?}"),
    }
}

/// Runs the whole flow (start, login, resume, decide) and returns the authorization code.
pub fn obtain_code(fx: &Fixture, client: &ClientId, user: &str, extra: &[(&str, &str)]) -> String {
    obtain_code_with(fx, user, params(client, extra))
}

/// Like `obtain_code`, with the authorization parameters given as they are (so `resources` can
/// be set).
pub fn obtain_code_with(fx: &Fixture, user: &str, params: AuthorizeParams) -> String {
    let challenge = params.code_challenge.clone();
    let started = block_on(fx.authz.start(&ctx(), params, None)).unwrap();
    let rid = request_id(&started.outcome);
    let csrf = started.csrf_token.unwrap();
    let logged_in = block_on(
        fx.authz
            .login(&ctx(), rid, &csrf, credentials(user, PASSWORD)),
    )
    .unwrap();
    let outcome = block_on(fx.authz.resume(&ctx(), rid, Some(&logged_in.session_token))).unwrap();
    let location = match outcome {
        AuthorizeOutcome::ConsentRequired { .. } => location_of(
            block_on(
                fx.authz
                    .decide(&ctx(), rid, &csrf, Some(&logged_in.session_token), true),
            )
            .unwrap(),
        ),
        AuthorizeOutcome::Redirect { location } => location,
        AuthorizeOutcome::LoginRequired { .. } => panic!("still not logged in"),
        AuthorizeOutcome::ErrorRedirectConfirmation { .. } => panic!("unexpected confirmation"),
    };
    let code = query_param(&location, "code").expect("location carries a code");
    VERIFIERS.with_borrow_mut(|map| {
        let verifier = challenge.and_then(|c| {
            (c == CODE_CHALLENGE)
                .then(|| CODE_VERIFIER.to_owned())
                .or_else(|| map.get(&c).cloned())
        });
        if let Some(verifier) = verifier {
            map.insert(code.clone(), verifier);
        }
    });
    code
}

/// The verifier that matches the challenge `code` was issued for. Panics for a code not issued by
/// `obtain_code*` with a known challenge, so a mix-up cannot weaken a test silently.
pub fn verifier_of(code: &str) -> String {
    VERIFIERS
        .with_borrow(|m| m.get(code).cloned())
        .unwrap_or_else(|| panic!("no code_verifier is known for code {code}"))
}

/// Every verifier handed out in this test.
pub fn known_verifiers() -> Vec<String> {
    VERIFIERS.with_borrow(|m| m.values().cloned().collect())
}

pub fn code_request(code: &str) -> TokenRequest {
    code_request_with(code, verifier_of(code))
}

/// A request for a code that was never issued, so any verifier does.
pub fn unissued_code_request(code: &str) -> TokenRequest {
    code_request_with(code, CODE_VERIFIER.to_owned())
}

fn code_request_with(code: &str, verifier: String) -> TokenRequest {
    TokenRequest {
        grant_type: Some("authorization_code".to_owned()),
        code: Some(code.to_owned()),
        redirect_uri: Some(REDIRECT.to_owned()),
        code_verifier: Some(verifier),
        ..TokenRequest::default()
    }
}

pub fn refresh_request(refresh_token: &str, scope: Option<&str>) -> TokenRequest {
    TokenRequest {
        grant_type: Some("refresh_token".to_owned()),
        refresh_token: Some(refresh_token.to_owned()),
        scope: scope.map(str::to_owned),
        ..TokenRequest::default()
    }
}

pub fn grant_request(grant_type: &str, scope: Option<&str>) -> TokenRequest {
    TokenRequest {
        grant_type: Some(grant_type.to_owned()),
        scope: scope.map(str::to_owned),
        ..TokenRequest::default()
    }
}

/// `request` with the given `resource` values (RFC 8707), in this order.
pub fn with_resources(mut request: TokenRequest, resources: &[&str]) -> TokenRequest {
    request.resources = resources.iter().map(|r| (*r).to_owned()).collect();
    request
}

pub fn exchange(
    fx: &Fixture,
    auth: ClientAuthentication,
    request: TokenRequest,
) -> Result<TokenResponse, komainu_application::TokenError> {
    block_on(fx.token.exchange(&ctx(), auth, request))
}

/// The three grant types.
pub const ALL_GRANTS: [GrantType; 3] = [
    GrantType::AuthorizationCode,
    GrantType::ClientCredentials,
    GrantType::RefreshToken,
];

// ---- private_key_jwt ----

pub const ISSUER: &str = "https://as.example.com";

use std::sync::Arc;

use komainu_application::Clock;
use komainu_domain::{ClientKeys, JwksDocument, JwksUri};
use komainu_jose::jwt::{self, Audience, Claims, NoCustomClaims, RegisteredClaims};
use komainu_jose::{JwkSet, Kid, SigningKey};
use komainu_testkit::StaticJwksFetcher;
use time::Duration;

/// A fixture with `issuer` set and a [`StaticJwksFetcher`].
pub fn assertion_fixture() -> (Fixture, StaticJwksFetcher) {
    assertion_fixture_with_issuer(ISSUER)
}

/// [`assertion_fixture`] with another `issuer` value.
pub fn assertion_fixture_with_issuer(issuer: &str) -> (Fixture, StaticJwksFetcher) {
    let fetcher = StaticJwksFetcher::new();
    let mut config = config();
    config.issuer = issuer.to_owned();
    let env = TestEnv::new(config).with_jwks_fetcher(Arc::new(fetcher.clone()));
    let deps = env.deps.clone();
    let fx = Fixture {
        admin: AdminService::new(deps.clone()),
        authz: AuthorizationService::new(deps.clone()),
        token: TokenService::new(deps.clone()),
        maintenance: MaintenanceService::new(deps),
        env,
    };
    (fx, fetcher)
}

pub fn key_with_kid(kid: &str) -> SigningKey {
    SigningKey::generate_es256()
        .unwrap()
        .with_kid(Kid::try_new(kid.to_owned()).unwrap())
}

pub fn jwks_json(keys: &[&SigningKey]) -> String {
    JwkSet::new(keys.iter().map(|k| k.verifying_key()).collect())
        .unwrap()
        .to_json()
}

pub fn jwks_keys(keys: &[&SigningKey]) -> ClientKeys {
    ClientKeys::Jwks(JwksDocument::try_new(jwks_json(keys)).unwrap())
}

pub fn jwks_uri() -> JwksUri {
    JwksUri::try_new("https://client.example.com/jwks".to_owned()).unwrap()
}

pub fn private_key_jwt(keys: ClientKeys) -> RegisterClient {
    RegisterClient {
        client_id: None,
        authorization_details_types: Vec::new(),
        auth_method: TokenEndpointAuthMethod::PrivateKeyJwt,
        keys: Some(keys),
        ..confidential(&ALL_GRANTS)
    }
}

pub fn register_private_key_jwt(fx: &Fixture, keys: ClientKeys) -> ClientId {
    block_on(fx.admin.register_client(&ctx(), private_key_jwt(keys)))
        .unwrap()
        .client
        .id
}

/// Registers a FAPI 2.0 client (`security_profile = "fapi2"`) that authenticates with `key`.
pub fn register_fapi2(fx: &Fixture, key: &SigningKey) -> ClientId {
    register_fapi2_with(fx, &[key])
}

/// Like [`register_fapi2`], with every key of `keys` registered.
pub fn register_fapi2_with(fx: &Fixture, keys: &[&SigningKey]) -> ClientId {
    block_on(fx.admin.register_client(&ctx(), fapi2_input(keys)))
        .unwrap()
        .client
        .id
}

/// The registration of a FAPI 2.0 `private_key_jwt` client with every key of `keys`.
pub fn fapi2_input(keys: &[&SigningKey]) -> RegisterClient {
    let mut v = private_key_jwt(jwks_keys(keys));
    v.access_token.dpop_bound = true;
    v.access_token.signing_alg = SigningAlgorithm::Es256;
    v.introspection.signed_response_alg = SigningAlgorithm::Es256;
    v.authorization.require_pushed_requests = true;
    v.authorization.require_signed_request_object = false;
    v.authorization.response_modes = None;
    v.authorization.signed_response_alg = SigningAlgorithm::Es256;
    v.tls_client_auth_subject = None;
    v.security_profile = Some(komainu_domain::SecurityProfile::Fapi2);
    v
}

/// A client assertion for `client` that expires `lifetime` from now.
pub fn assertion(fx: &Fixture, key: &SigningKey, client: &ClientId, jti: &str) -> String {
    assertion_with(
        fx,
        key,
        client.as_inner(),
        client.as_inner(),
        jti,
        ISSUER,
        60,
    )
}

pub fn assertion_with(
    fx: &Fixture,
    key: &SigningKey,
    iss: &str,
    sub: &str,
    jti: &str,
    aud: &str,
    lifetime_secs: i64,
) -> String {
    let now = fx.env.clock.now();
    jwt::encode(
        &Claims {
            registered: RegisteredClaims {
                iss: Some(iss.to_owned()),
                sub: Some(sub.to_owned()),
                aud: Some(Audience::One(aud.to_owned())),
                exp: Some(now + Duration::seconds(lifetime_secs)),
                nbf: None,
                iat: None,
                jti: Some(jti.to_owned()),
            },
            custom: NoCustomClaims,
        },
        key,
        &komainu_jose::jws::SignOptions::new(),
    )
    .unwrap()
}

pub fn assertion_auth(client_id: Option<&ClientId>, assertion: String) -> ClientAuthentication {
    ClientAuthentication::Assertion {
        client_id: client_id.map(|id| id.as_inner().to_owned()),
        assertion: Secret::new(assertion),
    }
}

/// `details["reason"]` of every `client_authentication.failed` event.
pub fn failure_reasons(fx: &Fixture) -> Vec<String> {
    fx.env
        .store
        .audit_events()
        .into_iter()
        .filter(|e| e.kind == komainu_application::AuditKind::ClientAuthenticationFailed)
        .map(|e| e.details.get("reason").cloned().unwrap_or_default())
        .collect()
}

// ---- JWT access tokens of dynamic and metadata document clients ----

/// An env whose signing keys (ES256 and RS256) are already created.
pub fn rotated_signing_env(config: ApplicationConfig) -> TestEnv {
    signing_env(config, &[SigningAlgorithm::Es256, SigningAlgorithm::Rs256])
}

/// An env with signing enabled for `algorithms`, whose keys are already created.
pub fn signing_env(config: ApplicationConfig, algorithms: &[SigningAlgorithm]) -> TestEnv {
    let signing = komainu_application::SigningConfig::new(
        algorithms.to_vec(),
        komainu_domain::SigningPolicy::default(),
    )
    .unwrap();
    let env = TestEnv::new(config).with_signing(signing);
    let service = env.deps.signing_keys.clone().unwrap();
    block_on(service.rotate_due(&ctx())).unwrap();
    env
}

/// `ServerCapabilities::new` with the default `authorization_details` policy of `config`.
pub fn caps_of(config: &ApplicationConfig) -> komainu_application::ServerCapabilities {
    komainu_application::ServerCapabilities::new(
        config,
        &komainu_application::ConfiguredAuthorizationDetailsPolicy::new(
            config.authorization_details_types.clone(),
        ),
    )
}

/// The dependencies of `fx` (same store and signing keys) with `config`.
pub fn reconfigured(fx: &Fixture, config: ApplicationConfig) -> komainu_application::Dependencies {
    let mut deps = fx.env.deps.clone();
    deps.config = std::sync::Arc::new(config);
    deps
}

/// The decoded JSON object of the `index`th part (0: header, 1: payload) of a compact JWS.
pub fn jws_part(token: &str, index: usize) -> serde_json::Map<String, serde_json::Value> {
    use base64::Engine;
    let raw = token.split('.').nth(index).expect("a JWS has three parts");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw)
        .expect("base64url");
    match serde_json::from_slice(&bytes).unwrap() {
        serde_json::Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

// ---- DPoP (RFC 9449) ----

/// A DPoP proof key. The jose crate has no public way to sign a proof, so the tests sign with
/// p256 directly.
pub struct DpopKey {
    key: p256::ecdsa::SigningKey,
    pub jwk: serde_json::Value,
    pub jkt: String,
}

impl DpopKey {
    pub fn new() -> Self {
        use p256::pkcs8::DecodePrivateKey;
        let jose_key = SigningKey::generate_es256().unwrap();
        let pem = jose_key.to_pkcs8_pem().unwrap();
        let key = p256::ecdsa::SigningKey::from_pkcs8_pem(pem.expose_secret_ref()).unwrap();
        Self {
            key,
            jwk: serde_json::from_str(&jose_key.verifying_key().to_jwk()).unwrap(),
            jkt: jose_key.verifying_key().jwk_thumbprint().to_string(),
        }
    }

    /// A proof for `POST {ISSUER}/token` made at `iat`.
    pub fn proof(&self, jti: &str, iat: i64, nonce: Option<&str>) -> String {
        self.proof_for("POST", &format!("{ISSUER}/token"), jti, iat, nonce)
    }

    pub fn proof_for(
        &self,
        htm: &str,
        htu: &str,
        jti: &str,
        iat: i64,
        nonce: Option<&str>,
    ) -> String {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        use p256::ecdsa::signature::Signer;
        let header = serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk});
        let mut claims = serde_json::json!({"jti": jti, "htm": htm, "htu": htu, "iat": iat});
        if let Some(nonce) = nonce {
            claims["nonce"] = nonce.into();
        }
        let input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let sig: p256::ecdsa::Signature = self.key.sign(input.as_bytes());
        format!("{input}.{}", B64.encode(sig.to_bytes()))
    }
}

/// A new RS256 key (2048 bits).
pub fn rsa_key() -> SigningKey {
    SigningKey::generate_rsa(komainu_jose::RsaKeySize::Bits2048).unwrap()
}

/// A DPoP proof signed with the RS256 `key` (its public key embedded as `jwk`).
pub fn rs256_dpop_proof(key: &SigningKey, htm: &str, htu: &str, jti: &str, iat: i64) -> String {
    let claims = serde_json::json!({"jti": jti, "htm": htm, "htu": htu, "iat": iat});
    komainu_jose::jws::sign(
        claims.to_string().as_bytes(),
        key,
        &komainu_jose::jws::SignOptions::new()
            .typ("dpop+jwt")
            .embed_jwk(),
    )
    .unwrap()
}

/// The request with a proof attached.
pub fn with_dpop(mut request: TokenRequest, proof: String) -> TokenRequest {
    request.dpop_proof = Some(proof);
    request
}

/// Makes `client` require DPoP-bound tokens.
pub fn require_dpop(fx: &Fixture, client: &ClientId) {
    block_on(fx.admin.update_client(
        &ctx(),
        client,
        komainu_domain::ClientUpdate {
            access_token: AccessTokenUpdate {
                dpop_bound: Some(true),
                ..Default::default()
            },
            ..Default::default()
        },
    ))
    .unwrap();
}

// ---- encrypting resource servers (access token encryption, T6) ----

/// The resource server that encrypts in the per-grant tests.
pub const ENCRYPTING_RS: &str = "https://rs.example";

/// A fresh ECDH-ES key and a JWKS document with its public key.
pub fn ecdh_rs_keys() -> (komainu_jose::jwe::DecryptionKey, komainu_domain::ClientKeys) {
    let key = komainu_jose::jwe::DecryptionKey::generate_p256(
        komainu_jose::jwe::KeyManagementAlgorithm::EcdhEs,
    )
    .unwrap();
    let set = serde_json::json!({ "keys": [key.public_jwk()] });
    let keys = komainu_domain::ClientKeys::Jwks(
        komainu_domain::JwksDocument::try_new(set.to_string()).unwrap(),
    );
    (key, keys)
}

/// A JWKS URI the (404 by default) fetcher cannot serve: every encryption for it fails.
pub fn unreachable_rs_keys() -> komainu_domain::ClientKeys {
    komainu_domain::ClientKeys::JwksUri(
        komainu_domain::JwksUri::try_new("https://rs.example/jwks".to_owned()).unwrap(),
    )
}

/// Registers [`ENCRYPTING_RS`] with ECDH-ES and A128GCM.
pub fn register_encrypting_rs(fx: &Fixture, keys: komainu_domain::ClientKeys) {
    block_on(fx.admin.register_resource_server(
        &ctx(),
        komainu_application::RegisterResourceServer {
            uri: ENCRYPTING_RS.to_owned(),
            keys,
            alg: komainu_domain::JweAlgorithm::EcdhEs,
            enc: komainu_domain::JweEncryption::A128Gcm,
        },
    ))
    .unwrap();
}

/// Checks that `token` is a JWE (five parts) that `key` opens into a JWS (three parts).
pub fn assert_encrypted_for(token: &str, key: &komainu_jose::jwe::DecryptionKey) {
    assert_eq!(token.matches('.').count(), 4, "not a JWE");
    let opened = komainu_jose::jwe::decrypt(
        token,
        key,
        &[komainu_jose::jwe::ContentEncryptionAlgorithm::A128Gcm],
    )
    .unwrap();
    assert_eq!(opened.header.cty.as_deref(), Some("JWT"));
    assert_eq!(opened.plaintext.iter().filter(|b| **b == b'.').count(), 2);
}

/// Checks the failure of an encryption: one `token.encryption_failed` audit, no `token.issued`,
/// and no stored access token. `grant_type` is the one the request named.
pub fn assert_encryption_refused(fx: &Fixture, grant_type: &str) {
    use komainu_application::AuditKind;
    let events = fx.env.store.audit_events();
    let failed: Vec<_> = events
        .iter()
        .filter(|e| e.kind == AuditKind::TokenEncryptionFailed)
        .collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(
        failed[0].details.get("grant_type").map(String::as_str),
        Some(grant_type)
    );
    assert!(events.iter().all(|e| e.kind != AuditKind::TokenIssued));
    assert!(fx.env.store.state().access_tokens.is_empty());
}

/// A public client (authentication method `none`; refresh tokens have no sender constraint and
/// are rotated) with a user `alice`, and an authorization code for `scope`.
/// Returns the fixture, the client id and the code.
pub fn public_client_flow(mut cfg: ApplicationConfig, scope: &str) -> (Fixture, String, String) {
    cfg.allow_public_clients = true;
    let fx = Fixture::with_config(cfg);
    let id = register_public(
        &fx,
        public(&[GrantType::AuthorizationCode, GrantType::RefreshToken]),
    );
    create_user(&fx, "alice");
    let code = obtain_code(&fx, &id, "alice", &[("scope", scope)]);
    (fx, id.as_inner().to_string(), code)
}

/// A JWK Set of one ES256 key whose `x5c` holds a self-signed certificate of that key.
pub fn jwks_with_x5c() -> String {
    use base64::Engine;
    use komainu_jose::x509::test_util::{ClientCertOptions, self_signed_client};
    let key = key_with_kid("k1");
    let cert = self_signed_client(
        &key,
        &ClientCertOptions::new("CN=client-1"),
        time::OffsetDateTime::now_utc(),
    );
    let mut set: serde_json::Value = serde_json::from_str(&jwks_json(&[&key])).unwrap();
    set["keys"][0]["x5c"] =
        serde_json::json!([base64::engine::general_purpose::STANDARD.encode(cert)]);
    set.to_string()
}

/// A configuration that can use both mutual TLS methods.
pub fn mtls_config() -> ApplicationConfig {
    use komainu_jose::x509::test_util::{TestCa, TestCurve};
    let ca = TestCa::iaca(TestCurve::P256, time::OffsetDateTime::now_utc());
    config()
        .with_client_certificates(true)
        .with_tls_client_auth_trust_anchors(Some(ca.trust_anchors()))
}
