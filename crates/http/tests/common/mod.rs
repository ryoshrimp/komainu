//! Shared helpers for the HTTP integration tests.
#![allow(dead_code)]

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use komainu_application::{
    AdminService, ApplicationConfig, AuthorizationService, RegisterClient, RequestContext,
    ScopeDefinition, TokenService,
};
use komainu_domain::{
    AccessTokenFormat, AccessTokenSettings, AuthorizationSettings, ClientId, ClientName,
    ClientType, GrantType, IntrospectionSettings, NewPassword, OpaqueToken, RedirectUri, ScopeSet,
    ScopeToken, Secret, SigningAlgorithm, TokenEndpointAuthMethod, Username,
};
use komainu_http::{AppState, HttpConfig};
use komainu_testkit::TestEnv;
use tower::ServiceExt;

pub const REDIRECT: &str = "https://app.example/cb";
pub const PASSWORD: &str = "correct horse";
pub const BASE: &str = "https://auth.example.com";

pub struct Harness {
    pub env: TestEnv,
    pub admin: AdminService,
    pub router: Router,
    pub state: AppState,
}

pub struct Registered {
    pub id: ClientId,
    pub secret: Option<OpaqueToken>,
}

impl Registered {
    pub fn id(&self) -> String {
        self.id.as_inner().to_string()
    }

    pub fn secret(&self) -> String {
        self.secret.as_ref().expect("secret").expose().to_owned()
    }
}

pub fn app_config() -> ApplicationConfig {
    let scope = |name: &str, description: &str| ScopeDefinition {
        name: ScopeToken::try_new(name.to_owned()).unwrap(),
        description: description.to_owned(),
    };
    ApplicationConfig::new(BASE).with_scopes(vec![
        scope("read", "Read your data"),
        scope("write", "Write your data"),
    ])
}

impl Harness {
    pub fn new() -> Self {
        Self::with(false, 16 * 1024)
    }

    /// A harness that accepts public clients.
    pub fn with_public_clients() -> Self {
        let env = TestEnv::new(app_config().with_allow_public_clients(true));
        let deps = env.deps.clone();
        let config = HttpConfig::new(BASE)
            .unwrap()
            .with_cookie_secure(false)
            .with_csrf_cookie_ttl(deps.config.authorization_request_ttl);
        Self::from_config(env, config)
    }

    pub fn with(cookie_secure: bool, max_body_bytes: usize) -> Self {
        let env = TestEnv::new(app_config());
        let deps = env.deps.clone();
        let config = HttpConfig::new(BASE)
            .unwrap()
            .with_cookie_secure(cookie_secure)
            .with_max_body_bytes(max_body_bytes)
            .with_csrf_cookie_ttl(deps.config.authorization_request_ttl);
        Self::from_config(env, config)
    }

    pub fn from_config(env: TestEnv, config: HttpConfig) -> Self {
        let deps = env.deps.clone();
        let state = AppState::new(
            AuthorizationService::new(deps.clone()),
            TokenService::new(deps.clone()),
            config,
        )
        .unwrap();
        Self {
            admin: AdminService::new(deps),
            router: komainu_http::router(state.clone()),
            state,
            env,
        }
    }

    /// The default configuration with a custom renderer.
    pub fn with_screens(screens: std::sync::Arc<dyn komainu_http::ScreenRenderer>) -> Self {
        let env = TestEnv::new(app_config());
        let deps = env.deps.clone();
        let config = HttpConfig::new(BASE)
            .unwrap()
            .with_cookie_secure(false)
            .with_csrf_cookie_ttl(deps.config.authorization_request_ttl);
        let state = AppState::new(
            AuthorizationService::new(deps.clone()),
            TokenService::new(deps.clone()),
            config,
        )
        .unwrap()
        .with_screens(screens);
        Self {
            admin: AdminService::new(deps),
            router: komainu_http::router(state.clone()),
            state,
            env,
        }
    }

    pub async fn register_named(&self, name: &str, mut input: RegisterClient) -> Registered {
        input.name = ClientName::try_new(name.to_owned()).unwrap();
        self.register(input).await
    }

    pub async fn register(&self, input: RegisterClient) -> Registered {
        let ctx = ctx();
        let registered = self.admin.register_client(&ctx, input).await.unwrap();
        Registered {
            id: registered.client.id,
            secret: registered.secret,
        }
    }

    pub async fn create_user(&self, name: &str) {
        self.admin
            .create_user(
                &ctx(),
                Username::try_new(name.to_owned()).unwrap(),
                NewPassword::try_new(Secret::new(PASSWORD.to_owned())).unwrap(),
            )
            .await
            .unwrap();
    }

    pub async fn send(&self, request: Request<Body>) -> Reply {
        let response = self.router.clone().oneshot(request).await.unwrap();
        Reply::from(response).await
    }
}

pub fn ctx() -> RequestContext {
    RequestContext {
        request_id: "test".to_owned(),
        client_ip: None,
        client_certificate: None,
    }
}

pub fn confidential(grants: &[GrantType]) -> RegisterClient {
    RegisterClient {
        client_id: None,
        authorization_details_types: Vec::new(),
        name: ClientName::try_new("Example App".to_owned()).unwrap(),
        client_type: ClientType::Confidential,
        auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
        redirect_uris: vec![RedirectUri::try_new(REDIRECT.to_owned()).unwrap()],
        grant_types: grants.iter().cloned().collect(),
        allowed_scopes: ScopeSet::parse("read write").unwrap(),
        default_scopes: ScopeSet::parse("read").unwrap(),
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

/// A `private_key_jwt` client whose `jwks` holds the public parts of `keys`.
pub fn private_key_jwt(grants: &[GrantType], keys: &[&komainu_jose::SigningKey]) -> RegisterClient {
    let set = komainu_jose::JwkSet::new(keys.iter().map(|k| k.verifying_key()).collect()).unwrap();
    RegisterClient {
        auth_method: TokenEndpointAuthMethod::PrivateKeyJwt,
        keys: Some(komainu_domain::ClientKeys::Jwks(
            komainu_domain::JwksDocument::try_new(set.to_json()).unwrap(),
        )),
        ..confidential(grants)
    }
}

/// A public client that has `redirect_uri` registered.
pub fn public(grants: &[GrantType], redirect_uri: &str) -> RegisterClient {
    RegisterClient {
        client_id: None,
        authorization_details_types: Vec::new(),
        client_type: ClientType::Public,
        auth_method: TokenEndpointAuthMethod::None,
        redirect_uris: vec![RedirectUri::try_new(redirect_uri.to_owned()).unwrap()],
        ..confidential(grants)
    }
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Reply {
    async fn from(response: Response<Body>) -> Self {
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        Self {
            status: parts.status,
            headers: parts.headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    pub fn location(&self) -> &str {
        self.header("location").expect("Location header")
    }

    /// The whole `Set-Cookie` line of the cookie `name`.
    pub fn set_cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with(&format!("{name}=")))
            .map(str::to_owned)
    }

    /// The value of the cookie `name`.
    pub fn cookie_value(&self, name: &str) -> Option<String> {
        let line = self.set_cookie(name)?;
        let first = line.split(';').next()?;
        Some(first.split_once('=')?.1.to_owned())
    }
}

pub fn get(uri: &str, cookies: &str) -> Request<Body> {
    let mut builder = Request::builder().method("GET").uri(uri);
    if !cookies.is_empty() {
        builder = builder.header(header::COOKIE, cookies);
    }
    builder.body(Body::empty()).unwrap()
}

pub fn post_form(uri: &str, cookies: &str, body: &str) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if !cookies.is_empty() {
        builder = builder.header(header::COOKIE, cookies);
    }
    builder.body(Body::from(body.to_owned())).unwrap()
}

pub fn query_param(location: &str, name: &str) -> Option<String> {
    let query = location.split_once('?')?.1;
    form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
}

pub fn authorize_uri(client_id: &str, extra: &str) -> String {
    authorize_uri_with_scope(client_id, "read", extra)
}

/// The S256 challenge of a `code_verifier` of 43 `a` characters.
pub const CODE_CHALLENGE: &str = "ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA";

pub fn authorize_uri_with_scope(client_id: &str, scope: &str, extra: &str) -> String {
    format!(
        "/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope={scope}&state=xyz&code_challenge={CODE_CHALLENGE}&code_challenge_method=S256{extra}"
    )
}

// ---- DPoP (RFC 9449) ----

/// A DPoP proof key. The jose crate has no public way to sign a proof, so the tests sign with
/// p256 directly.
pub struct DpopKey {
    key: p256::ecdsa::SigningKey,
    jwk: serde_json::Value,
    pub jkt: String,
}

impl DpopKey {
    pub fn new() -> Self {
        use p256::pkcs8::DecodePrivateKey;
        let jose_key = komainu_jose::SigningKey::generate_es256().unwrap();
        let pem = jose_key.to_pkcs8_pem().unwrap();
        let key = p256::ecdsa::SigningKey::from_pkcs8_pem(pem.expose_secret_ref()).unwrap();
        Self {
            key,
            jwk: serde_json::from_str(&jose_key.verifying_key().to_jwk()).unwrap(),
            jkt: jose_key.verifying_key().jwk_thumbprint().to_string(),
        }
    }

    /// A proof for `POST {BASE}/token` made now (the test clock).
    pub fn proof(&self, h: &Harness, jti: &str, nonce: Option<&str>) -> String {
        self.proof_for(h, "/token", jti, nonce)
    }

    /// A proof for `POST {BASE}{path}` (`"/token"`, `"/par"`) made now (the test clock).
    pub fn proof_for(&self, h: &Harness, path: &str, jti: &str, nonce: Option<&str>) -> String {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        use p256::ecdsa::signature::Signer;
        let header = serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk});
        let mut claims = serde_json::json!({
            "jti": jti,
            "htm": "POST",
            "htu": format!("{BASE}{path}"),
            "iat": h.env.deps.clock.now().unix_timestamp(),
        });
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

impl DpopKey {
    /// A proof for a request to a resource server: `{method} {url}`, bound to `access_token`
    /// with `ath`. It is made at the real time, because `BearerLayer` checks `iat` against the
    /// system clock.
    pub fn resource_proof(&self, method: &str, url: &str, access_token: &str, jti: &str) -> String {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        use p256::ecdsa::signature::Signer;
        let header = serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk});
        let claims = serde_json::json!({
            "jti": jti,
            "htm": method,
            "htu": url,
            "iat": time::OffsetDateTime::now_utc().unix_timestamp(),
            "ath": komainu_jose::dpop::access_token_hash(access_token),
        });
        let input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(claims.to_string())
        );
        let sig: p256::ecdsa::Signature = self.key.sign(input.as_bytes());
        format!("{input}.{}", B64.encode(sig.to_bytes()))
    }
}

/// A harness whose server hands out DPoP nonces.
pub fn nonce_harness() -> Harness {
    let policy = komainu_application::DpopPolicy::new()
        .with_nonce(
            komainu_application::DpopNonceSecret::new(vec![7; 32]).unwrap(),
            std::time::Duration::from_secs(300),
        )
        .unwrap();
    let env = TestEnv::new(app_config().with_dpop(policy));
    let config = HttpConfig::new(BASE).unwrap().with_cookie_secure(false);
    Harness::from_config(env, config)
}
