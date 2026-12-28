//! `openid_credential` and `CredentialDatasets` (credential-endpoint design, authorization
//! server side, F-1 to F-4 and F-6).

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use komainu::application::port::{
    BoxFuture, CredentialDatasetError, CredentialDatasetRequest, CredentialDatasets,
};
use komainu::application::{
    ApplicationConfig, AuthorizationDetailTypeDefinition, ConfiguredAuthorizationDetailsPolicy,
    RegisterClient, RequestContext, ScopeDefinition,
};
use komainu::domain::{
    AccessTokenFormat, AccessTokenSettings, AuthorizationDetailType, AuthorizationSettings,
    ClientName, ClientType, GrantType, IntrospectionSettings, NewPassword, RedirectUri,
    ResourceUri, ScopeSet, ScopeToken, Secret, SigningAlgorithm, TokenEndpointAuthMethod, Username,
};
use komainu::http::{HttpConfig, TokenServiceVerifier};
use komainu::resource_server::{BearerToken, TokenVerifier};
use komainu::{BuildError, Komainu, SigningConfig, SigningPolicy};
use komainu_testkit::{InMemoryUnitOfWorkFactory, TestKeySealer};
use serde_json::{Value, json};
use tower::ServiceExt;

const ISSUER: &str = "http://127.0.0.1:3000";
const REDIRECT: &str = "https://app.example/cb";
const AUD: &str = "http://127.0.0.1:3000/credential";
const PASSWORD: &str = "correct horse";
/// The S256 challenge of a `code_verifier` of 43 `a` characters.
const CODE_CHALLENGE: &str = "ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA";
const VERIFIER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DETAILS: &str =
    r#"[{"type":"openid_credential","credential_configuration_id":"identity_sd_jwt"}]"#;

enum Mode {
    Ids(Vec<String>),
    NoDataset,
    Unavailable,
}

struct Datasets {
    mode: Mutex<Mode>,
    calls: AtomicUsize,
}

impl Datasets {
    fn new(ids: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            mode: Mutex::new(Mode::Ids(ids.iter().map(|s| (*s).to_owned()).collect())),
            calls: AtomicUsize::new(0),
        })
    }

    fn set(&self, mode: Mode) {
        *self.mode.lock().unwrap() = mode;
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl CredentialDatasets for Datasets {
    fn credential_configuration_ids(&self) -> Vec<String> {
        vec!["identity_sd_jwt".to_owned()]
    }

    fn credential_identifiers<'a>(
        &'a self,
        _request: CredentialDatasetRequest<'a>,
    ) -> BoxFuture<'a, Result<Vec<String>, CredentialDatasetError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let result = match &*self.mode.lock().unwrap() {
            Mode::Ids(ids) => Ok(ids.clone()),
            Mode::NoDataset => Err(CredentialDatasetError::NoDataset),
            Mode::Unavailable => Err(CredentialDatasetError::Unavailable("down".into())),
        };
        Box::pin(async move { result })
    }
}

/// Percent-encodes everything but unreserved characters.
fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A query parameter of a redirect location (values here have no escapes).
fn query_param(location: &str, name: &str) -> Option<String> {
    location
        .split_once('?')?
        .1
        .split('&')
        .find_map(|pair| pair.strip_prefix(&format!("{name}=")).map(str::to_owned))
}

fn ctx() -> RequestContext {
    RequestContext {
        request_id: "test".to_owned(),
        client_ip: None,
        client_certificate: None,
    }
}

struct Env {
    komainu: Komainu,
    router: Router,
    datasets: Arc<Datasets>,
    /// A wallet client with opaque tokens.
    wallet: (String, String),
    /// A wallet client with JWT access tokens.
    jwt_wallet: (String, String),
    /// A client that may introspect.
    rs: (String, String),
}

fn client_input(format: AccessTokenFormat) -> RegisterClient {
    RegisterClient {
        client_id: None,
        authorization_details_types: vec![
            AuthorizationDetailType::try_new("openid_credential").unwrap(),
        ],
        name: ClientName::try_new("Wallet".to_owned()).unwrap(),
        client_type: ClientType::Confidential,
        auth_method: TokenEndpointAuthMethod::ClientSecretPost,
        redirect_uris: vec![RedirectUri::try_new(REDIRECT.to_owned()).unwrap()],
        grant_types: [
            GrantType::AuthorizationCode,
            GrantType::RefreshToken,
            GrantType::ClientCredentials,
        ]
        .into_iter()
        .collect(),
        allowed_scopes: ScopeSet::parse("read").unwrap(),
        default_scopes: ScopeSet::parse("read").unwrap(),
        skip_consent: false,
        keys: None,
        allowed_origins: Vec::new(),
        frame_ancestors: Vec::new(),
        tls_client_auth_subject: None,
        security_profile: None,
        access_token: AccessTokenSettings {
            tls_client_certificate_bound: false,
            format,
            audiences: vec![ResourceUri::try_new(AUD.to_owned()).unwrap()],
            signing_alg: SigningAlgorithm::Es256,
            dpop_bound: false,
        },
        introspection: IntrospectionSettings {
            allowed: false,
            signed_response_alg: SigningAlgorithm::Es256,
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

async fn register(komainu: &Komainu, input: RegisterClient) -> (String, String) {
    let registered = komainu
        .admin()
        .register_client(&ctx(), input)
        .await
        .unwrap();
    (
        registered.client.id.as_inner().to_string(),
        registered.secret.unwrap().expose().to_owned(),
    )
}

async fn env(datasets: Arc<Datasets>) -> Env {
    let application = ApplicationConfig::new(ISSUER)
        .with_scopes(vec![ScopeDefinition {
            name: ScopeToken::try_new("read".to_owned()).unwrap(),
            description: "Read items".to_owned(),
        }])
        .with_signing(
            SigningConfig::new(vec![SigningAlgorithm::Es256], SigningPolicy::default()).unwrap(),
        );
    let komainu = Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .application_config(application)
        .key_sealer(Arc::new(TestKeySealer))
        .http_config(HttpConfig::new_insecure(ISSUER).unwrap())
        .credential_datasets(datasets.clone())
        .build()
        .unwrap();
    komainu
        .signing_keys()
        .unwrap()
        .rotate_due(&ctx())
        .await
        .unwrap();
    komainu
        .admin()
        .create_user(
            &ctx(),
            Username::try_new("alice".to_owned()).unwrap(),
            NewPassword::try_new(Secret::new(PASSWORD.to_owned())).unwrap(),
        )
        .await
        .unwrap();
    let wallet = register(&komainu, client_input(AccessTokenFormat::Opaque)).await;
    let jwt_wallet = register(&komainu, client_input(AccessTokenFormat::Jwt)).await;
    let mut rs_input = client_input(AccessTokenFormat::Opaque);
    rs_input.grant_types = [GrantType::ClientCredentials].into_iter().collect();
    rs_input.redirect_uris.clear();
    rs_input.authorization_details_types.clear();
    rs_input.access_token.audiences.clear();
    rs_input.introspection.allowed = true;
    rs_input.introspection.resources = vec![ResourceUri::try_new(AUD.to_owned()).unwrap()];
    let rs = register(&komainu, rs_input).await;
    Env {
        router: komainu.router(),
        komainu,
        datasets,
        wallet,
        jwt_wallet,
        rs,
    }
}

struct Reply {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.body))
    }

    fn location(&self) -> String {
        self.headers[header::LOCATION].to_str().unwrap().to_owned()
    }

    fn cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|v| {
                v.strip_prefix(&format!("{name}="))
                    .map(|rest| rest.split(';').next().unwrap().to_owned())
            })
    }
}

impl Env {
    async fn send(&self, request: Request<Body>) -> Reply {
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Reply {
            status,
            headers,
            body: String::from_utf8(body.to_vec()).unwrap(),
        }
    }

    async fn get(&self, uri: &str, cookies: &str) -> Reply {
        let mut builder = Request::builder().method("GET").uri(uri);
        if !cookies.is_empty() {
            builder = builder.header(header::COOKIE, cookies);
        }
        self.send(builder.body(Body::empty()).unwrap()).await
    }

    async fn post(&self, uri: &str, cookies: &str, auth: Option<&str>, body: &str) -> Reply {
        let mut builder = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if !cookies.is_empty() {
            builder = builder.header(header::COOKIE, cookies);
        }
        if let Some(auth) = auth {
            builder = builder.header(header::AUTHORIZATION, auth);
        }
        self.send(builder.body(Body::from(body.to_owned())).unwrap())
            .await
    }

    /// Starts an authorization request. The reply is the redirect to the login screen or to
    /// the client with an error.
    async fn authorize(&self, client_id: &str, details: &str, cookies: &str) -> Reply {
        let details: String = encode(details);
        self.get(
            &format!(
                "/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=read&state=xyz&code_challenge={CODE_CHALLENGE}&code_challenge_method=S256&authorization_details={details}"
            ),
            cookies,
        )
        .await
    }

    /// Logs in and returns the cookies, the request ID, the CSRF token and the consent page.
    async fn consent(&self, client_id: &str, details: &str) -> (String, String, String, String) {
        let start = self.authorize(client_id, details, "").await;
        assert_eq!(start.status, StatusCode::SEE_OTHER, "{}", start.body);
        let location = start.location();
        let request_id = query_param(&location, "request_id").expect("request_id");
        let csrf = start.cookie("komainu_csrf").unwrap();
        let csrf_cookie = format!("komainu_csrf={csrf}");
        let login = self
            .post(
                "/login",
                &csrf_cookie,
                None,
                &format!(
                    "request_id={request_id}&csrf_token={csrf}&username=alice&password=correct+horse"
                ),
            )
            .await;
        assert_eq!(login.status, StatusCode::SEE_OTHER, "{}", login.body);
        let cookies = format!(
            "{csrf_cookie}; komainu_session={}",
            login.cookie("komainu_session").unwrap()
        );
        let page = self
            .get(
                &format!("/authorize/resume?request_id={request_id}"),
                &cookies,
            )
            .await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        (cookies, request_id, csrf, page.body)
    }

    /// Runs the authorization request to the code.
    async fn code(&self, client_id: &str, details: &str) -> String {
        let (cookies, request_id, csrf, _) = self.consent(client_id, details).await;
        let decision = self
            .post(
                "/authorize/decision",
                &cookies,
                None,
                &format!("request_id={request_id}&csrf_token={csrf}&decision=approve"),
            )
            .await;
        assert_eq!(decision.status, StatusCode::SEE_OTHER, "{}", decision.body);
        let location = decision.location();
        query_param(&location, "code").expect("code")
    }

    async fn redeem(&self, client: &(String, String), code: &str) -> Reply {
        self.post(
            "/token",
            "",
            None,
            &format!(
                "grant_type=authorization_code&code={code}&client_id={}&client_secret={}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_verifier={VERIFIER}",
                client.0, client.1
            ),
        )
        .await
    }

    async fn refresh(&self, client: &(String, String), refresh_token: &str) -> Reply {
        self.post(
            "/token",
            "",
            None,
            &format!(
                "grant_type=refresh_token&refresh_token={refresh_token}&client_id={}&client_secret={}",
                client.0, client.1
            ),
        )
        .await
    }
}

fn identifiers(response: &Value) -> Value {
    response["authorization_details"][0]["credential_identifiers"].clone()
}

fn jwt_claims(token: &str) -> Value {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let payload = token.split('.').nth(1).expect("a JWT");
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in payload.bytes() {
        acc = (acc << 6) | ALPHABET.iter().position(|a| *a == c).expect("base64url") as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    serde_json::from_slice(&out).unwrap()
}

#[tokio::test]
async fn f1_credential_identifiers_are_in_the_token_response() {
    let e = env(Datasets::new(&["ds-1", "ds-2"])).await;
    assert!(
        e.komainu
            .metadata()
            .authorization_details_types_supported
            .contains(&"openid_credential".to_owned())
    );
    let (_, _, _, page) = e.consent(&e.wallet.0, DETAILS).await;
    assert!(page.contains("Credential: identity_sd_jwt"), "{page}");
    let code = e.code(&e.wallet.0, DETAILS).await;
    let reply = e.redeem(&e.wallet, &code).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let json = reply.json();
    assert_eq!(identifiers(&json), json!(["ds-1", "ds-2"]));
    assert_eq!(
        json["authorization_details"][0]["credential_configuration_id"],
        "identity_sd_jwt"
    );
}

#[tokio::test]
async fn f2_unknown_configuration_and_client_credentials_are_rejected() {
    let e = env(Datasets::new(&["ds-1"])).await;
    // Validation happens once the resource owner is signed in.
    let (cookies, ..) = e.consent(&e.wallet.0, DETAILS).await;
    let unknown = e
        .authorize(
            &e.wallet.0,
            r#"[{"type":"openid_credential","credential_configuration_id":"unknown"}]"#,
            &cookies,
        )
        .await;
    assert_eq!(unknown.status, StatusCode::SEE_OTHER);
    assert!(
        unknown
            .location()
            .contains("error=invalid_authorization_details"),
        "{}",
        unknown.location()
    );
    let details: String = encode(DETAILS);
    let reply = e
        .post(
            "/token",
            "",
            None,
            &format!(
                "grant_type=client_credentials&client_id={}&client_secret={}&scope=read&authorization_details={details}",
                e.wallet.0, e.wallet.1
            ),
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    assert_eq!(reply.json()["error"], "invalid_authorization_details");
}

#[tokio::test]
async fn f3_identifiers_reach_the_jwt_introspection_and_verifier() {
    let e = env(Datasets::new(&["ds-1"])).await;
    let code = e.code(&e.jwt_wallet.0, DETAILS).await;
    let reply = e.redeem(&e.jwt_wallet, &code).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let json = reply.json();
    let token = json["access_token"].as_str().unwrap();
    let claims = jwt_claims(token);
    assert_eq!(
        claims["authorization_details"][0]["credential_identifiers"],
        json!(["ds-1"])
    );
    let verified = TokenServiceVerifier::new(e.komainu.token().clone())
        .verify(&BearerToken::new(token).unwrap())
        .await
        .unwrap()
        .expect("active");
    assert_eq!(
        verified.authorization_details[0]["credential_identifiers"],
        json!(["ds-1"])
    );

    // Opaque token: introspection and the verifier.
    let code = e.code(&e.wallet.0, DETAILS).await;
    let reply = e.redeem(&e.wallet, &code).await;
    let json = reply.json();
    let token = json["access_token"].as_str().unwrap().to_owned();
    let refresh_token = json["refresh_token"].as_str().unwrap().to_owned();
    let (id, secret) = (&e.rs.0, &e.rs.1);
    let introspection = e
        .post(
            "/introspect",
            "",
            None,
            &format!("client_id={id}&client_secret={secret}&token={token}"),
        )
        .await;
    assert_eq!(
        introspection.status,
        StatusCode::OK,
        "{}",
        introspection.body
    );
    assert_eq!(
        introspection.json()["authorization_details"][0]["credential_identifiers"],
        json!(["ds-1"])
    );
    let verified = TokenServiceVerifier::new(e.komainu.token().clone())
        .verify(&BearerToken::new(token).unwrap())
        .await
        .unwrap()
        .expect("active");
    assert_eq!(
        verified.authorization_details[0]["credential_identifiers"],
        json!(["ds-1"])
    );

    // Refresh asks the port again.
    let calls = e.datasets.calls();
    e.datasets.set(Mode::Ids(vec!["ds-2".to_owned()]));
    let refreshed = e.refresh(&e.wallet, &refresh_token).await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
    assert_eq!(identifiers(&refreshed.json()), json!(["ds-2"]));
    assert_eq!(e.datasets.calls(), calls + 1);
}

#[tokio::test]
async fn f4_no_dataset_is_a_400_and_the_code_survives() {
    let e = env(Datasets::new(&["ds-1"])).await;
    let code = e.code(&e.wallet.0, DETAILS).await;
    e.datasets.set(Mode::NoDataset);
    let reply = e.redeem(&e.wallet, &code).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    assert_eq!(reply.json()["error"], "invalid_authorization_details");

    e.datasets.set(Mode::Unavailable);
    let reply = e.redeem(&e.wallet, &code).await;
    assert_eq!(
        reply.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{}",
        reply.body
    );
    assert_eq!(reply.json()["error"], "server_error");

    e.datasets.set(Mode::Ids(vec!["ds-1".to_owned()]));
    let reply = e.redeem(&e.wallet, &code).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert_eq!(identifiers(&reply.json()), json!(["ds-1"]));
}

#[tokio::test]
async fn f6_a_policy_that_supports_openid_credential_conflicts() {
    let definition = AuthorizationDetailTypeDefinition {
        detail_type: AuthorizationDetailType::try_new("openid_credential").unwrap(),
        description: "Credential".to_owned(),
    };
    let builder = || {
        Komainu::builder()
            .store(InMemoryUnitOfWorkFactory::new())
            .http_config(HttpConfig::new_insecure(ISSUER).unwrap())
            .credential_datasets(Datasets::new(&["ds-1"]))
    };
    let from_policy = builder()
        .application_config(ApplicationConfig::new(ISSUER))
        .authorization_details_policy(Arc::new(ConfiguredAuthorizationDetailsPolicy::new(vec![
            definition.clone(),
        ])))
        .build()
        .err()
        .unwrap();
    assert!(matches!(
        from_policy,
        BuildError::AuthorizationDetailsTypeConflict(t) if t == "openid_credential"
    ));
    let from_config = builder()
        .application_config(
            ApplicationConfig::new(ISSUER).with_authorization_details_types(vec![definition]),
        )
        .build()
        .err()
        .unwrap();
    assert!(matches!(
        from_config,
        BuildError::AuthorizationDetailsTypeConflict(_)
    ));
}
