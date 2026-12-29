//! `LoginMode::External`: the router and a login route of the library user, from `/authorize`
//! to the code and from `/device_authorization` to the token, and the configurations that
//! `build` rejects.
#![cfg(all(feature = "http", feature = "std"))]

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use komainu::application::DeviceAuthorizationConfig;
use komainu::application::{
    ApplicationConfig, ApplicationConfigError, AuthenticatedUser, AuthenticationOutcome, BoxFuture,
    LoginCredentials, LoginMode, RegisterClient, RequestContext, ResourceOwnerAuthenticator,
    ScopeDefinition, StoreError, UnitOfWork,
};
use komainu::domain::{
    AccessTokenFormat, AccessTokenSettings, Acr, Amr, AuthorizationRequestId,
    AuthorizationSettings, ClientName, ClientType, GrantType, IntrospectionSettings, RedirectUri,
    ScopeSet, ScopeToken, SigningAlgorithm, Subject, TokenEndpointAuthMethod,
};
use komainu::http::HttpConfig;
use komainu::{BuildError, Komainu, KomainuBuilder};
use komainu_testkit::InMemoryUnitOfWorkFactory;
use tower::ServiceExt;

const ISSUER: &str = "http://localhost:3000";
const LOGIN_URL: &str = "http://localhost:3000/signin";

struct Active;

impl ResourceOwnerAuthenticator for Active {
    fn authenticate<'a>(
        &'a self,
        _uow: &'a mut dyn UnitOfWork,
        _credentials: &'a LoginCredentials,
    ) -> BoxFuture<'a, Result<AuthenticationOutcome, StoreError>> {
        Box::pin(async { Ok(AuthenticationOutcome::InvalidCredentials) })
    }

    fn is_active<'a>(
        &'a self,
        _uow: &'a mut dyn UnitOfWork,
        _subject: &'a Subject,
    ) -> BoxFuture<'a, Result<bool, StoreError>> {
        Box::pin(async { Ok(true) })
    }
}

fn config(issuer: &str, login: LoginMode) -> ApplicationConfig {
    ApplicationConfig::new(issuer)
        .with_scopes(vec![ScopeDefinition {
            name: ScopeToken::try_new("read".to_owned()).unwrap(),
            description: "Read".to_owned(),
        }])
        .with_login(login)
}

fn builder(issuer: &str, login: LoginMode) -> KomainuBuilder {
    let http_config = HttpConfig::new_insecure(issuer).unwrap();
    Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .application_config(config(issuer, login))
        .http_config(http_config)
}

fn external(login_url: &str) -> LoginMode {
    LoginMode::External {
        login_url: login_url.to_owned(),
    }
}

fn config_error(result: Result<Komainu, BuildError>) -> ApplicationConfigError {
    match result {
        Err(BuildError::InvalidConfig(error)) => error,
        Err(other) => panic!("unexpected error: {other}"),
        Ok(_) => panic!("build succeeded"),
    }
}

#[test]
fn build_rejects_unusable_login_settings() {
    use ApplicationConfigError::*;
    let build = |issuer: &str, login| config_error(builder(issuer, login).build());
    assert_eq!(build(ISSUER, external("/signin")), LoginUrlInvalid);
    assert_eq!(
        build("https://as.example.com", external("http://as.example.com/")),
        LoginUrlInsecure
    );
    assert_eq!(
        build(ISSUER, external("http://other.example.com/")),
        LoginUrlHostMismatch
    );
    assert_eq!(
        build(ISSUER, LoginMode::Screen { password: false }),
        PasswordLoginDisabledWithoutIdentityProvider
    );
}

#[test]
fn external_login_has_no_default_authenticator() {
    let Err(error) = builder(ISSUER, external(LOGIN_URL)).build() else {
        panic!("build succeeded");
    };
    assert!(matches!(
        error,
        BuildError::MissingComponent("authenticator")
    ));
    assert_eq!(
        error.to_string(),
        "authenticator is required and has no default in this configuration"
    );
}

fn ctx() -> RequestContext {
    RequestContext {
        request_id: "test".to_owned(),
        client_ip: None,
        client_certificate: None,
    }
}

fn client() -> RegisterClient {
    RegisterClient {
        client_id: None,
        authorization_details_types: Vec::new(),
        name: ClientName::try_new("Example App".to_owned()).unwrap(),
        client_type: ClientType::Confidential,
        auth_method: TokenEndpointAuthMethod::ClientSecretPost,
        redirect_uris: vec![RedirectUri::try_new("https://app.example/cb".to_owned()).unwrap()],
        grant_types: [GrantType::AuthorizationCode].into_iter().collect(),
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

/// The login route of the library user: the user is already known.
async fn sign_in(
    State(komainu): State<Komainu>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let request_id = AuthorizationRequestId::new(query["request_id"].parse().unwrap());
    let Ok(view) = komainu.login_form(&ctx(), &headers, request_id).await else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    assert_eq!(view.client_name, "Example App");
    let subject = Subject::try_new("ext-user".to_owned()).unwrap();
    komainu
        .complete_login(
            &ctx(),
            &headers,
            request_id,
            AuthenticatedUser::new(subject).with_auth_time(SystemTime::now().into()),
        )
        .await
}

fn header_of(response: &Response, name: header::HeaderName) -> &str {
    response.headers()[name].to_str().unwrap()
}

/// The first pair of `Set-Cookie`.
fn cookie_of(response: &Response) -> String {
    let line = header_of(response, header::SET_COOKIE);
    line.split(';').next().unwrap().to_owned()
}

fn query_param(url: &str, name: &str) -> String {
    let (_, query) = url.split_once('?').unwrap();
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .unwrap()
        .1
        .to_owned()
}

#[tokio::test]
async fn a_route_of_the_library_user_completes_the_authorization() {
    let komainu = builder(ISSUER, external(LOGIN_URL))
        .authenticator(Arc::new(Active))
        .build()
        .unwrap();
    let registered = komainu
        .admin()
        .register_client(&ctx(), client())
        .await
        .unwrap();
    let route = Router::new()
        .route("/signin", get(sign_in))
        .with_state(komainu.clone());
    let app = komainu.router().merge(route);
    let send = |request: Request<Body>| {
        let app = app.clone();
        async move { app.oneshot(request).await.unwrap() }
    };
    let get_request = |uri: &str, cookies: &str| {
        Request::get(uri.strip_prefix(ISSUER).unwrap_or(uri))
            .header(header::COOKIE, cookies)
            .body(Body::empty())
            .unwrap()
    };

    let authorize = format!(
        "/authorize?response_type=code&client_id={}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=read&code_challenge=ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA&code_challenge_method=S256",
        registered.client.id.as_inner()
    );
    let start = send(get_request(&authorize, "")).await;
    let csrf = cookie_of(&start);
    let login = send(get_request(header_of(&start, header::LOCATION), &csrf)).await;
    let login_url = header_of(&login, header::LOCATION).to_owned();
    assert!(login_url.starts_with(&format!("{LOGIN_URL}?request_id=")));

    let signed_in = send(get_request(&login_url, &csrf)).await;
    assert_eq!(signed_in.status(), StatusCode::SEE_OTHER);
    let cookies = format!("{csrf}; {}", cookie_of(&signed_in));
    let resume = header_of(&signed_in, header::LOCATION);
    let consent = send(get_request(resume, &cookies)).await;
    assert_eq!(consent.status(), StatusCode::OK);

    let body = format!(
        "request_id={}&csrf_token={}&decision=approve",
        query_param(&login_url, "request_id"),
        csrf.split_once('=').unwrap().1
    );
    let request = Request::post("/authorize/decision")
        .header(header::COOKIE, &cookies)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    let decision = send(request).await;
    assert!(!query_param(header_of(&decision, header::LOCATION), "code").is_empty());
}

/// The login route of the library user for `/device`: what was verified is reported.
async fn device_sign_in(
    State(komainu): State<Komainu>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    let user_code = query.get("user_code").map(String::as_str);
    komainu
        .complete_device_login(
            &ctx(),
            &headers,
            &query["device_login"],
            user_code,
            device_user(),
        )
        .await
}

fn signed_in_at() -> SystemTime {
    static AT: OnceLock<SystemTime> = OnceLock::new();
    *AT.get_or_init(|| SystemTime::now() - Duration::from_secs(600))
}

fn device_user() -> AuthenticatedUser {
    AuthenticatedUser::new(Subject::try_new("ext-user".to_owned()).unwrap())
        .with_acr(Acr::try_new("2".to_owned()).unwrap())
        .with_amr(vec![Amr::try_new("hwk".to_owned()).unwrap()])
        .with_auth_time(signed_in_at().into())
}

async fn body_of(response: Response) -> String {
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn form_value(body: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let start = body.find(&marker).expect(name) + marker.len();
    body[start..].split('"').next().unwrap().to_owned()
}

#[tokio::test]
async fn a_route_of_the_library_user_signs_in_for_a_device() {
    let store = InMemoryUnitOfWorkFactory::new();
    let mut config = config(ISSUER, external(LOGIN_URL)).with_allow_public_clients(true);
    config.device_authorization =
        Some(DeviceAuthorizationConfig::new().with_verification_uri_complete(true));
    let komainu = Komainu::builder()
        .store(store.clone())
        .application_config(config)
        .http_config(HttpConfig::new_insecure(ISSUER).unwrap())
        .authenticator(Arc::new(Active))
        .build()
        .unwrap();
    let mut input = client();
    input.client_type = ClientType::Public;
    input.auth_method = TokenEndpointAuthMethod::None;
    input.redirect_uris = Vec::new();
    input.grant_types = [GrantType::DeviceCode].into_iter().collect();
    let registered = komainu
        .admin()
        .register_client(&ctx(), input)
        .await
        .unwrap();
    let client_id = registered.client.id.as_inner().to_string();
    let route = Router::new()
        .route("/signin", get(device_sign_in))
        .with_state(komainu.clone());
    let app = komainu.router().merge(route);
    let send = |method: &str, uri: &str, cookies: &str, body: String| {
        let request = Request::builder()
            .method(method)
            .uri(uri.strip_prefix(ISSUER).unwrap_or(uri))
            .header(header::COOKIE, cookies)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        let app = app.clone();
        async move { app.oneshot(request).await.unwrap() }
    };

    let issued = send(
        "POST",
        "/device_authorization",
        "",
        format!("client_id={client_id}"),
    )
    .await;
    let issued: serde_json::Value = serde_json::from_str(&body_of(issued).await).unwrap();
    let user_code = issued["user_code"].as_str().unwrap();

    let link = issued["verification_uri_complete"].as_str().unwrap();
    let page = send("GET", link, "", String::new()).await;
    assert_eq!(page.status(), StatusCode::SEE_OTHER);
    let device_csrf = cookie_of(&page);
    let login_url = header_of(&page, header::LOCATION).to_owned();
    assert!(login_url.starts_with(&format!("{LOGIN_URL}?device_login=")));

    let signed_in = send("GET", &login_url, &device_csrf, String::new()).await;
    assert_eq!(signed_in.status(), StatusCode::SEE_OTHER);
    let session = cookie_of(&signed_in);
    let next = header_of(&signed_in, header::LOCATION).to_owned();
    assert_eq!(next, format!("{ISSUER}/device?user_code={user_code}"));

    let code_page = body_of(send("GET", &next, &session, String::new()).await).await;
    assert_eq!(form_value(&code_page, "user_code"), user_code);
    let csrf = form_value(&code_page, "csrf_token");
    let form = format!("csrf_token={csrf}&user_code={user_code}");
    let confirm = send("POST", "/device", &session, form.clone()).await;
    assert_eq!(confirm.status(), StatusCode::OK);
    let done = send(
        "POST",
        "/device/decision",
        &session,
        format!("{form}&decision=approve"),
    )
    .await;
    assert_eq!(done.status(), StatusCode::OK);

    let body = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id={client_id}&device_code={}",
        issued["device_code"].as_str().unwrap()
    );
    let token = send("POST", "/token", "", body).await;
    assert_eq!(token.status(), StatusCode::OK);

    let state = store.state();
    let grant = state.grants.values().next().expect("a grant");
    let expected = device_user();
    let authentication = grant.authentication.as_ref().expect("authentication");
    assert_eq!(SystemTime::from(authentication.auth_time()), signed_in_at());
    assert_eq!(authentication.acr(), expected.acr.as_ref());
    assert_eq!(authentication.amr(), expected.amr);
}
