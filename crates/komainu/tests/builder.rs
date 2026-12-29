//! Acceptance tests of `KomainuBuilder`.

use komainu::{BuildError, Komainu};
use komainu_testkit::InMemoryUnitOfWorkFactory;

#[test]
fn missing_store_is_reported() {
    let error = Komainu::builder().build().err().unwrap();
    assert!(matches!(error, BuildError::MissingStore));
}

#[cfg(feature = "http")]
#[test]
fn missing_http_config_is_reported() {
    let builder = Komainu::builder().store(InMemoryUnitOfWorkFactory::new());
    #[cfg(not(feature = "std"))]
    let builder = no_std_parts(builder);
    let error = builder.build().err().unwrap();
    assert!(matches!(error, BuildError::MissingHttpConfig));
}

#[cfg(not(feature = "std"))]
fn no_std_parts(builder: komainu::KomainuBuilder) -> komainu::KomainuBuilder {
    use komainu_testkit::{FixedClock, PlainPasswordHasher, SequenceRandom};
    use std::sync::Arc;
    builder
        .clock(Arc::new(FixedClock::new(time::OffsetDateTime::UNIX_EPOCH)))
        .random(Arc::new(SequenceRandom::default()))
        .password_hasher(Arc::new(PlainPasswordHasher))
}

#[cfg(not(feature = "std"))]
#[test]
fn missing_clock_without_std() {
    let error = Komainu::builder()
        .store(InMemoryUnitOfWorkFactory::new())
        .build()
        .err()
        .unwrap();
    assert!(matches!(error, BuildError::MissingComponent("clock")));
}

#[cfg(all(not(feature = "std"), not(feature = "http")))]
#[test]
fn all_components_without_std_build() {
    let builder = no_std_parts(Komainu::builder().store(InMemoryUnitOfWorkFactory::new()))
        .application_config(komainu::application::ApplicationConfig::new(
            "https://auth.example.com",
        ));
    assert!(builder.build().is_ok());
}

#[cfg(feature = "http")]
mod flow {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use http_body_util::BodyExt;
    use komainu::Komainu;
    use komainu::application::{
        ApplicationConfig, AuthenticatedUser, AuthenticationOutcome, BoxFuture, LoginCredentials,
        RegisterClient, RequestContext, ResourceOwnerAuthenticator, ScopeDefinition, StoreError,
        UnitOfWork,
    };
    use komainu::domain::{
        AccessTokenFormat, AccessTokenSettings, AuthorizationSettings, ClientName, ClientType,
        GrantType, IntrospectionSettings, NewPassword, RedirectUri, ScopeSet, ScopeToken, Secret,
        SigningAlgorithm, Subject, TokenEndpointAuthMethod, Username,
    };
    use komainu::http::{
        ConsentScreen, DefaultScreens, ErrorScreen, HttpConfig, LoggedOutScreen, LoginScreen,
        RenderError, ScreenRenderer,
    };
    use komainu_testkit::{
        FixedClock, InMemoryUnitOfWorkFactory, PlainPasswordHasher, SequenceRandom,
    };
    use tower::ServiceExt;

    const BASE: &str = "https://auth.example.com";
    const REDIRECT: &str = "https://app.example/cb";

    fn config() -> ApplicationConfig {
        ApplicationConfig::new(BASE).with_scopes(vec![ScopeDefinition {
            name: ScopeToken::try_new("read".to_owned()).unwrap(),
            description: "Read your data".to_owned(),
        }])
    }

    fn builder() -> komainu::KomainuBuilder {
        Komainu::builder()
            .store(InMemoryUnitOfWorkFactory::new())
            .application_config(config())
            .clock(Arc::new(FixedClock::new(
                time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
            )))
            .random(Arc::new(SequenceRandom::default()))
            .password_hasher(Arc::new(PlainPasswordHasher))
            .http_config(HttpConfig::new(BASE).unwrap())
    }

    fn ctx() -> RequestContext {
        RequestContext {
            request_id: "test".to_owned(),
            client_ip: None,
            client_certificate: None,
        }
    }

    async fn register(komainu: &Komainu) -> (String, String) {
        let registered = komainu
            .admin()
            .register_client(
                &ctx(),
                RegisterClient {
                    client_id: None,
                    authorization_details_types: Vec::new(),
                    name: ClientName::try_new("Example App".to_owned()).unwrap(),
                    client_type: ClientType::Confidential,
                    auth_method: TokenEndpointAuthMethod::ClientSecretPost,
                    redirect_uris: vec![RedirectUri::try_new(REDIRECT.to_owned()).unwrap()],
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
                },
            )
            .await
            .unwrap();
        (
            registered.client.id.as_inner().to_string(),
            registered.secret.unwrap().expose().to_owned(),
        )
    }

    async fn create_alice(komainu: &Komainu) {
        komainu
            .admin()
            .create_user(
                &ctx(),
                Username::try_new("alice".to_owned()).unwrap(),
                NewPassword::try_new(Secret::new("correct horse".to_owned())).unwrap(),
            )
            .await
            .unwrap();
    }

    struct Reply {
        status: StatusCode,
        headers: axum::http::HeaderMap,
        body: String,
    }

    impl Reply {
        fn header(&self, name: &str) -> &str {
            self.headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
        }

        fn cookie(&self, name: &str) -> Option<String> {
            self.headers
                .get_all(header::SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .find(|v| v.starts_with(&format!("{name}=")))
                .map(str::to_owned)
        }

        fn cookie_value(&self, name: &str) -> String {
            let cookie = self.cookie(name).unwrap();
            cookie[name.len() + 1..]
                .split(';')
                .next()
                .unwrap()
                .to_owned()
        }
    }

    async fn send(komainu: &Komainu, request: Request<Body>) -> Reply {
        let response = komainu.router().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        Reply {
            status: parts.status,
            headers: parts.headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    fn get(uri: &str, cookies: &str) -> Request<Body> {
        Request::get(uri)
            .header(header::COOKIE, cookies)
            .body(Body::empty())
            .unwrap()
    }

    fn post(uri: &str, cookies: &str, body: String) -> Request<Body> {
        Request::post(uri)
            .header(header::COOKIE, cookies)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap()
    }

    /// The S256 challenge of a `code_verifier` of 43 `a` characters.
    const CODE_CHALLENGE: &str = "ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA";

    fn authorize_uri(client_id: &str) -> String {
        format!(
            "/authorize?response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=read&state=xyz&code_challenge={CODE_CHALLENGE}&code_challenge_method=S256"
        )
    }

    fn query_param(url: &str, name: &str) -> String {
        url.split(['?', '&'])
            .find_map(|p| p.strip_prefix(&format!("{name}=")))
            .unwrap()
            .to_owned()
    }

    #[tokio::test]
    async fn full_flow_issues_a_valid_access_token() {
        let komainu = builder().build().unwrap();
        let (client_id, secret) = register(&komainu).await;
        create_alice(&komainu).await;

        let start = send(&komainu, get(&authorize_uri(&client_id), "")).await;
        assert_eq!(start.status, StatusCode::SEE_OTHER);
        let request_id = query_param(start.header("location"), "request_id");
        let csrf = start.cookie_value("komainu_csrf");
        let cookies = format!("komainu_csrf={csrf}");

        let login = send(
            &komainu,
            post(
                "/login",
                &cookies,
                format!("request_id={request_id}&csrf_token={csrf}&username=alice&password=correct+horse"),
            ),
        )
        .await;
        assert_eq!(login.status, StatusCode::SEE_OTHER);
        let cookies = format!(
            "{cookies}; komainu_session={}",
            login.cookie_value("komainu_session")
        );

        let consent = send(
            &komainu,
            get(
                &format!("/authorize/resume?request_id={request_id}"),
                &cookies,
            ),
        )
        .await;
        assert_eq!(consent.status, StatusCode::OK);

        let decision = send(
            &komainu,
            post(
                "/authorize/decision",
                &cookies,
                format!("request_id={request_id}&csrf_token={csrf}&decision=approve"),
            ),
        )
        .await;
        assert_eq!(decision.status, StatusCode::SEE_OTHER);
        let code = query_param(decision.header("location"), "code");

        let token = send(
            &komainu,
            Request::post("/token")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_verifier=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&client_id={client_id}&client_secret={secret}"
                )))
                .unwrap(),
        )
        .await;
        assert_eq!(token.status, StatusCode::OK, "{}", token.body);
        let json: serde_json::Value = serde_json::from_str(&token.body).unwrap();
        let access = json["access_token"].as_str().unwrap();
        let verified = komainu.token().verify_access_token(access).await;
        assert!(matches!(verified, Ok(Some(_))), "{verified:?}");
    }

    struct AlwaysAuthenticated;

    impl ResourceOwnerAuthenticator for AlwaysAuthenticated {
        fn authenticate<'a>(
            &'a self,
            _uow: &'a mut dyn UnitOfWork,
            _credentials: &'a LoginCredentials,
        ) -> BoxFuture<'a, Result<AuthenticationOutcome, StoreError>> {
            Box::pin(async {
                Ok(AuthenticationOutcome::Authenticated(
                    AuthenticatedUser::new(Subject::try_new("ext-user".to_owned()).unwrap()),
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

    #[tokio::test]
    async fn custom_authenticator_accepts_unknown_users() {
        let komainu = builder()
            .authenticator(Arc::new(AlwaysAuthenticated))
            .build()
            .unwrap();
        let (client_id, _) = register(&komainu).await;
        let start = send(&komainu, get(&authorize_uri(&client_id), "")).await;
        let request_id = query_param(start.header("location"), "request_id");
        let csrf = start.cookie_value("komainu_csrf");
        let login = send(
            &komainu,
            post(
                "/login",
                &format!("komainu_csrf={csrf}"),
                format!("request_id={request_id}&csrf_token={csrf}&username=nobody&password=whatever-pass"),
            ),
        )
        .await;
        assert_eq!(login.status, StatusCode::SEE_OTHER);
        assert!(login.header("location").contains("/authorize/resume"));
    }

    #[tokio::test]
    async fn metadata_config_is_served_and_metadata_response_matches_the_router() {
        use komainu::http::{MetadataConfig, Url};
        let config = MetadataConfig::new()
            .with_service_documentation(Url::parse("https://docs.example.com/").unwrap())
            .unwrap();
        let komainu = builder().with_metadata_config(config).build().unwrap();
        let routed = send(&komainu, get("/.well-known/oauth-authorization-server", "")).await;
        assert_eq!(routed.status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_str(&routed.body).unwrap();
        assert_eq!(json["service_documentation"], "https://docs.example.com/");

        let direct = komainu.metadata_response().await;
        assert_eq!(direct.status(), routed.status);
        for name in [
            "cache-control",
            "content-type",
            "access-control-allow-origin",
        ] {
            assert_eq!(direct.headers().get(name).unwrap(), routed.header(name));
        }
        let body = direct.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(String::from_utf8_lossy(&body), routed.body);
    }

    #[tokio::test]
    async fn device_authorization_is_served_only_when_configured() {
        use komainu::application::{DeviceAuthorizationConfig, TokenError};
        for on in [false, true] {
            let mut config = config().with_allow_public_clients(true);
            if on {
                config = config.with_device_authorization(DeviceAuthorizationConfig::new());
            }
            let komainu = builder().application_config(config).build().unwrap();
            let metadata = send(&komainu, get("/.well-known/oauth-authorization-server", "")).await;
            assert_eq!(metadata.body.contains("device_authorization_endpoint"), on);
            let page = send(&komainu, get("/device", "")).await;
            let expected = if on {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            assert_eq!(page.status, expected);
            // The service of the facade answers like the route.
            let response = komainu
                .device_authorization()
                .authorize(
                    &ctx(),
                    komainu::application::ClientAuthentication::PublicId {
                        client_id: "unknown".to_owned(),
                    },
                    komainu::DeviceAuthorizationRequest::default(),
                )
                .await;
            assert_eq!(komainu.device_authorization().is_enabled(), on);
            let error = response.expect_err("an unknown client");
            if on {
                assert!(
                    matches!(error, TokenError::InvalidClient { .. }),
                    "{error:?}"
                );
            } else {
                assert!(
                    matches!(error, TokenError::UnsupportedGrantType),
                    "{error:?}"
                );
            }
        }
    }

    #[test]
    fn signed_metadata_without_signing_is_reported() {
        use komainu::http::MetadataConfig;
        let error = builder()
            .with_metadata_config(MetadataConfig::new().with_signed_metadata(true))
            .build()
            .err()
            .unwrap();
        assert!(matches!(
            error,
            komainu::BuildError::SignedMetadataRequiresSigning
        ));
    }

    #[tokio::test]
    async fn csrf_cookie_lives_as_long_as_the_authorization_request() {
        let komainu = builder()
            .application_config(
                config().with_authorization_request_ttl(time::Duration::seconds(120)),
            )
            .build()
            .unwrap();
        let (client_id, _) = register(&komainu).await;
        let start = send(&komainu, get(&authorize_uri(&client_id), "")).await;
        assert!(
            start
                .cookie("komainu_csrf")
                .unwrap()
                .contains("Max-Age=120")
        );
    }

    struct Fixed;

    impl ScreenRenderer for Fixed {
        fn login(&self, _: &LoginScreen<'_>) -> Result<String, RenderError> {
            Ok("<p>custom login</p>".to_owned())
        }
        fn consent(&self, s: &ConsentScreen<'_>) -> Result<String, RenderError> {
            DefaultScreens.consent(s)
        }
        fn error(&self, s: &ErrorScreen<'_>) -> Result<String, RenderError> {
            DefaultScreens.error(s)
        }
        fn logged_out(&self, s: &LoggedOutScreen<'_>) -> Result<String, RenderError> {
            DefaultScreens.logged_out(s)
        }
    }

    #[tokio::test]
    async fn custom_screens_render_the_login_page() {
        let komainu = builder().screens(Arc::new(Fixed)).build().unwrap();
        let (client_id, _) = register(&komainu).await;
        let start = send(&komainu, get(&authorize_uri(&client_id), "")).await;
        let request_id = query_param(start.header("location"), "request_id");
        let csrf = start.cookie_value("komainu_csrf");
        let page = send(
            &komainu,
            get(
                &format!("/login?request_id={request_id}"),
                &format!("komainu_csrf={csrf}"),
            ),
        )
        .await;
        assert_eq!(page.status, StatusCode::OK);
        assert_eq!(page.body, "<p>custom login</p>");
    }

    #[tokio::test]
    async fn metadata_matches_the_served_document() {
        let komainu = builder().build().unwrap();
        let reply = send(&komainu, get("/.well-known/oauth-authorization-server", "")).await;
        assert_eq!(reply.status, StatusCode::OK);
        let served: serde_json::Value = serde_json::from_slice(reply.body.as_bytes()).unwrap();
        assert_eq!(served, serde_json::to_value(komainu.metadata()).unwrap());
        assert_eq!(served["issuer"], BASE);
    }

    #[tokio::test]
    async fn trusted_proxies_switch_overrides_application_client_certificates() {
        let methods = |komainu: &Komainu| {
            serde_json::to_value(komainu.metadata()).unwrap()["token_endpoint_auth_methods_supported"]
                .to_string()
        };
        let proxies = komainu::http::TrustedProxies::new(
            ["10.0.0.0/8"],
            komainu::http::ClientIpHeader::default(),
        )
        .unwrap();
        let on = HttpConfig::new(BASE)
            .unwrap()
            .with_trusted_proxies(proxies.clone().with_client_certificates(true));
        let komainu = builder().http_config(on).build().unwrap();
        assert!(methods(&komainu).contains("self_signed_tls_client_auth"));
        // The HTTP side wins even when the application configuration says otherwise.
        let off = HttpConfig::new(BASE).unwrap().with_trusted_proxies(proxies);
        let komainu = builder()
            .application_config(config().with_client_certificates(true))
            .http_config(off)
            .build()
            .unwrap();
        assert!(!methods(&komainu).contains("self_signed_tls_client_auth"));
    }

    #[tokio::test]
    async fn mtls_base_url_of_the_http_config_overrides_the_application_one() {
        let aliases = |komainu: &Komainu| {
            serde_json::to_value(komainu.metadata()).unwrap()["mtls_endpoint_aliases"].clone()
        };
        let proxies = komainu::http::TrustedProxies::new(
            ["10.0.0.0/8"],
            komainu::http::ClientIpHeader::default(),
        )
        .unwrap()
        .with_client_certificates(true);
        let http = HttpConfig::new(BASE)
            .unwrap()
            .with_trusted_proxies(proxies)
            .with_mtls_base_url("https://mtls.auth.example.com")
            .unwrap();
        let komainu = builder().http_config(http.clone()).build().unwrap();
        assert_eq!(
            aliases(&komainu)["token_endpoint"],
            "https://mtls.auth.example.com/token"
        );
        // The HTTP side wins, also when it has no alias.
        let plain = HttpConfig::new(BASE).unwrap().with_trusted_proxies(
            komainu::http::TrustedProxies::new(
                ["10.0.0.0/8"],
                komainu::http::ClientIpHeader::default(),
            )
            .unwrap()
            .with_client_certificates(true),
        );
        let komainu = builder()
            .application_config(
                config()
                    .with_client_certificates(true)
                    .with_mtls_base_url(Some("https://other.example.com".to_owned())),
            )
            .http_config(plain)
            .build()
            .unwrap();
        assert!(aliases(&komainu).is_null());
    }

    #[tokio::test]
    async fn default_application_config_enables_private_key_jwt_in_the_metadata() {
        let komainu = Komainu::builder()
            .store(InMemoryUnitOfWorkFactory::new())
            .clock(Arc::new(FixedClock::new(
                time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
            )))
            .random(Arc::new(SequenceRandom::default()))
            .password_hasher(Arc::new(PlainPasswordHasher))
            .http_config(HttpConfig::new(BASE).unwrap())
            .build()
            .unwrap();
        assert_eq!(komainu.metadata().issuer, BASE);
        let reply = komainu
            .router()
            .oneshot(
                Request::builder()
                    .uri("/.well-known/oauth-authorization-server")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reply.status(), StatusCode::OK);
        let bytes = reply.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(text.contains("private_key_jwt"), "{text}");
        assert!(text.contains("\"RS256\""), "{text}");
    }

    #[test]
    fn a_config_with_another_issuer_is_reported() {
        let error = builder()
            .application_config(ApplicationConfig::new("https://other.example.com"))
            .build()
            .err()
            .unwrap();
        assert!(matches!(error, komainu::BuildError::IssuerMismatch(_)));
    }
}

#[cfg(not(feature = "http"))]
#[test]
fn missing_application_config_is_reported() {
    let builder = Komainu::builder().store(InMemoryUnitOfWorkFactory::new());
    #[cfg(not(feature = "std"))]
    let builder = no_std_parts(builder);
    let error = builder.build().err().unwrap();
    assert!(matches!(error, BuildError::MissingApplicationConfig));
}

mod signing {
    use std::sync::Arc;

    use komainu::application::ApplicationConfig;
    use komainu::domain::GrantType;
    use komainu::{
        BuildError, Komainu, KomainuBuilder, SigningAlgorithm, SigningConfig, SigningPolicy,
    };
    use komainu_testkit::{InMemoryUnitOfWorkFactory, TestKeySealer};

    fn builder() -> KomainuBuilder {
        let builder = Komainu::builder().store(InMemoryUnitOfWorkFactory::new());
        #[cfg(not(feature = "std"))]
        let builder = super::no_std_parts(builder);
        #[cfg(feature = "http")]
        let builder = builder
            .http_config(komainu::http::HttpConfig::new("https://auth.example.com").unwrap());
        builder
    }

    fn signing() -> ApplicationConfig {
        ApplicationConfig::new("https://auth.example.com").with_signing(
            SigningConfig::new(vec![SigningAlgorithm::Es256], SigningPolicy::default()).unwrap(),
        )
    }

    #[test]
    fn signing_without_a_sealer_is_reported() {
        let error = builder()
            .application_config(signing())
            .build()
            .err()
            .unwrap();
        assert!(matches!(error, BuildError::MissingKeySealer));
    }

    #[test]
    fn invalid_config_is_reported() {
        let config = ApplicationConfig::new("https://auth.example.com")
            .with_disabled_grant_types([GrantType::AuthorizationCode].into());
        let error = builder().application_config(config).build().err().unwrap();
        assert!(matches!(error, BuildError::InvalidConfig(_)));
    }

    #[test]
    fn signing_with_a_sealer_exposes_the_service() {
        let komainu = builder()
            .application_config(signing())
            .key_sealer(Arc::new(TestKeySealer))
            .build()
            .unwrap();
        assert!(komainu.signing_keys().is_some());
        #[cfg(feature = "http")]
        assert_eq!(
            komainu.metadata().jwks_uri.as_deref(),
            Some("https://auth.example.com/jwks")
        );
    }

    #[test]
    fn without_signing_a_sealer_is_ignored() {
        let komainu = builder()
            .application_config(ApplicationConfig::new("https://auth.example.com"))
            .key_sealer(Arc::new(TestKeySealer))
            .build()
            .unwrap();
        assert!(komainu.signing_keys().is_none());
        #[cfg(feature = "http")]
        assert!(komainu.metadata().jwks_uri.is_none());
    }
}

#[cfg(all(feature = "http", feature = "reqwest"))]
mod metadata_document {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use komainu::Komainu;
    use komainu::application::{ApplicationConfig, ClientMetadataDocumentPolicy};
    use komainu::http::HttpConfig;
    use komainu_testkit::{
        FixedClock, InMemoryUnitOfWorkFactory, PlainPasswordHasher, SequenceRandom,
        StaticMetadataDocumentFetcher,
    };
    use tower::ServiceExt;

    const BASE: &str = "https://auth.example.com";
    // The default fetcher refuses loopback destinations, so this never leaves the machine.
    const LOCAL_CLIENT: &str = "https%3A%2F%2Flocalhost%2Fclient.json";

    fn builder(enabled: bool) -> komainu::KomainuBuilder {
        Komainu::builder()
            .store(InMemoryUnitOfWorkFactory::new())
            .application_config(
                ApplicationConfig::new(BASE)
                    .with_client_metadata_document(ClientMetadataDocumentPolicy::new(enabled)),
            )
            .clock(Arc::new(FixedClock::new(
                time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
            )))
            .random(Arc::new(SequenceRandom::default()))
            .password_hasher(Arc::new(PlainPasswordHasher))
            .http_config(HttpConfig::new(BASE).unwrap())
    }

    async fn authorize(komainu: &Komainu) -> (StatusCode, String) {
        let uri = format!(
            "/authorize?response_type=code&client_id={LOCAL_CLIENT}\
             &redirect_uri=https%3A%2F%2Fapp.example%2Fcb&state=xyz"
        );
        let response = komainu
            .router()
            .oneshot(Request::get(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        (parts.status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[test]
    fn the_metadata_advertises_support_only_when_enabled() {
        let off = builder(false).build().unwrap();
        assert!(!off.metadata().client_id_metadata_document_supported);
        let on = builder(true).build().unwrap();
        assert!(on.metadata().client_id_metadata_document_supported);
    }

    #[tokio::test]
    async fn enabled_without_a_fetcher_uses_the_reqwest_fetcher() {
        // The reqwest fetcher refuses `localhost` (SSRF guard), which is a terminal failure:
        // "could not be verified". Without any fetcher the build would fail
        // (`MissingMetadataDocumentFetcher`).
        let komainu = builder(true).build().unwrap();
        let (status, body) = authorize(&komainu).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("could not be verified"), "{body}");

        let disabled = builder(false).build().unwrap();
        let (status, body) = authorize(&disabled).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!body.contains("could not be verified"), "{body}");
    }

    #[tokio::test]
    async fn a_given_fetcher_replaces_the_default() {
        let fetcher = StaticMetadataDocumentFetcher::new();
        let komainu = builder(true)
            .with_metadata_document_fetcher(Arc::new(fetcher.clone()))
            .build()
            .unwrap();
        let (status, _) = authorize(&komainu).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let url =
            komainu::domain::ClientId::try_new("https://localhost/client.json".to_owned()).unwrap();
        assert_eq!(fetcher.calls(&url), 1);
    }
}

#[cfg(not(feature = "reqwest"))]
mod metadata_document_without_reqwest {
    use std::sync::Arc;

    use komainu::application::{ApplicationConfig, ClientMetadataDocumentPolicy};
    use komainu::{
        BuildError, Komainu, KomainuBuilder, SigningAlgorithm, SigningConfig, SigningPolicy,
    };
    use komainu_testkit::{InMemoryUnitOfWorkFactory, StaticMetadataDocumentFetcher};

    fn builder(enabled: bool) -> KomainuBuilder {
        let builder = Komainu::builder()
            .store(InMemoryUnitOfWorkFactory::new())
            .application_config(
                ApplicationConfig::new("https://auth.example.com")
                    .with_client_metadata_document(ClientMetadataDocumentPolicy::new(enabled)),
            );
        #[cfg(not(feature = "std"))]
        let builder = super::no_std_parts(builder);
        #[cfg(feature = "http")]
        let builder = builder
            .http_config(komainu::http::HttpConfig::new("https://auth.example.com").unwrap());
        builder
    }

    #[test]
    fn enabled_without_a_fetcher_is_a_build_error() {
        let error = builder(true).build().err().unwrap();
        assert!(matches!(error, BuildError::MissingMetadataDocumentFetcher));
        assert_eq!(
            error.to_string(),
            "a metadata document fetcher is required when client ID metadata documents are enabled; \
             enable the `reqwest` feature or call KomainuBuilder::with_metadata_document_fetcher"
        );
    }

    #[test]
    fn enabled_with_a_fetcher_builds_and_advertises() {
        let result = builder(true)
            .with_metadata_document_fetcher(Arc::new(StaticMetadataDocumentFetcher::new()))
            .build();
        assert!(result.is_ok());
        #[cfg(feature = "http")]
        assert!(
            result
                .ok()
                .unwrap()
                .metadata()
                .client_id_metadata_document_supported
        );
    }

    #[test]
    fn disabled_without_a_fetcher_builds() {
        let result = builder(false).build();
        assert!(result.is_ok());
        #[cfg(feature = "http")]
        assert!(
            !result
                .ok()
                .unwrap()
                .metadata()
                .client_id_metadata_document_supported
        );
    }

    #[test]
    fn metadata_document_check_comes_before_the_sealer_check() {
        let config = ApplicationConfig::new("https://auth.example.com")
            .with_client_metadata_document(ClientMetadataDocumentPolicy::new(true))
            .with_signing(
                SigningConfig::new(vec![SigningAlgorithm::Es256], SigningPolicy::default())
                    .unwrap(),
            );
        let error = builder(true)
            .application_config(config)
            .build()
            .err()
            .unwrap();
        assert!(matches!(error, BuildError::MissingMetadataDocumentFetcher));
    }
}

mod authorization_details {
    use std::sync::Arc;

    use komainu::application::{
        ApplicationConfig, AuthorizationDetailTypeDefinition, ClientMetadataDocumentPolicy,
        ConfiguredAuthorizationDetailsPolicy, RegistrationMode, RegistrationPolicy,
    };
    use komainu::domain::AuthorizationDetailType;
    use komainu::{BuildError, Komainu, KomainuBuilder};
    use komainu_testkit::InMemoryUnitOfWorkFactory;

    fn kind(value: &str) -> AuthorizationDetailType {
        AuthorizationDetailType::try_new(value).unwrap()
    }

    fn definition(value: &str) -> AuthorizationDetailTypeDefinition {
        AuthorizationDetailTypeDefinition {
            detail_type: kind(value),
            description: "described".to_owned(),
        }
    }

    fn builder() -> KomainuBuilder {
        let builder = Komainu::builder().store(InMemoryUnitOfWorkFactory::new());
        #[cfg(not(feature = "std"))]
        let builder = super::no_std_parts(builder);
        #[cfg(feature = "http")]
        let builder = builder
            .http_config(komainu::http::HttpConfig::new("https://auth.example.com").unwrap());
        builder
    }

    fn config() -> ApplicationConfig {
        ApplicationConfig::new("https://auth.example.com")
            .with_authorization_details_types(vec![definition("payment")])
    }

    fn unsupported(error: Option<BuildError>) -> String {
        match error {
            Some(BuildError::UnsupportedAuthorizationDetailsType(value)) => value,
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn allowed_types_within_the_configured_types_build() {
        let config = config()
            .with_registration(
                RegistrationPolicy::new(RegistrationMode::Open)
                    .with_allowed_authorization_details_types(vec![kind("payment")]),
            )
            .with_client_metadata_document(
                ClientMetadataDocumentPolicy::new(false)
                    .with_allowed_authorization_details_types(Vec::new()),
            );
        builder().application_config(config).build().unwrap();
    }

    #[test]
    fn unsupported_registration_type_is_rejected() {
        let config = config().with_registration(
            RegistrationPolicy::new(RegistrationMode::Open)
                .with_allowed_authorization_details_types(vec![kind("payment"), kind("other")]),
        );
        let error = builder().application_config(config).build().err();
        assert_eq!(unsupported(error), "other");
    }

    #[test]
    fn unsupported_client_metadata_document_type_is_rejected() {
        let config = config().with_client_metadata_document(
            ClientMetadataDocumentPolicy::new(false)
                .with_allowed_authorization_details_types(vec![kind("other")]),
        );
        let error = builder().application_config(config).build().err();
        assert_eq!(unsupported(error), "other");
    }

    #[test]
    fn a_given_policy_replaces_the_configured_types() {
        let policy = Arc::new(ConfiguredAuthorizationDetailsPolicy::new(vec![definition(
            "other",
        )]));
        let config = config().with_registration(
            RegistrationPolicy::new(RegistrationMode::Open)
                .with_allowed_authorization_details_types(vec![kind("other")]),
        );
        builder()
            .application_config(config.clone())
            .authorization_details_policy(policy)
            .build()
            .unwrap();
        // Without it, "other" is not among the configured types.
        let error = builder().application_config(config).build().err();
        assert_eq!(unsupported(error), "other");
    }
}

mod extensions {
    use std::sync::Arc;

    use komainu::application::ClientAuthVerified;
    use komainu::application::port::BoxFuture;
    use komainu::{
        BuildError, ClientAuthRejection, ClientAuthRequest, CredentialNames, ExtensionClientAuth,
        ExtensionGrant, ExtensionGrantRequest, GrantDecision, GrantRejection, Komainu,
        PresentedClientCredentials,
    };
    use komainu_testkit::InMemoryUnitOfWorkFactory;

    struct Grant(&'static str);
    impl ExtensionGrant for Grant {
        fn grant_type(&self) -> &str {
            self.0
        }
        fn handle<'a>(
            &'a self,
            _: ExtensionGrantRequest<'a>,
        ) -> BoxFuture<'a, Result<GrantDecision, GrantRejection>> {
            Box::pin(async { Err(GrantRejection::InvalidGrant) })
        }
    }

    struct Auth(&'static str);
    impl ExtensionClientAuth for Auth {
        fn method(&self) -> &str {
            self.0
        }
        fn credential_names(&self) -> CredentialNames {
            CredentialNames::default()
        }
        fn identify(&self, _: &PresentedClientCredentials) -> Option<String> {
            None
        }
        fn verify<'a>(
            &'a self,
            _: ClientAuthRequest<'a>,
        ) -> BoxFuture<'a, Result<ClientAuthVerified, ClientAuthRejection>> {
            Box::pin(async { Ok(ClientAuthVerified::new()) })
        }
    }

    fn builder() -> komainu::KomainuBuilder {
        let builder = Komainu::builder().store(InMemoryUnitOfWorkFactory::new());
        #[cfg(feature = "http")]
        let builder = builder
            .http_config(komainu::http::HttpConfig::new("https://auth.example.com").unwrap());
        #[cfg(not(feature = "std"))]
        let builder = {
            use komainu_testkit::{FixedClock, PlainPasswordHasher, SequenceRandom};
            builder
                .clock(Arc::new(FixedClock::new(time::OffsetDateTime::UNIX_EPOCH)))
                .random(Arc::new(SequenceRandom::default()))
                .password_hasher(Arc::new(PlainPasswordHasher))
        };
        builder
    }

    fn invalid(b: komainu::KomainuBuilder) -> bool {
        matches!(b.build().err(), Some(BuildError::InvalidExtension { .. }))
    }

    #[test]
    fn valid_extensions_build() {
        let b = builder()
            .grant_handler(Arc::new(Grant("urn:example:grant:a")))
            .client_auth_method(Arc::new(Auth("attest_jwt")));
        assert!(b.build().is_ok());
    }

    #[test]
    fn invalid_extensions_are_refused() {
        assert!(invalid(
            builder().grant_handler(Arc::new(Grant("refresh_token")))
        ));
        assert!(invalid(
            builder().grant_handler(Arc::new(Grant("not a uri")))
        ));
        assert!(invalid(builder().grant_handler(Arc::new(Grant("plain")))));
        assert!(invalid(builder().grant_handler(Arc::new(Grant(
            "urn:ietf:params:oauth:grant-type:pre-authorized_code"
        )))));
        assert!(invalid(
            builder()
                .grant_handler(Arc::new(Grant("urn:example:grant:a")))
                .grant_handler(Arc::new(Grant("urn:example:grant:a")))
        ));
        assert!(invalid(
            builder().client_auth_method(Arc::new(Auth("none")))
        ));
        assert!(invalid(
            builder()
                .client_auth_method(Arc::new(Auth("a")))
                .client_auth_method(Arc::new(Auth("a")))
        ));
    }

    /// Claims the given credential names.
    struct Names(
        &'static str,
        &'static [&'static str],
        &'static [&'static str],
    );
    impl ExtensionClientAuth for Names {
        fn method(&self) -> &str {
            self.0
        }
        fn credential_names(&self) -> CredentialNames {
            CredentialNames::new(
                self.1.iter().map(|s| (*s).to_owned()).collect(),
                self.2.iter().map(|s| (*s).to_owned()).collect(),
            )
        }
        fn identify(&self, _: &PresentedClientCredentials) -> Option<String> {
            None
        }
        fn verify<'a>(
            &'a self,
            _: ClientAuthRequest<'a>,
        ) -> BoxFuture<'a, Result<ClientAuthVerified, ClientAuthRejection>> {
            Box::pin(async { Ok(ClientAuthVerified::new()) })
        }
    }

    #[test]
    fn credential_names_of_builtin_methods_are_refused() {
        assert!(invalid(builder().client_auth_method(Arc::new(Names(
            "m",
            &[],
            &["client_secret"]
        )))));
        assert!(invalid(builder().client_auth_method(Arc::new(Names(
            "m",
            &["Authorization"],
            &[]
        )))));
    }
}
