//! Acceptance tests of `GET /.well-known/oauth-authorization-server` (RFC 8414).

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{Harness, app_config, get};
use komainu_http::HttpConfig;
use komainu_testkit::TestEnv;
use serde_json::{Value, json};

const PATH: &str = "/.well-known/oauth-authorization-server";

fn json_body(body: &str) -> Value {
    serde_json::from_slice::<Value>(body.as_bytes()).unwrap()
}

fn request(method: &str) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(PATH)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn serves_the_document_with_headers() {
    let harness = Harness::from_config(
        TestEnv::new(app_config().with_allow_public_clients(true)),
        HttpConfig::new(common::BASE).unwrap(),
    );
    let reply = harness.send(get(PATH, "")).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.header("content-type"),
        Some("application/json;charset=UTF-8")
    );
    assert_eq!(reply.header("access-control-allow-origin"), Some("*"));
    assert_eq!(reply.header("cache-control"), Some("public, max-age=3600"));
    assert!(reply.header("pragma").is_none());
    let expected = json!({
        "issuer": "https://auth.example.com",
        "authorization_endpoint": "https://auth.example.com/authorize",
        "token_endpoint": "https://auth.example.com/token",
        "revocation_endpoint": "https://auth.example.com/revoke",
        "introspection_endpoint": "https://auth.example.com/introspect",
        "pushed_authorization_request_endpoint": "https://auth.example.com/par",
        "require_pushed_authorization_requests": false,
        "require_signed_request_object": false,
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": [
            "authorization_code",
            "client_credentials",
            "refresh_token",
            "urn:ietf:params:oauth:grant-type:jwt-bearer"
        ],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "private_key_jwt", "none"],
        "token_endpoint_auth_signing_alg_values_supported": ["RS256", "ES256"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "private_key_jwt", "none"],
        "revocation_endpoint_auth_signing_alg_values_supported": ["RS256", "ES256"],
        "introspection_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "private_key_jwt"],
        "introspection_endpoint_auth_signing_alg_values_supported": ["RS256", "ES256"],
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
        "dpop_signing_alg_values_supported": ["ES256", "RS256"],
        "request_object_signing_alg_values_supported": ["RS256", "ES256"],
        "scopes_supported": ["read", "write"]
    });
    assert_eq!(json_body(&reply.body), expected);
    let with_query = harness.send(get(&format!("{PATH}?foo=bar"), "")).await;
    assert_eq!(with_query.status, StatusCode::OK);
    assert_eq!(json_body(&with_query.body), expected);
}

/// A harness whose application configuration is `app`.
fn harness_for(app: komainu_application::ApplicationConfig) -> Harness {
    Harness::from_config(TestEnv::new(app), HttpConfig::new(common::BASE).unwrap())
}

#[tokio::test]
async fn certificate_bound_tokens_and_aliases_follow_client_certificates() {
    // F-9, F-10: certificates and an alias base URL.
    let on = harness_for(
        app_config()
            .with_client_certificates(true)
            .with_mtls_base_url(Some("https://mtls.auth.example.com".to_owned())),
    );
    let body = json_body(&on.send(get(PATH, "")).await.body);
    assert_eq!(body["tls_client_certificate_bound_access_tokens"], true);
    assert_eq!(
        body["mtls_endpoint_aliases"],
        json!({
            "token_endpoint": "https://mtls.auth.example.com/token",
            "revocation_endpoint": "https://mtls.auth.example.com/revoke",
            "introspection_endpoint": "https://mtls.auth.example.com/introspect",
            "pushed_authorization_request_endpoint": "https://mtls.auth.example.com/par",
        })
    );
    // The members come right after `dpop_signing_alg_values_supported`.
    let raw = on.send(get(PATH, "")).await.body;
    let at = |name: &str| raw.find(&format!("\"{name}\"")).unwrap();
    assert!(
        at("dpop_signing_alg_values_supported") < at("tls_client_certificate_bound_access_tokens")
    );
    assert!(at("tls_client_certificate_bound_access_tokens") < at("mtls_endpoint_aliases"));
    assert!(at("mtls_endpoint_aliases") < at("request_object_signing_alg_values_supported"));

    // Certificates without an alias.
    let plain = harness_for(app_config().with_client_certificates(true));
    let body = json_body(&plain.send(get(PATH, "")).await.body);
    assert_eq!(body["tls_client_certificate_bound_access_tokens"], true);
    assert!(body.get("mtls_endpoint_aliases").is_none());

    // No certificates: neither member, also when an alias is configured.
    for app in [
        app_config(),
        app_config().with_mtls_base_url(Some("https://mtls.auth.example.com".to_owned())),
    ] {
        let body = json_body(&harness_for(app).send(get(PATH, "")).await.body);
        assert!(
            body.get("tls_client_certificate_bound_access_tokens")
                .is_none()
        );
        assert!(body.get("mtls_endpoint_aliases").is_none());
    }
}

#[tokio::test]
async fn device_authorization_endpoint_is_published_while_the_flow_is_on() {
    const URN: &str = "urn:ietf:params:oauth:grant-type:device_code";
    let base = || {
        app_config()
            .with_client_certificates(true)
            .with_mtls_base_url(Some("https://mtls.auth.example.com".to_owned()))
    };
    let off = harness_for(base());
    let off_body = json_body(&off.send(get(PATH, "")).await.body);
    let mut config = base();
    config.device_authorization = Some(komainu_application::DeviceAuthorizationConfig::new());
    let on = harness_for(config);
    let mut body = json_body(&on.send(get(PATH, "")).await.body);

    assert_eq!(
        body["device_authorization_endpoint"],
        format!("{}/device_authorization", common::BASE)
    );
    assert_eq!(
        body["mtls_endpoint_aliases"]["device_authorization_endpoint"],
        "https://mtls.auth.example.com/device_authorization"
    );
    let grants = body["grant_types_supported"].as_array_mut().unwrap();
    assert!(grants.iter().any(|g| g == URN));
    // Apart from these three, the document is the one without the flow.
    grants.retain(|g| g != URN);
    let members = body.as_object_mut().unwrap();
    members.remove("device_authorization_endpoint");
    members["mtls_endpoint_aliases"]
        .as_object_mut()
        .unwrap()
        .remove("device_authorization_endpoint");
    assert_eq!(body, off_body);
}

#[tokio::test]
async fn issuer_keeps_the_path_of_public_base_url() {
    let mut config = app_config();
    config.issuer = "https://example.com/auth".to_owned();
    let harness = Harness::from_config(
        TestEnv::new(config),
        HttpConfig::new("https://example.com/auth").unwrap(),
    );
    let body = json_body(&harness.send(get(PATH, "")).await.body);
    assert_eq!(body["issuer"], "https://example.com/auth");
    assert_eq!(
        body["authorization_endpoint"],
        "https://example.com/auth/authorize"
    );
    assert_eq!(body["token_endpoint"], "https://example.com/auth/token");
    assert_eq!(
        body["revocation_endpoint"],
        "https://example.com/auth/revoke"
    );
    assert_eq!(
        body["introspection_endpoint"],
        "https://example.com/auth/introspect"
    );
}

#[tokio::test]
async fn public_clients_are_off_by_default() {
    let harness = Harness::new();
    let body = json_body(&harness.send(get(PATH, "")).await.body);
    let methods = json!([
        "client_secret_basic",
        "client_secret_post",
        "private_key_jwt"
    ]);
    assert_eq!(body["token_endpoint_auth_methods_supported"], methods);
    assert_eq!(body["revocation_endpoint_auth_methods_supported"], methods);
    assert_eq!(
        body["introspection_endpoint_auth_methods_supported"],
        methods
    );
}

#[tokio::test]
async fn scopes_key_is_absent_without_scopes() {
    let harness = Harness::from_config(
        TestEnv::new(komainu_application::ApplicationConfig::new(common::BASE)),
        HttpConfig::new(common::BASE).unwrap(),
    );
    let body = json_body(&harness.send(get(PATH, "")).await.body);
    assert!(body.get("scopes_supported").is_none());
}

#[tokio::test]
async fn authorization_details_types_are_published_only_when_supported() {
    use komainu_application::AuthorizationDetailTypeDefinition;
    use komainu_domain::AuthorizationDetailType;

    let harness = Harness::new();
    let body = json_body(&harness.send(get(PATH, "")).await.body);
    assert!(body.get("authorization_details_types_supported").is_none());

    let definition = |name: &str| AuthorizationDetailTypeDefinition {
        detail_type: AuthorizationDetailType::try_new(name).unwrap(),
        description: "A type".to_owned(),
    };
    let harness = Harness::from_config(
        TestEnv::new(
            app_config()
                .with_authorization_details_types(vec![definition("payment"), definition("file")]),
        ),
        HttpConfig::new(common::BASE).unwrap(),
    );
    let body = json_body(&harness.send(get(PATH, "")).await.body);
    assert_eq!(
        body["authorization_details_types_supported"],
        json!(["payment", "file"])
    );
    assert_eq!(
        serde_json::to_value(harness.state.metadata()).unwrap(),
        body
    );
}

#[tokio::test]
async fn post_is_not_allowed_and_head_has_no_body() {
    let harness = Harness::new();
    let post = harness.send(request("POST")).await;
    assert_eq!(post.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(post.header("access-control-allow-origin").is_none());
    assert!(post.header("cache-control").is_none());

    let head = harness.send(request("HEAD")).await;
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(head.header("access-control-allow-origin"), Some("*"));
    assert_eq!(head.header("cache-control"), Some("public, max-age=3600"));
    assert_eq!(
        head.header("content-type"),
        Some("application/json;charset=UTF-8")
    );
    assert!(head.body.is_empty());
}

#[tokio::test]
async fn rust_value_equals_the_served_body() {
    let harness = Harness::new();
    let body = json_body(&harness.send(get(PATH, "")).await.body);
    assert_eq!(
        serde_json::to_value(harness.state.metadata()).unwrap(),
        body
    );
}

// ---- MetadataConfig ----

mod config {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use common::{BASE, ctx};
    use komainu_application::{
        Clock, RegistrationMode, RegistrationPolicy, RegistrationService, SigningConfig,
    };
    use komainu_domain::{SigningAlgorithm, SigningPolicy};
    use komainu_http::{MetadataConfig, MetadataConfigError, Url};
    use komainu_jose::JwkSet;
    use komainu_jose::jws::{self, VerifyOptions};
    use time::Duration;

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn harness_with(config: MetadataConfig) -> Harness {
        let harness = Harness::new();
        let state = harness.state.clone().with_metadata_config(config);
        Harness {
            router: komainu_http::router(state.clone()),
            state,
            ..harness
        }
    }

    fn signing_harness(config: MetadataConfig) -> Harness {
        signing_harness_for(app_config(), config)
    }

    fn signing_harness_for(
        app: komainu_application::ApplicationConfig,
        config: MetadataConfig,
    ) -> Harness {
        let signing =
            SigningConfig::new(vec![SigningAlgorithm::Es256], SigningPolicy::default()).unwrap();
        let env = TestEnv::new(app).with_signing(signing);
        let service = env.deps.signing_keys.clone().unwrap();
        let harness = Harness::from_config(env, HttpConfig::new(BASE).unwrap());
        let state = harness
            .state
            .clone()
            .with_signing_keys(service)
            .with_metadata_config(config);
        Harness {
            router: komainu_http::router(state.clone()),
            state,
            ..harness
        }
    }

    async fn activate(h: &Harness) {
        h.env
            .deps
            .signing_keys
            .clone()
            .unwrap()
            .rotate_due(&ctx())
            .await
            .unwrap();
    }

    fn signed_config() -> MetadataConfig {
        MetadataConfig::new().with_signed_metadata(true)
    }

    fn header_of(jwt: &str) -> Value {
        let part = jwt.split('.').next().unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    }

    async fn verified_claims(h: &Harness, jwt: &str) -> Value {
        let jwks = h.send(get("/jwks", "")).await;
        let keys = JwkSet::from_json(&jwks.body).unwrap();
        let verified = jws::verify(jwt, keys.keys(), &VerifyOptions::new()).unwrap();
        serde_json::from_slice(&verified.payload).unwrap()
    }

    async fn body_of(h: &Harness) -> Value {
        json_body(&h.send(get(PATH, "")).await.body)
    }

    #[tokio::test]
    async fn url_members_are_published_and_others_are_absent() {
        let config = MetadataConfig::new()
            .with_service_documentation(url("https://docs.example.com/"))
            .unwrap()
            .with_op_policy_uri(url("http://example.com/policy"))
            .unwrap()
            .with_op_tos_uri(url("https://example.com/tos"))
            .unwrap();
        let body = body_of(&harness_with(config)).await;
        assert_eq!(body["service_documentation"], "https://docs.example.com/");
        assert_eq!(body["op_policy_uri"], "http://example.com/policy");
        assert_eq!(body["op_tos_uri"], "https://example.com/tos");
        let plain = body_of(&harness_with(MetadataConfig::new())).await;
        for key in [
            "service_documentation",
            "op_policy_uri",
            "op_tos_uri",
            "ui_locales_supported",
        ] {
            assert!(plain.get(key).is_none(), "{key}");
        }
    }

    #[test]
    fn non_http_urls_are_rejected() {
        for bad in ["ftp://example.com/", "mailto:a@example.com"] {
            assert_eq!(
                MetadataConfig::new().with_service_documentation(url(bad)),
                Err(MetadataConfigError::InvalidDocumentUrl)
            );
            assert_eq!(
                MetadataConfig::new().with_op_policy_uri(url(bad)),
                Err(MetadataConfigError::InvalidDocumentUrl)
            );
            assert_eq!(
                MetadataConfig::new().with_op_tos_uri(url(bad)),
                Err(MetadataConfigError::InvalidDocumentUrl)
            );
        }
    }

    #[tokio::test]
    async fn ui_locales_keep_order_and_case_and_empty_omits() {
        let config = MetadataConfig::new()
            .with_ui_locales_supported(["ja", "en-US"])
            .unwrap();
        assert_eq!(
            body_of(&harness_with(config)).await["ui_locales_supported"],
            json!(["ja", "en-US"])
        );
        let empty = MetadataConfig::new()
            .with_ui_locales_supported(Vec::<String>::new())
            .unwrap();
        assert!(
            body_of(&harness_with(empty))
                .await
                .get("ui_locales_supported")
                .is_none()
        );
    }

    #[test]
    fn language_tags_are_checked() {
        for ok in ["ja", "en-US", "zh-Hant-TW", "sr-Latn", "de-CH-1996"] {
            assert!(
                MetadataConfig::new()
                    .with_ui_locales_supported([ok])
                    .is_ok(),
                "{ok}"
            );
        }
        for bad in [
            "",
            "j",
            "ja_JP",
            "123",
            "ja-",
            "-ja",
            "ja--JP",
            "en-abcdefghi",
        ] {
            assert_eq!(
                MetadataConfig::new().with_ui_locales_supported([bad]),
                Err(MetadataConfigError::InvalidUiLocale(bad.to_owned())),
                "{bad}"
            );
        }
        assert_eq!(
            MetadataConfig::new().with_ui_locales_supported(["en-US", "en-us"]),
            Err(MetadataConfigError::DuplicateUiLocale("en-us".to_owned()))
        );
        assert_eq!(
            MetadataConfig::new().with_ui_locales_supported(["en", "ja_JP", "EN"]),
            Err(MetadataConfigError::InvalidUiLocale("ja_JP".to_owned()))
        );
    }

    #[tokio::test]
    async fn scopes_can_be_hidden_and_shown_again() {
        let hidden = harness_with(MetadataConfig::new().with_publish_scopes(false));
        assert!(body_of(&hidden).await.get("scopes_supported").is_none());
        let shown = hidden
            .state
            .clone()
            .with_metadata_config(MetadataConfig::new());
        assert_eq!(shown.metadata().scopes_supported, ["read", "write"]);
        assert_eq!(
            body_of(&harness_with(MetadataConfig::new())).await["scopes_supported"],
            json!(["read", "write"])
        );
    }

    #[tokio::test]
    async fn signed_metadata_carries_the_certificate_members() {
        let app = app_config()
            .with_client_certificates(true)
            .with_mtls_base_url(Some("https://mtls.auth.example.com".to_owned()));
        let h = signing_harness_for(app, signed_config());
        activate(&h).await;
        let body = json_body(&h.send(get(PATH, "")).await.body);
        let jwt = body["signed_metadata"].as_str().unwrap();
        let claims = verified_claims(&h, jwt).await;
        assert_eq!(claims["tls_client_certificate_bound_access_tokens"], true);
        assert_eq!(
            claims["mtls_endpoint_aliases"],
            body["mtls_endpoint_aliases"]
        );
        assert_eq!(
            claims["mtls_endpoint_aliases"]["token_endpoint"],
            "https://mtls.auth.example.com/token"
        );
    }

    #[tokio::test]
    async fn signed_metadata_verifies_and_is_reused_until_rotation() {
        let h = signing_harness(signed_config());
        activate(&h).await;
        let first = h.send(get(PATH, "")).await;
        assert_eq!(first.header("cache-control"), Some("public, max-age=3600"));
        let body = json_body(&first.body);
        let jwt = body["signed_metadata"].as_str().unwrap().to_owned();
        // The last member of the body.
        assert!(
            first
                .body
                .trim_end_matches('}')
                .ends_with(&format!("\"signed_metadata\":\"{jwt}\""))
        );
        let header = header_of(&jwt);
        assert_eq!(header["alg"], "ES256");
        assert!(header.get("typ").is_none());
        let claims = verified_claims(&h, &jwt).await;
        let mut expected = body.clone();
        expected.as_object_mut().unwrap().remove("signed_metadata");
        let mut claims_rest = claims.clone();
        let claims_obj = claims_rest.as_object_mut().unwrap();
        assert_eq!(claims_obj.remove("iss").unwrap(), BASE);
        assert_eq!(
            claims_obj.remove("iat").unwrap().as_i64().unwrap(),
            h.env.clock.now().unix_timestamp()
        );
        assert!(claims_obj.get("exp").is_none() && claims_obj.get("aud").is_none());
        // `issuer` stays among the members.
        assert_eq!(claims_rest, expected);

        let second = json_body(&h.send(get(PATH, "")).await.body);
        assert_eq!(second["signed_metadata"], jwt);

        h.env.clock.advance(Duration::seconds(120));
        let service = h.env.deps.signing_keys.clone().unwrap();
        service
            .rotate_now(&ctx(), SigningAlgorithm::Es256)
            .await
            .unwrap();
        let third = json_body(&h.send(get(PATH, "")).await.body);
        let new_jwt = third["signed_metadata"].as_str().unwrap();
        assert_ne!(header_of(new_jwt)["kid"], header["kid"]);
        let new_claims = verified_claims(&h, new_jwt).await;
        assert_eq!(
            new_claims["iat"].as_i64().unwrap(),
            h.env.clock.now().unix_timestamp()
        );
    }

    #[tokio::test]
    async fn signing_failure_still_answers_without_the_member() {
        let h = signing_harness(signed_config());
        let reply = h.send(get(PATH, "")).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.header("cache-control"), Some("no-store"));
        assert_eq!(reply.header("pragma"), Some("no-cache"));
        assert_eq!(reply.header("access-control-allow-origin"), Some("*"));
        assert_eq!(
            reply.header("content-type"),
            Some("application/json;charset=UTF-8")
        );
        let body = json_body(&reply.body);
        assert!(body.get("signed_metadata").is_none());
        assert_eq!(body, serde_json::to_value(h.state.metadata()).unwrap());
    }

    #[tokio::test]
    async fn store_failure_after_signing_reuses_the_last_signature() {
        let h = signing_harness(signed_config());
        activate(&h).await;
        let first = json_body(&h.send(get(PATH, "")).await.body);
        h.env.clock.advance(Duration::seconds(61));
        h.env.store.fail_next();
        let reply = h.send(get(PATH, "")).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.header("cache-control"), Some("public, max-age=3600"));
        assert!(reply.header("pragma").is_none());
        assert_eq!(
            json_body(&reply.body)["signed_metadata"],
            first["signed_metadata"]
        );
    }

    #[tokio::test]
    async fn disabled_signing_is_not_attempted() {
        let h = signing_harness(MetadataConfig::new());
        let reply = h.send(get(PATH, "")).await;
        assert_eq!(reply.header("cache-control"), Some("public, max-age=3600"));
        assert!(json_body(&reply.body).get("signed_metadata").is_none());
        // Enabled without signing keys: never added.
        let plain = harness_with(signed_config());
        let reply = plain.send(get(PATH, "")).await;
        assert_eq!(reply.header("cache-control"), Some("public, max-age=3600"));
        assert!(json_body(&reply.body).get("signed_metadata").is_none());
    }

    async fn assert_same_as_route(h: &Harness) {
        let direct = h.state.metadata_response().await;
        let routed = h.send(get(PATH, "")).await;
        assert_eq!(direct.status(), routed.status);
        for name in [
            "content-type",
            "cache-control",
            "access-control-allow-origin",
            "pragma",
        ] {
            assert_eq!(
                direct.headers().get(name).and_then(|v| v.to_str().ok()),
                routed.header(name),
                "{name}"
            );
        }
        let bytes = http_body_util::BodyExt::collect(direct.into_body())
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(String::from_utf8(bytes.to_vec()).unwrap(), routed.body);
    }

    #[tokio::test]
    async fn metadata_response_equals_the_route() {
        assert_same_as_route(&Harness::new()).await;
        let signed = signing_harness(signed_config());
        assert_same_as_route(&signed).await; // no key: failure shape
        activate(&signed).await;
        assert_same_as_route(&signed).await;
    }

    #[tokio::test]
    async fn the_order_of_with_methods_does_not_matter() {
        let config = MetadataConfig::new()
            .with_signed_metadata(true)
            .with_publish_scopes(false)
            .with_ui_locales_supported(["ja"])
            .unwrap();
        let build = |config_first: bool| {
            let signing =
                SigningConfig::new(vec![SigningAlgorithm::Es256], SigningPolicy::default())
                    .unwrap();
            let env = TestEnv::new(
                app_config().with_registration(RegistrationPolicy::new(RegistrationMode::Open)),
            )
            .with_signing(signing);
            let service = env.deps.signing_keys.clone().unwrap();
            let registration = RegistrationService::new(env.deps.clone());
            let harness = Harness::from_config(env, HttpConfig::new(BASE).unwrap());
            let mut state = harness.state.clone();
            if config_first {
                state = state.with_metadata_config(config.clone());
            }
            state = state
                .with_signing_keys(service)
                .with_registration(registration)
                .with_client_metadata_document(true);
            if !config_first {
                state = state.with_metadata_config(config.clone());
            }
            Harness {
                router: komainu_http::router(state.clone()),
                state,
                ..harness
            }
        };
        let (first, last) = (build(true), build(false));
        assert_eq!(first.state.metadata(), last.state.metadata());
        assert!(first.state.metadata().registration_endpoint.is_some());
        assert!(first.state.metadata().client_id_metadata_document_supported);
        for h in [&first, &last] {
            activate(h).await;
        }
        let (a, b) = (body_of(&first).await, body_of(&last).await);
        assert!(a.get("signed_metadata").is_some() && b.get("signed_metadata").is_some());
        let strip = |mut v: Value| {
            v.as_object_mut().unwrap().remove("signed_metadata");
            v
        };
        assert_eq!(strip(a), strip(b));
    }
}

#[tokio::test]
async fn par_requirement_is_published_from_the_configuration() {
    let harness = Harness::from_config(
        TestEnv::new(app_config().with_require_pushed_authorization_requests(true)),
        HttpConfig::new(common::BASE).unwrap(),
    );
    let body = json_body(&harness.send(get(PATH, "")).await.body);
    assert_eq!(body["require_pushed_authorization_requests"], true);
    assert_eq!(
        body["pushed_authorization_request_endpoint"],
        "https://auth.example.com/par"
    );
}

#[tokio::test]
async fn signed_request_object_requirement_is_published_from_the_configuration() {
    let harness = Harness::from_config(
        TestEnv::new(app_config().with_require_signed_request_object(true)),
        HttpConfig::new(common::BASE).unwrap(),
    );
    let body = json_body(&harness.send(get(PATH, "")).await.body);
    assert_eq!(body["require_signed_request_object"], true);
    assert_eq!(
        body["request_object_signing_alg_values_supported"],
        json!(["RS256", "ES256"])
    );
}
