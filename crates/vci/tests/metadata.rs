use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use komainu_vci::{
    ClaimDescription, ClaimDisplay, ClaimPathElement, ConfigurationError, CredentialConfiguration,
    CredentialDisplay, CredentialIssuerMetadata, CredentialSigningAlg, DisplayError, IssuerDisplay,
    Logo, MetadataError, NonceIssuer, NonceKey, Url,
};
use tower::ServiceExt;

const EXPECTED: &str = r##"{
  "credential_issuer": "https://issuer.example",
  "authorization_servers": ["https://auth.example"],
  "credential_endpoint": "https://issuer.example/credential",
  "nonce_endpoint": "https://issuer.example/nonce",
  "display": [{"name": "Example Issuer", "locale": "en-US", "logo": {"uri": "https://issuer.example/logo.png", "alt_text": "Example logo"}}],
  "credential_configurations_supported": {
    "identity_sd_jwt": {
      "format": "dc+sd-jwt",
      "vct": "https://credentials.example/identity",
      "scope": "identity",
      "credential_signing_alg_values_supported": ["ES256"],
      "cryptographic_binding_methods_supported": ["jwk"],
      "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"]}},
      "credential_metadata": {
        "display": [{"name": "Identity", "locale": "en-US", "background_color": "#12107c", "text_color": "#ffffff"}],
        "claims": [{"path": ["given_name"], "mandatory": true, "display": [{"name": "Given name", "locale": "en-US"}]}]
      }
    },
    "mdl": {
      "format": "mso_mdoc",
      "doctype": "org.iso.18013.5.1.mDL",
      "credential_signing_alg_values_supported": [-7, -9],
      "cryptographic_binding_methods_supported": ["cose_key"],
      "proof_types_supported": {"jwt": {"proof_signing_alg_values_supported": ["ES256"]}},
      "credential_metadata": {
        "claims": [{"path": ["org.iso.18013.5.1", "family_name"]}]
      }
    }
  }
}"##;

fn sd_jwt() -> CredentialConfiguration {
    CredentialConfiguration::sd_jwt_vc("https://credentials.example/identity")
}

fn minimal(issuer: &str) -> Result<CredentialIssuerMetadata, MetadataError> {
    CredentialIssuerMetadata::builder(issuer)
        .credential_configuration("c", sd_jwt())
        .build()
}

fn example() -> CredentialIssuerMetadata {
    let logo =
        Logo::new(Url::parse("https://issuer.example/logo.png").unwrap()).alt_text("Example logo");
    CredentialIssuerMetadata::builder("https://issuer.example")
        .authorization_server("https://auth.example")
        .display(
            IssuerDisplay::new("Example Issuer")
                .locale("en-US")
                .logo(logo),
        )
        .credential_configuration(
            "identity_sd_jwt",
            sd_jwt()
                .scope("identity")
                .credential_signing_algs([CredentialSigningAlg::jose("ES256")])
                .key_binding(["ES256"])
                .display(
                    CredentialDisplay::new("Identity")
                        .locale("en-US")
                        .background_color("#12107c")
                        .text_color("#ffffff"),
                )
                .claim(
                    ClaimDescription::new([ClaimPathElement::name("given_name")])
                        .mandatory(true)
                        .display(ClaimDisplay::new("Given name").locale("en-US")),
                ),
        )
        .credential_configuration(
            "mdl",
            CredentialConfiguration::mso_mdoc("org.iso.18013.5.1.mDL")
                .credential_signing_algs([
                    CredentialSigningAlg::cose(-7),
                    CredentialSigningAlg::cose(-9),
                ])
                .key_binding(["ES256"])
                .claim(ClaimDescription::new([
                    ClaimPathElement::name("org.iso.18013.5.1"),
                    ClaimPathElement::name("family_name"),
                ])),
        )
        .build()
        .unwrap()
}

#[test]
fn full_json_matches_the_design() {
    let metadata = example();
    let expected: serde_json::Value = serde_json::from_str(EXPECTED).unwrap();
    assert_eq!(serde_json::to_value(&metadata).unwrap(), expected);
    // Member order, compared as a string straight from the type.
    let compact: String = {
        // Whitespace outside strings only: the example has spaces inside string values.
        let mut out = String::new();
        let mut in_string = false;
        for c in EXPECTED.chars() {
            if c == '"' {
                in_string = !in_string;
            }
            if in_string || !c.is_whitespace() {
                out.push(c);
            }
        }
        out
    };
    assert_eq!(serde_json::to_string(&metadata).unwrap(), compact);
}

#[test]
fn accessors() {
    let m = example();
    assert_eq!(m.credential_issuer(), "https://issuer.example");
    assert_eq!(m.authorization_servers(), ["https://auth.example"]);
    assert_eq!(
        m.credential_endpoint().as_str(),
        "https://issuer.example/credential"
    );
    assert_eq!(
        m.credential_configuration_ids().collect::<Vec<_>>(),
        ["identity_sd_jwt", "mdl"]
    );
}

#[test]
fn f1_identifier() {
    for ok in [
        "https://issuer.example",
        "https://issuer.example/",
        "https://issuer.example/tenant",
        "http://localhost:8080",
        "http://127.0.0.1/x",
        "http://[::1]",
    ] {
        let m = minimal(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        assert_eq!(m.credential_issuer(), ok);
        let v = serde_json::to_value(&m).unwrap();
        assert_eq!(v["credential_issuer"], ok);
    }
    for bad in [
        "http://issuer.example",
        "https://issuer.example?x=1",
        "https://issuer.example#f",
        "https://u@issuer.example",
        "https://issuer.example/a/../b",
        "https://issuer.example/:id",
        "ftp://issuer.example",
        "not a url",
    ] {
        assert_eq!(
            minimal(bad),
            Err(MetadataError::InvalidCredentialIssuer),
            "{bad}"
        );
    }
}

#[test]
fn f2_credential_endpoint() {
    for (issuer, endpoint) in [
        (
            "https://issuer.example",
            "https://issuer.example/credential",
        ),
        (
            "https://issuer.example/",
            "https://issuer.example/credential",
        ),
        (
            "https://issuer.example/tenant",
            "https://issuer.example/tenant/credential",
        ),
        (
            "https://issuer.example/tenant/",
            "https://issuer.example/tenant/credential",
        ),
    ] {
        let m = minimal(issuer).unwrap();
        assert_eq!(m.credential_endpoint().as_str(), endpoint, "{issuer}");
        assert_eq!(
            serde_json::to_value(&m).unwrap()["credential_endpoint"],
            endpoint
        );
    }
}

#[test]
fn f3_authorization_servers() {
    let build = |servers: &[&str]| {
        let mut b = CredentialIssuerMetadata::builder("https://issuer.example")
            .credential_configuration("c", sd_jwt());
        for s in servers {
            b = b.authorization_server(*s);
        }
        b.build()
    };
    let m = build(&["https://b.example", "https://a.example"]).unwrap();
    assert_eq!(
        serde_json::to_value(&m).unwrap()["authorization_servers"],
        serde_json::json!(["https://b.example", "https://a.example"])
    );
    let none = serde_json::to_value(build(&[]).unwrap()).unwrap();
    assert!(none.get("authorization_servers").is_none());
    assert_eq!(
        build(&["http://a.example"]),
        Err(MetadataError::InvalidAuthorizationServer)
    );
    assert_eq!(
        build(&["https://a.example", "https://a.example"]),
        Err(MetadataError::DuplicateAuthorizationServer)
    );
    // Different spellings are different strings.
    assert!(build(&["https://a.example", "https://a.example/"]).is_ok());
}

#[test]
fn f4_configurations() {
    let b = || CredentialIssuerMetadata::builder("https://issuer.example");
    assert_eq!(b().build(), Err(MetadataError::NoCredentialConfiguration));
    for bad in ["", "a\nb"] {
        assert_eq!(
            b().credential_configuration(bad, sd_jwt()).build(),
            Err(MetadataError::InvalidConfigurationId)
        );
    }
    assert_eq!(
        b().credential_configuration("a", sd_jwt())
            .credential_configuration("a", sd_jwt())
            .build(),
        Err(MetadataError::DuplicateConfigurationId("a".into()))
    );
    let m = b()
        .credential_configuration("z", sd_jwt())
        .credential_configuration("a", sd_jwt())
        .build()
        .unwrap();
    let json = serde_json::to_string(&m).unwrap();
    assert!(
        json.find(r#""z":{"#).unwrap() < json.find(r#""a":{"#).unwrap(),
        "{json}"
    );
    assert_eq!(
        b().credential_configuration("c", CredentialConfiguration::sd_jwt_vc(""))
            .build(),
        Err(MetadataError::InvalidConfiguration {
            id: "c".into(),
            source: ConfigurationError::InvalidVct
        })
    );
}

#[test]
fn f12_issuer_display() {
    let m = example();
    assert_eq!(
        serde_json::to_value(&m).unwrap()["display"],
        serde_json::json!([{"name":"Example Issuer","locale":"en-US","logo":{"uri":"https://issuer.example/logo.png","alt_text":"Example logo"}}])
    );
    let m = minimal("https://issuer.example").unwrap();
    assert!(serde_json::to_value(&m).unwrap().get("display").is_none());
    let bad = CredentialIssuerMetadata::builder("https://issuer.example")
        .display(IssuerDisplay::new(""))
        .credential_configuration("c", sd_jwt())
        .build();
    assert_eq!(
        bad,
        Err(MetadataError::InvalidDisplay(DisplayError::InvalidText))
    );
}

#[test]
fn build_checks_in_the_documented_order() {
    // Everything is wrong at once; each step fixes the first remaining problem.
    let b = |issuer: &str,
             server: &str,
             display: IssuerDisplay,
             id: &str,
             conf: CredentialConfiguration| {
        CredentialIssuerMetadata::builder(issuer)
            .authorization_server(server)
            .display(display)
            .credential_configuration(id, conf)
            .build()
    };
    let bad_conf = CredentialConfiguration::sd_jwt_vc("");
    assert_eq!(
        b(
            "http://x.example",
            "http://a.example",
            IssuerDisplay::new(""),
            "",
            bad_conf.clone()
        ),
        Err(MetadataError::InvalidCredentialIssuer)
    );
    assert_eq!(
        b(
            "https://x.example",
            "http://a.example",
            IssuerDisplay::new(""),
            "",
            bad_conf.clone()
        ),
        Err(MetadataError::InvalidAuthorizationServer)
    );
    assert_eq!(
        b(
            "https://x.example",
            "https://a.example",
            IssuerDisplay::new(""),
            "",
            bad_conf.clone()
        ),
        Err(MetadataError::InvalidDisplay(DisplayError::InvalidText))
    );
    assert_eq!(
        b(
            "https://x.example",
            "https://a.example",
            IssuerDisplay::new("n"),
            "",
            bad_conf.clone()
        ),
        Err(MetadataError::InvalidConfigurationId)
    );
    assert_eq!(
        b(
            "https://x.example",
            "https://a.example",
            IssuerDisplay::new("n"),
            "c",
            bad_conf
        ),
        Err(MetadataError::InvalidConfiguration {
            id: "c".into(),
            source: ConfigurationError::InvalidVct
        })
    );
    // Within the authorization servers: each is checked before the next, so a duplicate at the
    // second comes before an invalid third.
    let servers = CredentialIssuerMetadata::builder("https://x.example")
        .authorization_server("https://a.example")
        .authorization_server("https://a.example")
        .authorization_server("http://bad")
        .credential_configuration("c", sd_jwt())
        .build();
    assert_eq!(servers, Err(MetadataError::DuplicateAuthorizationServer));
    // Configurations in order: an id problem of the second comes after a body problem of the first.
    let two = CredentialIssuerMetadata::builder("https://x.example")
        .credential_configuration("a", CredentialConfiguration::sd_jwt_vc(""))
        .credential_configuration("", sd_jwt())
        .build();
    assert_eq!(
        two,
        Err(MetadataError::InvalidConfiguration {
            id: "a".into(),
            source: ConfigurationError::InvalidVct
        })
    );
}

#[test]
fn f14_well_known() {
    for (issuer, path, url) in [
        (
            "https://issuer.example",
            "/.well-known/openid-credential-issuer",
            "https://issuer.example/.well-known/openid-credential-issuer",
        ),
        (
            "https://issuer.example/",
            "/.well-known/openid-credential-issuer",
            "https://issuer.example/.well-known/openid-credential-issuer",
        ),
        (
            "https://issuer.example/tenant",
            "/.well-known/openid-credential-issuer/tenant",
            "https://issuer.example/.well-known/openid-credential-issuer/tenant",
        ),
        (
            "http://127.0.0.1:3000/a/",
            "/.well-known/openid-credential-issuer/a/",
            "http://127.0.0.1:3000/.well-known/openid-credential-issuer/a/",
        ),
    ] {
        let m = minimal(issuer).unwrap();
        assert_eq!(m.well_known_path(), path);
        assert_eq!(m.well_known_url().as_str(), url);
    }
}

async fn call(m: &CredentialIssuerMetadata, method: Method, uri: &str) -> axum::response::Response {
    m.router::<()>()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
}

async fn body(r: axum::response::Response) -> Vec<u8> {
    r.into_body().collect().await.unwrap().to_bytes().to_vec()
}

#[tokio::test]
async fn f15_get_head_and_others() {
    let m = example();
    let path = "/.well-known/openid-credential-issuer";
    let r = call(&m, Method::GET, path).await;
    assert_eq!(r.status(), StatusCode::OK);
    let headers = r.headers().clone();
    assert_eq!(
        headers[header::CONTENT_TYPE],
        "application/json;charset=UTF-8"
    );
    assert_eq!(headers[header::CACHE_CONTROL], "public, max-age=3600");
    assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    let bytes = body(r).await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        serde_json::to_value(&m).unwrap()
    );
    assert_eq!(bytes, serde_json::to_vec(&m).unwrap());

    let r = call(&m, Method::HEAD, path).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.headers()[header::CONTENT_TYPE],
        "application/json;charset=UTF-8"
    );
    assert_eq!(r.headers()[header::CACHE_CONTROL], "public, max-age=3600");
    assert_eq!(r.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    assert!(body(r).await.is_empty());

    assert_eq!(
        call(&m, Method::POST, path).await.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_eq!(
        call(&m, Method::GET, "/other").await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&m, Method::GET, "/.well-known/openid-credential-issuer/x")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn path_issuers_and_the_root_with_slash() {
    let m = minimal("https://issuer.example/tenant").unwrap();
    assert_eq!(
        call(
            &m,
            Method::GET,
            "/.well-known/openid-credential-issuer/tenant"
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        call(&m, Method::GET, "/.well-known/openid-credential-issuer")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );

    let m = minimal("https://issuer.example/").unwrap();
    assert_eq!(
        call(&m, Method::GET, "/.well-known/openid-credential-issuer")
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        call(&m, Method::GET, "/.well-known/openid-credential-issuer/")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn router_serves_the_document_with_the_same_headers() {
    let m = example();
    let expected = serde_json::to_vec(&m).unwrap();
    let r = call(&m, Method::GET, "/.well-known/openid-credential-issuer").await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.headers()[header::CONTENT_TYPE],
        "application/json;charset=UTF-8"
    );
    assert_eq!(r.headers()[header::CACHE_CONTROL], "public, max-age=3600");
    assert_eq!(r.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    let bytes = body(r).await;
    assert_eq!(bytes, expected);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        m.document().await.unwrap()
    );
}

#[test]
fn f8_nonce_endpoint() {
    let bound = |issuer: &str| {
        CredentialIssuerMetadata::builder(issuer)
            .credential_configuration("a", sd_jwt())
            .credential_configuration("b", sd_jwt().key_binding(["ES256"]))
            .build()
            .unwrap()
    };
    for (issuer, endpoint) in [
        ("https://issuer.example", "https://issuer.example/nonce"),
        ("https://issuer.example/", "https://issuer.example/nonce"),
        (
            "https://issuer.example/tenant",
            "https://issuer.example/tenant/nonce",
        ),
    ] {
        let m = bound(issuer);
        assert_eq!(m.nonce_endpoint().map(Url::as_str), Some(endpoint));
        let json = serde_json::to_string(&m).unwrap();
        assert!(json.contains(&format!(
            r#""credential_endpoint":"{}","nonce_endpoint":"{endpoint}","#,
            m.credential_endpoint()
        )));
    }
    let none = minimal("https://issuer.example").unwrap();
    assert_eq!(none.nonce_endpoint(), None);
    assert!(
        serde_json::to_value(&none)
            .unwrap()
            .get("nonce_endpoint")
            .is_none()
    );
}

#[test]
fn f1_deferred_and_notification_endpoints() {
    let build = |issuer: &str, deferred: bool, notification: bool| {
        let mut b = CredentialIssuerMetadata::builder(issuer)
            .credential_configuration("a", sd_jwt().key_binding(["ES256"]))
            .batch_size(5);
        if deferred {
            b = b
                .deferred_credential_endpoint()
                .deferred_credential_endpoint();
        }
        if notification {
            b = b.notification_endpoint();
        }
        b.build().unwrap()
    };
    for (issuer, prefix) in [
        ("https://issuer.example", "https://issuer.example"),
        ("https://issuer.example/", "https://issuer.example"),
        (
            "https://issuer.example/tenant",
            "https://issuer.example/tenant",
        ),
    ] {
        let m = build(issuer, true, true);
        let deferred = format!("{prefix}/deferred_credential");
        let notification = format!("{prefix}/notification");
        assert_eq!(
            m.deferred_credential_endpoint().map(Url::as_str),
            Some(deferred.as_str())
        );
        assert_eq!(
            m.notification_endpoint().map(Url::as_str),
            Some(notification.as_str())
        );
        let json = serde_json::to_string(&m).unwrap();
        assert!(
            json.contains(&format!(
                r#""nonce_endpoint":"{prefix}/nonce","deferred_credential_endpoint":"{deferred}","notification_endpoint":"{notification}","batch_credential_issuance""#
            )),
            "{json}"
        );
    }
    // Only one of them, and without a nonce endpoint the members follow the credential endpoint.
    let only = build("https://issuer.example", true, false);
    assert_eq!(only.notification_endpoint(), None);
    let json = serde_json::to_value(&only).unwrap();
    assert!(json.get("notification_endpoint").is_none());
    assert!(json.get("deferred_credential_endpoint").is_some());
    let plain = CredentialIssuerMetadata::builder("https://issuer.example")
        .credential_configuration("a", sd_jwt())
        .notification_endpoint()
        .deferred_credential_endpoint()
        .build()
        .unwrap();
    let json = serde_json::to_string(&plain).unwrap();
    assert!(
        json.contains(
            r#""credential_endpoint":"https://issuer.example/credential","deferred_credential_endpoint":"https://issuer.example/deferred_credential","notification_endpoint":"https://issuer.example/notification","credential_configurations_supported""#
        ),
        "{json}"
    );
    // Not declared: not serialized.
    let none = build("https://issuer.example", false, false);
    assert_eq!(none.deferred_credential_endpoint(), None);
    let json = serde_json::to_string(&none).unwrap();
    assert!(
        !json.contains("deferred_credential_endpoint") && !json.contains("notification_endpoint")
    );
}

#[test]
fn f9_key_binding_algorithms() {
    let build = |algs: &[&str]| {
        CredentialIssuerMetadata::builder("https://issuer.example")
            .credential_configuration("c", sd_jwt().key_binding(algs.iter().copied()))
            .build()
    };
    assert!(build(&["ES256", "RS256"]).is_ok());
    for bad in ["EdDSA", "ES384", "es256"] {
        assert!(
            matches!(
                build(&[bad]),
                Err(MetadataError::InvalidConfiguration {
                    source: ConfigurationError::InvalidProofSigningAlgorithm,
                    ..
                })
            ),
            "{bad}"
        );
    }
}

fn nonce_app(metadata: &CredentialIssuerMetadata) -> axum::Router {
    NonceIssuer::new(NonceKey::generate().unwrap()).router(metadata)
}

#[tokio::test]
async fn f7_nonce_endpoint_serves() {
    let metadata = CredentialIssuerMetadata::builder("https://issuer.example/tenant")
        .credential_configuration("c", sd_jwt().key_binding(["ES256"]))
        .build()
        .unwrap();
    let app = nonce_app(&metadata);
    let request = |method: Method, uri: &str| {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap()
    };
    let response = app
        .clone()
        .oneshot(request(Method::POST, "/tenant/nonce"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let h = response.headers().clone();
    assert_eq!(h[header::CONTENT_TYPE], "application/json;charset=UTF-8");
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    assert_eq!(h[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v.as_object().unwrap().len(), 1);
    assert_eq!(v["c_nonce"].as_str().unwrap().len(), 76);

    let response = app
        .clone()
        .oneshot(request(Method::GET, "/tenant/nonce"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);

    // Without key binding nothing is served.
    let plain = minimal("https://issuer.example").unwrap();
    let response = nonce_app(&plain)
        .oneshot(request(Method::POST, "/nonce"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[test]
fn f8_batch_size() {
    let with = |n: u32, bound: bool| {
        let configuration = if bound {
            sd_jwt().key_binding(["ES256"])
        } else {
            sd_jwt()
        };
        CredentialIssuerMetadata::builder("https://issuer.example")
            .credential_configuration("c", configuration)
            .batch_size(n)
            .build()
    };
    let json = |m: &CredentialIssuerMetadata| serde_json::to_string(m).unwrap();

    let m = with(5, true).unwrap();
    assert_eq!(m.batch_size(), Some(5));
    assert!(json(&m).contains(
        r#""nonce_endpoint":"https://issuer.example/nonce","batch_credential_issuance":{"batch_size":5},"#
    ));
    let m = with(5, false).unwrap();
    assert!(json(&m).contains(
        r#""credential_endpoint":"https://issuer.example/credential","batch_credential_issuance":{"batch_size":5},"#
    ));
    for n in [0, 1] {
        assert_eq!(with(n, true).unwrap_err(), MetadataError::InvalidBatchSize);
    }

    let none = minimal("https://issuer.example").unwrap();
    assert_eq!(none.batch_size(), None);
    assert!(!json(&none).contains("batch_credential_issuance"));
}

fn typed(vct: &str, scope: Option<&str>) -> CredentialConfiguration {
    let c = CredentialConfiguration::sd_jwt_vc(vct);
    match scope {
        Some(s) => c.scope(s),
        None => c,
    }
}

fn build_all(
    configurations: Vec<(&str, CredentialConfiguration)>,
) -> Result<CredentialIssuerMetadata, MetadataError> {
    let mut builder = CredentialIssuerMetadata::builder("https://issuer.example");
    for (id, c) in configurations {
        builder = builder.credential_configuration(id, c);
    }
    builder.build()
}

fn scope_conflict(first: &str, second: &str) -> MetadataError {
    MetadataError::ScopeForSeveralCredentialTypes {
        scope: "s".to_owned(),
        first: first.to_owned(),
        second: second.to_owned(),
    }
}

const X: &str = "https://a.example/x";
const Y: &str = "https://a.example/y";

#[test]
fn scope_shared_by_different_types_is_refused() {
    let err = build_all(vec![("a", typed(X, Some("s"))), ("b", typed(Y, Some("s")))]).unwrap_err();
    assert_eq!(err, scope_conflict("a", "b"));
    assert_eq!(
        err.to_string(),
        r#"scope "s" is used by credential configurations "a" and "b", which have different credential types"#
    );
}

#[test]
fn scope_shared_by_different_formats_is_refused() {
    let err = build_all(vec![
        ("a", typed("t", Some("s"))),
        ("b", CredentialConfiguration::mso_mdoc("t").scope("s")),
    ])
    .unwrap_err();
    assert_eq!(err, scope_conflict("a", "b"));
}

#[test]
fn scope_shared_by_the_same_type_is_allowed() {
    let with_binding = typed(X, Some("s")).key_binding(["ES256"]);
    let m = build_all(vec![("a", with_binding), ("b", typed(X, Some("s")))]).unwrap();
    let v = serde_json::to_value(&m).unwrap();
    let configurations = &v["credential_configurations_supported"];
    assert_eq!(configurations["a"]["scope"], "s");
    assert_eq!(configurations["b"]["scope"], "s");
}

#[test]
fn scope_less_configurations_are_not_compared() {
    build_all(vec![("a", typed(X, None)), ("b", typed(Y, None))]).unwrap();
    build_all(vec![("a", typed(X, Some("s"))), ("b", typed(Y, None))]).unwrap();
    build_all(vec![("a", typed(X, None)), ("b", typed(Y, Some("s")))]).unwrap();
}

#[test]
fn scope_conflict_is_checked_after_the_configuration_itself() {
    let err = build_all(vec![
        ("a", typed(X, Some("s"))),
        ("b", typed(Y, Some("s"))),
        ("c", typed("", None)),
    ])
    .unwrap_err();
    assert_eq!(err, scope_conflict("a", "b"));
    let err = build_all(vec![
        ("a", typed(X, Some("s"))),
        ("b", typed("", Some("s"))),
    ])
    .unwrap_err();
    assert!(matches!(
        err,
        MetadataError::InvalidConfiguration {
            ref id,
            source: ConfigurationError::InvalidVct
        } if id == "b"
    ));
}

#[test]
fn scope_conflict_names_the_first_configuration_of_the_other_type() {
    let err = build_all(vec![
        ("a", typed(X, Some("s"))),
        ("b", typed(X, Some("s"))),
        ("c", typed(Y, Some("s"))),
    ])
    .unwrap_err();
    assert_eq!(err, scope_conflict("a", "c"));
}
