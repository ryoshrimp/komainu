use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use komainu_vci::{
    ClaimDescription, ClaimDisplay, ClaimPathElement, CredentialConfiguration, CredentialDisplay,
    CredentialIssuerMetadata, CredentialSigningAlg, IssuerDisplay, Logo, MetadataError,
    NonceIssuer, NonceKey, Url,
};
use tower::ServiceExt;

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

async fn call(m: &CredentialIssuerMetadata, method: Method, uri: &str) -> axum::response::Response {
    komainu_vc_http::metadata_router::<()>(m)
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

fn nonce_app(metadata: &CredentialIssuerMetadata) -> axum::Router {
    komainu_vc_http::nonce_router(&NonceIssuer::new(NonceKey::generate().unwrap()), metadata)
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
