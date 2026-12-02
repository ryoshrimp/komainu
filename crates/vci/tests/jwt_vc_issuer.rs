use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use komainu_jose::{JwkSet, Kid, SigningKey};
use komainu_vci::{IssuerMetadataError, JwtVcIssuerMetadata, Url};
use serde_json::{Value, json};
use tower::ServiceExt;

fn jwks_uri() -> Url {
    Url::parse("https://issuer.example/jwks").unwrap()
}

fn jwk_set() -> JwkSet {
    let key = SigningKey::generate_es256()
        .unwrap()
        .with_kid(Kid::try_new("k1".to_owned()).unwrap());
    JwkSet::new(vec![key.verifying_key()]).unwrap()
}

#[test]
fn f13_jwks_uri_json() {
    let m =
        JwtVcIssuerMetadata::with_jwks_uri("https://issuer.example/tenant", jwks_uri()).unwrap();
    assert_eq!(m.issuer(), "https://issuer.example/tenant");
    assert_eq!(
        serde_json::to_value(&m).unwrap(),
        json!({"issuer": "https://issuer.example/tenant", "jwks_uri": "https://issuer.example/jwks"})
    );
}

#[test]
fn f13_jwks_json() {
    let set = jwk_set();
    let m = JwtVcIssuerMetadata::with_jwks("https://issuer.example", &set).unwrap();
    let expected: Value = serde_json::from_str(&set.to_json()).unwrap();
    assert_eq!(
        serde_json::to_value(&m).unwrap(),
        json!({"issuer": "https://issuer.example", "jwks": expected})
    );
    assert_eq!(expected["keys"].as_array().unwrap().len(), 1);
}

#[test]
fn f13_issuer_is_kept_as_given() {
    let m = JwtVcIssuerMetadata::with_jwks_uri("https://issuer.example", jwks_uri()).unwrap();
    assert_eq!(m.issuer(), "https://issuer.example");
    assert_eq!(
        serde_json::to_value(&m).unwrap()["issuer"],
        "https://issuer.example"
    );
}

fn path_of(issuer: &str) -> String {
    JwtVcIssuerMetadata::with_jwks_uri(issuer, jwks_uri())
        .unwrap()
        .well_known_path()
}

#[test]
fn f14_well_known_path() {
    assert_eq!(
        path_of("https://issuer.example"),
        "/.well-known/jwt-vc-issuer"
    );
    assert_eq!(
        path_of("https://issuer.example/"),
        "/.well-known/jwt-vc-issuer"
    );
    assert_eq!(
        path_of("https://issuer.example/tenant/1234"),
        "/.well-known/jwt-vc-issuer/tenant/1234"
    );
    assert_eq!(
        path_of("https://issuer.example/tenant/"),
        "/.well-known/jwt-vc-issuer/tenant"
    );
}

#[test]
fn f14_well_known_url() {
    let m =
        JwtVcIssuerMetadata::with_jwks_uri("https://issuer.example/tenant", jwks_uri()).unwrap();
    assert_eq!(
        m.well_known_url().as_str(),
        "https://issuer.example/.well-known/jwt-vc-issuer/tenant"
    );
}

async fn call(m: &JwtVcIssuerMetadata, method: Method, uri: &str) -> axum::response::Response {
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

#[tokio::test]
async fn f14_router_get_head_and_others() {
    let m =
        JwtVcIssuerMetadata::with_jwks_uri("https://issuer.example/tenant", jwks_uri()).unwrap();
    let path = "/.well-known/jwt-vc-issuer/tenant";

    let r = call(&m, Method::GET, path).await;
    assert_eq!(r.status(), StatusCode::OK);
    let h = r.headers().clone();
    assert_eq!(h[header::CONTENT_TYPE], "application/json;charset=UTF-8");
    assert_eq!(h[header::CACHE_CONTROL], "public, max-age=3600");
    assert_eq!(h[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    let body = r.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        serde_json::to_value(&m).unwrap()
    );

    let r = call(&m, Method::HEAD, path).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.headers()[header::CONTENT_TYPE],
        "application/json;charset=UTF-8"
    );

    assert_eq!(
        call(&m, Method::GET, "/.well-known/jwt-vc-issuer")
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&m, Method::GET, "/other").await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(
            &m,
            Method::GET,
            "/.well-known/openid-credential-issuer/tenant"
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&m, Method::POST, path).await.status(),
        StatusCode::METHOD_NOT_ALLOWED
    );
}

#[test]
fn f15_invalid_issuer() {
    for issuer in [
        "https://issuer.example/a/../b",
        "https://issuer.example?x=1",
        "https://issuer.example/#f",
        "https://user@issuer.example",
        "https://issuer.example/:p",
        "https://issuer.example/*p",
        "http://issuer.example",
        "http://localhost:8080",
        "http://127.0.0.1",
        "http://[::1]",
        "HTTPS://Issuer.example",
        "not a url",
        "",
    ] {
        assert_eq!(
            JwtVcIssuerMetadata::with_jwks_uri(issuer, jwks_uri()),
            Err(IssuerMetadataError::InvalidIssuer),
            "{issuer}"
        );
        assert_eq!(
            JwtVcIssuerMetadata::with_jwks(issuer, &jwk_set()),
            Err(IssuerMetadataError::InvalidIssuer),
            "{issuer}"
        );
    }
}

#[test]
fn f15_invalid_jwks_uri() {
    for uri in [
        "http://issuer.example/jwks",
        "http://localhost/jwks",
        "https://issuer.example/jwks#k",
        "https://user@issuer.example/jwks",
        "https://user:pw@issuer.example/jwks",
    ] {
        assert_eq!(
            JwtVcIssuerMetadata::with_jwks_uri("https://issuer.example", Url::parse(uri).unwrap()),
            Err(IssuerMetadataError::InvalidJwksUri),
            "{uri}"
        );
    }
}

#[test]
fn f15_empty_jwks() {
    let empty = JwkSet::from_json(r#"{"keys":[]}"#).unwrap();
    assert_eq!(
        JwtVcIssuerMetadata::with_jwks("https://issuer.example", &empty),
        Err(IssuerMetadataError::EmptyJwks)
    );
}

#[test]
fn error_display() {
    assert_eq!(
        IssuerMetadataError::InvalidIssuer.to_string(),
        "issuer must be an https URL in canonical form, without query, fragment, userinfo or path segments starting with ':' or '*'"
    );
    assert_eq!(
        IssuerMetadataError::InvalidJwksUri.to_string(),
        "jwks_uri must be an https URL without fragment or userinfo"
    );
    assert_eq!(
        IssuerMetadataError::EmptyJwks.to_string(),
        "jwks must have at least one key"
    );
}
