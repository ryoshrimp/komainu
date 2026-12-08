use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use komainu_vci::{
    AuthorizationCodeGrant, CredentialConfiguration, CredentialIssuerMetadata, CredentialOffer,
    CredentialOfferEndpoint, CredentialOfferError, InMemoryCredentialOfferStore,
    PreAuthorizedCodeGrant, PublishError, TxCode, Url,
};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

const ISSUER: &str = "https://issuer.example";

fn metadata(servers: &[&str]) -> CredentialIssuerMetadata {
    let mut builder = CredentialIssuerMetadata::builder(ISSUER)
        .credential_configuration(
            "identity",
            CredentialConfiguration::sd_jwt_vc("https://c.example/id"),
        )
        .credential_configuration(
            "other",
            CredentialConfiguration::sd_jwt_vc("https://c.example/o"),
        );
    for s in servers {
        builder = builder.authorization_server(*s);
    }
    builder.build().unwrap()
}

fn builder() -> komainu_vci::CredentialOfferBuilder {
    CredentialOffer::builder(ISSUER).credential_configuration_id("identity")
}

fn offer() -> CredentialOffer {
    builder()
        .pre_authorized_code(PreAuthorizedCodeGrant::new("SECRET-CODE").tx_code(TxCode::numeric(6)))
        .build()
        .unwrap()
}

// F-23

fn app() -> (Router, CredentialOfferEndpoint) {
    let endpoint = CredentialOfferEndpoint::new(
        &metadata(&[]),
        Arc::new(InMemoryCredentialOfferStore::new()),
    );
    (
        komainu_vc_http::credential_offer_router(&endpoint),
        endpoint,
    )
}

async fn get(
    app: &Router,
    method: Method,
    path: &str,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    (
        parts.status,
        parts.headers,
        body.collect().await.unwrap().to_bytes().to_vec(),
    )
}

fn offer_path(uri: &komainu_vci::OfferUri) -> (String, String) {
    let encoded = uri
        .as_str()
        .strip_prefix("openid-credential-offer://?credential_offer_uri=")
        .unwrap();
    let url: String = url::form_urlencoded::parse(format!("u={encoded}").as_bytes())
        .next()
        .unwrap()
        .1
        .into_owned();
    let url = Url::parse(&url).unwrap();
    (url.path().to_owned(), url.as_str().to_owned())
}

#[tokio::test]
async fn publish_and_fetch() {
    let (app, endpoint) = app();
    let o = offer();
    let uri = endpoint
        .publish(&o, OffsetDateTime::now_utc() + Duration::minutes(5))
        .await
        .unwrap();
    let (path, full) = offer_path(&uri);
    assert!(
        full.starts_with("https://issuer.example/credential-offer/"),
        "{full}"
    );
    let id = path.strip_prefix("/credential-offer/").unwrap();
    assert_eq!(id.len(), 22);
    let (status, headers, body) = get(&app, Method::GET, &path).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/json");
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    assert_eq!(String::from_utf8(body).unwrap(), o.to_json());
    // Two publishes make two ids.
    let other = endpoint
        .publish(&o, OffsetDateTime::now_utc() + Duration::minutes(5))
        .await
        .unwrap();
    assert_ne!(offer_path(&other).0, path);
}

#[tokio::test]
async fn unknown_malformed_and_wrong_method() {
    let (app, endpoint) = app();
    let uri = endpoint
        .publish(&offer(), OffsetDateTime::now_utc() + Duration::minutes(5))
        .await
        .unwrap();
    let (path, _) = offer_path(&uri);
    for bad in [
        "/credential-offer/AAAAAAAAAAAAAAAAAAAAAA",
        "/credential-offer/short",
        "/credential-offer/AAAAAAAAAAAAAAAAAAAAAAA",
        "/credential-offer/AAAAAAAAAAAAAAAAAAAA!!",
    ] {
        let (status, _, body) = get(&app, Method::GET, bad).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{bad}");
        assert!(body.is_empty());
    }
    assert_eq!(
        get(&app, Method::POST, &path).await.0,
        StatusCode::METHOD_NOT_ALLOWED
    );
}

#[tokio::test]
async fn expired_offer_is_404() {
    let (app, endpoint) = app();
    let uri = endpoint
        .publish(&offer(), OffsetDateTime::now_utc() + Duration::seconds(2))
        .await
        .unwrap();
    let (path, _) = offer_path(&uri);
    assert_eq!(get(&app, Method::GET, &path).await.0, StatusCode::OK);
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    assert_eq!(get(&app, Method::GET, &path).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn publish_errors() {
    let (_, endpoint) = app();
    let past = OffsetDateTime::now_utc() - Duration::seconds(1);
    assert!(matches!(
        endpoint.publish(&offer(), past).await,
        Err(PublishError::AlreadyExpired)
    ));
    let foreign = CredentialOffer::builder("https://other.example")
        .credential_configuration_id("identity")
        .authorization_code(AuthorizationCodeGrant::new())
        .build()
        .unwrap();
    assert!(matches!(
        endpoint
            .publish(&foreign, OffsetDateTime::now_utc() + Duration::minutes(1))
            .await,
        Err(PublishError::Offer(CredentialOfferError::IssuerMismatch))
    ));
}

#[tokio::test]
async fn issuer_with_a_path() {
    let meta = CredentialIssuerMetadata::builder("https://issuer.example/tenant/a")
        .credential_configuration(
            "identity",
            CredentialConfiguration::sd_jwt_vc("https://c.example/id"),
        )
        .build()
        .unwrap();
    let endpoint =
        CredentialOfferEndpoint::new(&meta, Arc::new(InMemoryCredentialOfferStore::new()));
    let o = CredentialOffer::builder("https://issuer.example/tenant/a")
        .credential_configuration_id("identity")
        .authorization_code(AuthorizationCodeGrant::new())
        .build()
        .unwrap();
    let uri = endpoint
        .publish(&o, OffsetDateTime::now_utc() + Duration::minutes(1))
        .await
        .unwrap();
    let (path, _) = offer_path(&uri);
    assert!(path.starts_with("/tenant/a/credential-offer/"));
    let app: Router = komainu_vc_http::credential_offer_router(&endpoint);
    assert_eq!(get(&app, Method::GET, &path).await.0, StatusCode::OK);
}
