mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt as _;
use komainu_jose::{Secret, SigningKey};
use komainu_status_list::{
    EntryContext, KeySigner, ListId, StatusListConfig, StatusListManager, StatusReference,
};
use time::OffsetDateTime;
use tower::ServiceExt as _;
use url::Url;

const ES: &str = include_str!("fixtures/es256.pem");

struct Fixture {
    manager: StatusListManager,
    store: Arc<common::SpyStore>,
    app: Router,
    reference: StatusReference,
    clock: Arc<common::TestClock>,
}

async fn fixture(base: &str) -> Fixture {
    let store = Arc::new(common::SpyStore::default());
    let signer = Arc::new(KeySigner::new(
        SigningKey::from_pkcs8_pem(&Secret::new(ES.to_owned())).unwrap(),
    ));
    let config = StatusListConfig::new(Url::parse(base).unwrap()).open_lists(2);
    let clock = Arc::new(common::TestClock::new(1_765_000_000));
    let manager = StatusListManager::builder(config, store.clone(), signer)
        .clock(clock.clone())
        .build()
        .unwrap();
    let reference = manager
        .allocate(EntryContext {
            subject: None,
            client_id: "app".to_owned(),
            credential_configuration_id: "cfg".to_owned(),
            credential_identifier: None,
            issued_at: OffsetDateTime::UNIX_EPOCH,
        })
        .await
        .unwrap();
    let app = komainu_vc_http::status_list_router(&manager);
    Fixture {
        manager,
        store,
        app,
        reference,
        clock,
    }
}

async fn send(app: &Router, method: Method, uri: &str, accept: Option<&str>) -> Response<Body> {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(a) = accept {
        req = req.header(header::ACCEPT, a);
    }
    app.clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

fn header_of(res: &Response<Body>, name: header::HeaderName) -> Option<&str> {
    res.headers().get(name).map(|v| v.to_str().unwrap())
}

async fn body(res: Response<Body>) -> Vec<u8> {
    res.into_body().collect().await.unwrap().to_bytes().to_vec()
}

fn path(f: &Fixture) -> String {
    format!("/status-lists/{}", f.reference.list_id.as_str())
}

const JWT: &str = "application/statuslist+jwt";
const CWT: &str = "application/statuslist+cwt";

#[tokio::test]
async fn jwt_for_missing_wildcard_and_explicit_accept() {
    let f = fixture("https://issuer.example").await;
    for accept in [
        None,
        Some("*/*"),
        Some("application/*"),
        Some(JWT),
        Some(""),
    ] {
        let res = send(&f.app, Method::GET, &path(&f), accept).await;
        assert_eq!(res.status(), StatusCode::OK, "{accept:?}");
        assert_eq!(header_of(&res, header::CONTENT_TYPE), Some(JWT));
        assert_eq!(
            header_of(&res, header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some("*")
        );
        assert_eq!(header_of(&res, header::VARY), Some("Accept"));
        assert_eq!(header_of(&res, header::CACHE_CONTROL), Some("max-age=300"));
        let text = String::from_utf8(body(res).await).unwrap();
        assert_eq!(text.split('.').count(), 3);
    }
}

#[tokio::test]
async fn cwt_when_asked() {
    let f = fixture("https://issuer.example").await;
    let res = send(&f.app, Method::GET, &path(&f), Some(CWT)).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(header_of(&res, header::CONTENT_TYPE), Some(CWT));
    assert_eq!(
        header_of(&res, header::ACCESS_CONTROL_ALLOW_ORIGIN),
        Some("*")
    );
    assert_eq!(header_of(&res, header::VARY), Some("Accept"));
    // A tagged COSE_Sign1: tag 18 is 0xd2, then an array of four.
    assert_eq!(&body(res).await[..2], &[0xd2, 0x84]);
}

#[tokio::test]
async fn accept_negotiation() {
    let f = fixture("https://issuer.example").await;
    let cases = [
        ("text/html", StatusCode::NOT_ACCEPTABLE),
        ("application/json", StatusCode::NOT_ACCEPTABLE),
        ("application/statuslist+cwt;q=0, */*", StatusCode::OK),
        (
            "application/statuslist+cwt;q=0.0",
            StatusCode::NOT_ACCEPTABLE,
        ),
        ("text/html, application/statuslist+cwt", StatusCode::OK),
        (" Application/StatusList+JWT ; q=0.5", StatusCode::OK),
    ];
    for (accept, status) in cases {
        let res = send(&f.app, Method::GET, &path(&f), Some(accept)).await;
        assert_eq!(res.status(), status, "{accept}");
        if status == StatusCode::NOT_ACCEPTABLE {
            assert_eq!(
                header_of(&res, header::ACCESS_CONTROL_ALLOW_ORIGIN),
                Some("*")
            );
            assert!(body(res).await.is_empty());
        }
    }
    let res = send(
        &f.app,
        Method::GET,
        &path(&f),
        Some("application/statuslist+cwt;q=0, */*"),
    )
    .await;
    assert_eq!(header_of(&res, header::CONTENT_TYPE), Some(JWT));
    let res = send(
        &f.app,
        Method::GET,
        &path(&f),
        Some("text/html, application/statuslist+cwt"),
    )
    .await;
    assert_eq!(header_of(&res, header::CONTENT_TYPE), Some(CWT));

    // Several Accept headers count as one comma-joined value.
    let req = Request::builder()
        .uri(path(&f))
        .header(header::ACCEPT, "text/html")
        .header(header::ACCEPT, CWT)
        .body(Body::empty())
        .unwrap();
    let res = f.app.clone().oneshot(req).await.unwrap();
    assert_eq!(header_of(&res, header::CONTENT_TYPE), Some(CWT));
}

#[tokio::test]
async fn time_query_is_not_implemented_before_accept() {
    let f = fixture("https://issuer.example").await;
    for q in ["time=1", "time", "a=b&time=1"] {
        let uri = format!("{}?{q}", path(&f));
        let res = send(&f.app, Method::GET, &uri, Some("text/html")).await;
        assert_eq!(res.status(), StatusCode::NOT_IMPLEMENTED, "{q}");
        assert_eq!(
            header_of(&res, header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some("*")
        );
        assert!(body(res).await.is_empty());
    }
    let uri = format!("{}?timezone=1", path(&f));
    assert_eq!(
        send(&f.app, Method::GET, &uri, None).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn unknown_or_malformed_list_is_not_found() {
    let f = fixture("https://issuer.example").await;
    for p in [
        format!("/status-lists/{}", ListId::random().as_str()),
        "/status-lists/short".to_owned(),
        "/status-lists/not%20a%20list%20id%20at%20all".to_owned(),
    ] {
        let res = send(&f.app, Method::GET, &p, None).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{p}");
        assert_eq!(
            header_of(&res, header::ACCESS_CONTROL_ALLOW_ORIGIN),
            Some("*")
        );
        assert!(body(res).await.is_empty());
    }
}

#[tokio::test]
async fn aggregation_lists_every_uri() {
    let f = fixture("https://issuer.example").await;
    // Accept and time are not looked at.
    let res = send(
        &f.app,
        Method::GET,
        "/status-lists?time=1",
        Some("text/html"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        header_of(&res, header::CONTENT_TYPE),
        Some("application/json")
    );
    assert_eq!(
        header_of(&res, header::ACCESS_CONTROL_ALLOW_ORIGIN),
        Some("*")
    );
    assert!(res.headers().get(header::CACHE_CONTROL).is_none());
    assert!(res.headers().get(header::VARY).is_none());
    let json: serde_json::Value = serde_json::from_slice(&body(res).await).unwrap();
    let expected = f.manager.list_uris().await.unwrap();
    assert_eq!(expected.len(), 2);
    assert_eq!(json, serde_json::json!({ "status_lists": expected }));
    assert!(expected.contains(&f.reference.uri));
}

#[tokio::test]
async fn other_methods_are_not_allowed() {
    let f = fixture("https://issuer.example").await;
    for uri in [path(&f), "/status-lists".to_owned()] {
        for method in [Method::POST, Method::PUT, Method::DELETE] {
            let res = send(&f.app, method, &uri, None).await;
            assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED, "{uri}");
        }
    }
}

#[tokio::test]
async fn routes_live_under_the_base_path() {
    let f = fixture("https://issuer.example/vc/").await;
    let uri = format!("/vc/status-lists/{}", f.reference.list_id.as_str());
    assert_eq!(
        send(&f.app, Method::GET, &uri, None).await.status(),
        StatusCode::OK
    );
    assert_eq!(
        send(&f.app, Method::GET, "/vc/status-lists", None)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        send(&f.app, Method::GET, &path(&f), None).await.status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(&f.app, Method::GET, "/status-lists", None)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn store_failure_is_an_empty_500() {
    let f = fixture("https://issuer.example").await;
    f.store.fail.store(true, Ordering::SeqCst);
    let res = send(&f.app, Method::GET, &path(&f), None).await;
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(body(res).await.is_empty());
}

#[tokio::test]
async fn max_age_counts_down() {
    let f = fixture("https://issuer.example").await;
    send(&f.app, Method::GET, &path(&f), None).await;
    f.clock.advance(100);
    let res = send(&f.app, Method::GET, &path(&f), None).await;
    assert_eq!(header_of(&res, header::CACHE_CONTROL), Some("max-age=200"));
}

#[tokio::test]
async fn non_ascii_accept_matches_nothing() {
    let f = fixture("https://issuer.example").await;
    let req = Request::builder()
        .uri(path(&f))
        .header(
            header::ACCEPT,
            header::HeaderValue::from_bytes(&[0xe9]).unwrap(),
        )
        .body(Body::empty())
        .unwrap();
    let res = f.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_ACCEPTABLE);
}
