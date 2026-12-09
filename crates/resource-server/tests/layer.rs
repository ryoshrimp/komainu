use std::collections::BTreeSet;
use std::convert::Infallible;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::Form;
use axum::http::{Method, Request, Response, StatusCode, header};
use axum::routing::{get, post};
use http_body_util::{BodyExt, Full};
use komainu_resource_server::{
    Authenticated, BearerConfig, BearerLayer, BearerRejection, BearerToken, BoxFuture, Challenge,
    Confirmation, ProtectedResourceMetadata, TokenVerifier, VerifiedToken, VerifyError,
};
use time::OffsetDateTime;
use tower::ServiceExt;

const RESOURCE: &str = "https://api.example";

/// Accepts the token `good`; `bound` and `unsupported` have a confirmation; `boom` fails the check.
struct Fake {
    audiences: Vec<String>,
}

impl TokenVerifier for Fake {
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(async move {
            match token.as_str() {
                "good" => Ok(Some(VerifiedToken::new(
                    "client",
                    BTreeSet::from(["read".to_owned(), String::new()]),
                    self.audiences.clone(),
                    OffsetDateTime::now_utc(),
                ))),
                name @ ("bound" | "unsupported") => {
                    let confirmation = if name == "bound" {
                        Confirmation::Jkt("t".into())
                    } else {
                        Confirmation::Unsupported
                    };
                    Ok(Some(
                        VerifiedToken::new(
                            "client",
                            BTreeSet::from(["read".to_owned()]),
                            self.audiences.clone(),
                            OffsetDateTime::now_utc(),
                        )
                        .with_confirmation(confirmation),
                    ))
                }
                "boom" => Err(VerifyError::new("store down")),
                _ => Ok(None),
            }
        })
    }
}

fn config() -> BearerConfig {
    BearerConfig::new(RESOURCE).unwrap()
}

fn app_with(config: BearerConfig, audiences: &[&str]) -> Router {
    let verifier = Fake {
        audiences: audiences.iter().map(|s| (*s).to_owned()).collect(),
    };
    Router::new()
        .route("/items", get(items))
        .route("/form", post(form))
        .route("/plain", post(items))
        .route_layer(BearerLayer::new(config, Arc::new(verifier)))
}

fn app(config: BearerConfig) -> Router {
    app_with(config, &[RESOURCE])
}

async fn items(auth: Authenticated) -> Result<String, BearerRejection> {
    auth.require_scopes(&["read"])?;
    Ok(auth.token().client_id.clone())
}

async fn form(auth: Authenticated, Form(f): Form<Vec<(String, String)>>) -> String {
    let other = f.iter().find(|(k, _)| k == "a").map(|(_, v)| v.as_str());
    format!("{}:{}", auth.token().client_id, other.unwrap_or(""))
}

async fn send(app: Router, req: Request<Body>) -> Response<Body> {
    app.oneshot(req).await.unwrap()
}

fn get_req(auth: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().uri("/items");
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    b.body(Body::empty()).unwrap()
}

fn post_form(body: Vec<u8>, auth: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri("/form")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    b.body(Body::from(body)).unwrap()
}

fn www(res: &Response<Body>) -> Option<&str> {
    res.headers()
        .get(header::WWW_AUTHENTICATE)
        .map(|v| v.to_str().unwrap())
}

async fn text(res: Response<Body>) -> String {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

fn assert_no_store_no_challenge(res: &Response<Body>) {
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
    assert!(res.headers().get(header::WWW_AUTHENTICATE).is_none());
}

#[tokio::test]
async fn header_token_passes() {
    let res = send(app(config()), get_req(Some("Bearer good"))).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(text(res).await, "client");
}

#[tokio::test]
async fn missing_token_is_bare_401() {
    let res = send(app(config()), get_req(None)).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(www(&res), Some("Bearer"));
}

#[tokio::test]
async fn unknown_token_is_invalid_token() {
    let res = send(app(config()), get_req(Some("Bearer nope"))).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert!(www(&res).unwrap().contains("error=\"invalid_token\""));
}

#[tokio::test]
async fn sender_constrained_token_is_not_a_bearer_token() {
    for token in ["bound", "unsupported"] {
        let res = send(app(config()), get_req(Some(&format!("Bearer {token}")))).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{token}");
        let value = www(&res).unwrap();
        assert!(value.contains("error=\"invalid_token\""), "{value}");
        // The same answer as for any other invalid token.
        let other = send(app(config()), get_req(Some("Bearer nope"))).await;
        assert_eq!(Some(value), www(&other));
    }
}

#[tokio::test]
async fn sender_constrained_token_does_not_reach_the_handler() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let verifier = Fake {
        audiences: vec![RESOURCE.to_owned()],
    };
    let app = Router::new()
        .route(
            "/items",
            get(move || async move {
                counter.fetch_add(1, Ordering::SeqCst);
                "ok"
            }),
        )
        .route_layer(BearerLayer::new(config(), Arc::new(verifier)));
    for token in ["bound", "unsupported"] {
        let res = send(app.clone(), get_req(Some(&format!("Bearer {token}")))).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{token}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let res = send(app, get_req(Some("Bearer good"))).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn challenge_attributes_are_sent() {
    let c = config().with_challenge(Challenge::new().with_realm("api").unwrap());
    let res = send(app(c), get_req(None)).await;
    assert_eq!(www(&res), Some("Bearer realm=\"api\""));
}

#[tokio::test]
async fn audience_is_required_and_exact() {
    for audiences in [&[][..], &["https://api.example/"][..]] {
        let res = send(app_with(config(), audiences), get_req(Some("Bearer good"))).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert!(www(&res).unwrap().contains("error=\"invalid_token\""));
    }
    let res = send(
        app_with(config(), &["https://other.example", RESOURCE]),
        get_req(Some("Bearer good")),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn scope_check() {
    #[derive(Clone, Copy)]
    struct Case(&'static [&'static str], Option<&'static str>);
    let cases = [
        Case(&["read", "write"], Some("scope=\"read write\"")),
        Case(&["write", "write"], Some("scope=\"write\"")),
        Case(&["read", ""], Some("scope=\"read\"")),
        Case(&[""], None),
    ];
    for Case(required, scope_attr) in cases {
        let verifier = Fake {
            audiences: vec![RESOURCE.to_owned()],
        };
        let handler =
            move |auth: Authenticated| async move { auth.require_scopes(required).map(|()| "ok") };
        let app = Router::new()
            .route("/s", get(handler))
            .route_layer(BearerLayer::new(config(), Arc::new(verifier)));
        let req = Request::builder()
            .uri("/s")
            .header(header::AUTHORIZATION, "Bearer good")
            .body(Body::empty())
            .unwrap();
        let res = send(app, req).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let value = www(&res).unwrap();
        assert!(value.contains("error=\"insufficient_scope\""), "{value}");
        match scope_attr {
            Some(a) => assert!(value.contains(a), "{value}"),
            None => assert!(!value.contains("scope=\""), "{value}"),
        }
    }

    // An empty requirement always passes.
    let verifier = Fake {
        audiences: vec![RESOURCE.to_owned()],
    };
    let app = Router::new()
        .route(
            "/s",
            get(|auth: Authenticated| async move { auth.require_scopes(&[]).map(|()| "ok") }),
        )
        .route_layer(BearerLayer::new(config(), Arc::new(verifier)));
    let req = Request::builder()
        .uri("/s")
        .header(header::AUTHORIZATION, "Bearer good")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(app, req).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn insufficient_scope_lists_the_scope_attribute_only_when_given() {
    for (required, scope_attr) in [
        (&["read", "write"][..], Some("scope=\"read write\"")),
        (&[][..], None),
    ] {
        let verifier = Fake {
            audiences: vec![RESOURCE.to_owned()],
        };
        let handler = move |auth: Authenticated| async move {
            Err::<&str, _>(auth.insufficient_scope(required))
        };
        let app = Router::new()
            .route("/items", get(handler))
            .route_layer(BearerLayer::new(config(), Arc::new(verifier)));
        let res = send(app, get_req(Some("Bearer good"))).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let value = www(&res).unwrap();
        assert!(value.contains("error=\"insufficient_scope\""), "{value}");
        match scope_attr {
            Some(a) => assert!(value.contains(a), "{value}"),
            None => assert!(!value.contains("scope=\""), "{value}"),
        }
    }
}

#[tokio::test]
async fn form_is_ignored_by_default() {
    let res = send(
        app(config()),
        post_form(b"access_token=good".to_vec(), None),
    )
    .await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(www(&res), Some("Bearer"));
}

#[tokio::test]
async fn form_token_passes_and_body_is_kept() {
    let c = config().allow_form_body(true);
    let res = send(app(c), post_form(b"access_token=good&a=b".to_vec(), None)).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(text(res).await, "client:b");
}

#[tokio::test]
async fn form_repeated_or_with_header_is_invalid_request() {
    let c = config().allow_form_body(true);
    let res = send(
        app(c.clone()),
        post_form(b"access_token=good&access_token=good".to_vec(), None),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let v = www(&res).unwrap();
    assert!(v.contains("error=\"invalid_request\""));
    assert!(
        v.contains("The access_token form parameter is malformed."),
        "{v}"
    );

    let res = send(
        app(c),
        post_form(b"access_token=good".to_vec(), Some("Bearer good")),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let v = www(&res).unwrap();
    assert!(v.contains("error=\"invalid_request\""));
    assert!(
        v.contains("Use only one method to send the access token."),
        "{v}"
    );
}

#[tokio::test]
async fn form_content_type_is_case_insensitive_with_parameters() {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/plain")
        .header(
            header::CONTENT_TYPE,
            "Application/X-WWW-Form-Urlencoded; charset=utf-8",
        )
        .body(Body::from("access_token=good&a=b"))
        .unwrap();
    let res = send(app(config().allow_form_body(true)), req).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn malformed_header_wins_over_oversized_form() {
    let c = config()
        .allow_form_body(true)
        .with_max_form_bytes(5)
        .unwrap();
    let res = send(
        app(c),
        post_form(b"access_token=good".to_vec(), Some("Bearer")),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn form_is_not_read_on_get() {
    let c = config().allow_form_body(true);
    let req = Request::builder()
        .uri("/items")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("access_token=good"))
        .unwrap();
    assert_eq!(send(app(c), req).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn form_size_limit() {
    let c = config()
        .allow_form_body(true)
        .with_max_form_bytes(20)
        .unwrap();
    let exact = format!("access_token=good{}", "&".repeat(3)); // 20 bytes
    assert_eq!(exact.len(), 20);
    let res = send(app(c.clone()), post_form(exact.into_bytes(), None)).await;
    assert_eq!(res.status(), StatusCode::OK);

    let over = format!("access_token=good{}", "&".repeat(4)); // 21 bytes
    let res = send(app(c), post_form(over.into_bytes(), None)).await;
    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_no_store_no_challenge(&res);
    assert!(text(res).await.is_empty());
}

#[tokio::test]
async fn unreadable_body_is_invalid_request() {
    let body = Body::new(
        Full::new(Bytes::from_static(b"a=b"))
            .map_err(|e: Infallible| match e {})
            .with_trailers(async { Some(Err(std::io::Error::other("boom"))) }),
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri("/form")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .unwrap();
    let res = send(app(config().allow_form_body(true)), req).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(www(&res).unwrap().contains("error=\"invalid_request\""));
    assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
}

#[tokio::test]
async fn verifier_error_is_500() {
    let res = send(app(config()), get_req(Some("Bearer boom"))).await;
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_no_store_no_challenge(&res);
    assert!(text(res).await.is_empty());
}

#[tokio::test]
async fn authenticated_without_layer_is_500() {
    let app = Router::new().route("/items", get(items));
    let res = send(app, get_req(Some("Bearer good"))).await;
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_no_store_no_challenge(&res);
    assert!(text(res).await.is_empty());
}

#[tokio::test]
async fn challenge_scope_on_401() {
    const WK: &str = "https://api.example/.well-known/oauth-protected-resource";
    let cfg = || {
        config()
            .with_challenge(Challenge::new().with_scope(["mcp"]).unwrap())
            .with_metadata(ProtectedResourceMetadata::new(RESOURCE).unwrap())
            .unwrap()
    };
    let res = send(app(cfg()), get_req(None)).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        www(&res).unwrap(),
        format!("Bearer scope=\"mcp\", resource_metadata=\"{WK}\"")
    );
    let res = send(app(cfg()), get_req(Some("Bearer nope"))).await;
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        www(&res).unwrap(),
        format!(
            "Bearer error=\"invalid_token\", error_description=\"The access token is invalid, expired, revoked, or not for this resource.\", scope=\"mcp\", resource_metadata=\"{WK}\""
        )
    );
}

#[tokio::test]
async fn challenge_scope_not_on_400_or_403() {
    let cfg = || config().with_challenge(Challenge::new().with_scope(["read", "write"]).unwrap());
    let req = Request::builder()
        .uri("/items")
        .header(header::AUTHORIZATION, "Bearer good")
        .header(header::AUTHORIZATION, "Bearer good")
        .body(Body::empty())
        .unwrap();
    let res = send(app(cfg()), req).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(!www(&res).unwrap().contains("scope="));

    let verifier = Fake {
        audiences: vec![RESOURCE.to_owned()],
    };
    let handler =
        |auth: Authenticated| async move { auth.require_scopes(&["admin"]).map(|()| "ok") };
    let app = Router::new()
        .route("/s", get(handler))
        .route_layer(BearerLayer::new(cfg(), Arc::new(verifier)));
    let req = Request::builder()
        .uri("/s")
        .header(header::AUTHORIZATION, "Bearer good")
        .body(Body::empty())
        .unwrap();
    let res = send(app, req).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        www(&res).unwrap(),
        "Bearer error=\"insufficient_scope\", error_description=\"The access token does not have the required scope.\", scope=\"admin\""
    );
}
