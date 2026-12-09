//! Acceptance tests of `/register` and `/register/{client_id}` (RFC 7591 / 7592).

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{BASE, Harness, app_config};
use komainu_application::{RegistrationMode, RegistrationPolicy, RegistrationService};
use komainu_http::HttpConfig;
use komainu_testkit::TestEnv;
use serde_json::{Value, json};

fn harness(mode: RegistrationMode) -> Harness {
    let env = TestEnv::new(
        app_config()
            .with_allow_public_clients(true)
            .with_registration(RegistrationPolicy::new(mode)),
    );
    let service = RegistrationService::new(env.deps.clone());
    let harness = Harness::from_config(env, HttpConfig::new(BASE).unwrap());
    let state = harness.state.clone().with_registration(service);
    Harness {
        router: komainu_http::router(state.clone()),
        state,
        ..harness
    }
}

fn request(
    method: &str,
    uri: &str,
    content_type: Option<&str>,
    authorization: Option<&str>,
    body: Vec<u8>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(value) = content_type {
        builder = builder.header("content-type", value);
    }
    if let Some(value) = authorization {
        builder = builder.header("authorization", value);
    }
    builder.body(Body::from(body)).unwrap()
}

fn public_metadata() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "redirect_uris": ["https://app.example/cb"],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code"],
        "response_types": ["code"],
        "client_name": "App",
    }))
    .unwrap()
}

fn post_json(content_type: &str, body: Vec<u8>) -> Request<Body> {
    request("POST", "/register", Some(content_type), None, body)
}

fn json_body(body: &str) -> Value {
    serde_json::from_str(body).unwrap()
}

#[tokio::test]
async fn disabled_is_404_and_the_metadata_has_no_registration_endpoint() {
    let h = harness(RegistrationMode::Disabled);
    let reply = h
        .send(post_json("application/json", public_metadata()))
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    for method in ["GET", "PUT", "DELETE"] {
        let reply = h
            .send(request(
                method,
                "/register/some-id",
                Some("application/json"),
                Some("Bearer abc"),
                b"{}".to_vec(),
            ))
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{method}");
    }
    let metadata = h
        .send(common::get("/.well-known/oauth-authorization-server", ""))
        .await;
    assert!(
        json_body(&metadata.body)
            .get("registration_endpoint")
            .is_none()
    );
}

#[tokio::test]
async fn without_the_service_it_is_404() {
    let h = Harness::new();
    let reply = h
        .send(post_json("application/json", public_metadata()))
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn open_registers_with_no_store_and_advertises_the_endpoint() {
    let h = harness(RegistrationMode::Open);
    let reply = h
        .send(post_json("application/json", public_metadata()))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    assert_eq!(reply.header("pragma"), Some("no-cache"));
    let body = json_body(&reply.body);
    assert!(body["client_id"].is_string());
    assert!(body["registration_access_token"].is_string());
    assert_eq!(
        body["registration_client_uri"],
        format!("{BASE}/register/{}", body["client_id"].as_str().unwrap())
    );
    let metadata = h
        .send(common::get("/.well-known/oauth-authorization-server", ""))
        .await;
    assert_eq!(
        json_body(&metadata.body)["registration_endpoint"],
        format!("{BASE}/register")
    );
}

#[tokio::test]
async fn bad_content_type_and_bad_json_are_invalid_client_metadata() {
    let h = harness(RegistrationMode::Open);
    let cases = [
        ("text/plain", public_metadata()),
        ("application/json", b"{not json".to_vec()),
        ("application/json", b"[1, 2]".to_vec()),
    ];
    for (content_type, body) in cases {
        let reply = h.send(post_json(content_type, body)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{content_type}");
        assert_eq!(json_body(&reply.body)["error"], "invalid_client_metadata");
        assert_eq!(reply.header("cache-control"), Some("no-store"));
    }
    let missing = h
        .send(request("POST", "/register", None, None, public_metadata()))
        .await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn content_type_parameters_are_allowed() {
    let h = harness(RegistrationMode::Open);
    let reply = h
        .send(post_json(
            "application/json; charset=utf-8",
            public_metadata(),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
}

#[tokio::test]
async fn a_body_over_64_kib_is_413() {
    let h = harness(RegistrationMode::Open);
    let big = format!(r#"{{"client_name":"{}"}}"#, "a".repeat(64 * 1024));
    let reply = h
        .send(post_json("application/json", big.into_bytes()))
        .await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(json_body(&reply.body)["error"], "invalid_client_metadata");
    assert_eq!(reply.header("cache-control"), Some("no-store"));
}

async fn registered(h: &Harness) -> (String, String) {
    let reply = h
        .send(post_json("application/json", public_metadata()))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let body = json_body(&reply.body);
    (
        body["client_id"].as_str().unwrap().to_owned(),
        body["registration_access_token"]
            .as_str()
            .unwrap()
            .to_owned(),
    )
}

#[tokio::test]
async fn management_without_a_token_is_a_bare_bearer_challenge() {
    let h = harness(RegistrationMode::Open);
    let (id, _) = registered(&h).await;
    let reply = h
        .send(request(
            "GET",
            &format!("/register/{id}"),
            None,
            None,
            vec![],
        ))
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.header("www-authenticate"), Some("Bearer"));
    assert_eq!(reply.header("cache-control"), Some("no-store"));
}

#[tokio::test]
async fn management_with_an_invalid_token_says_invalid_token() {
    let h = harness(RegistrationMode::Open);
    let (id, _) = registered(&h).await;
    let reply = h
        .send(request(
            "GET",
            &format!("/register/{id}"),
            None,
            Some("Bearer wrong-token-value"),
            vec![],
        ))
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert!(
        reply
            .header("www-authenticate")
            .unwrap()
            .contains(r#"error="invalid_token""#)
    );
    assert_eq!(reply.header("cache-control"), Some("no-store"));
}

#[tokio::test]
async fn management_with_a_non_bearer_scheme_is_invalid_request() {
    let h = harness(RegistrationMode::Open);
    let (id, _) = registered(&h).await;
    let reply = h
        .send(request(
            "GET",
            &format!("/register/{id}"),
            None,
            Some("Basic dXNlcjpwYXNz"),
            vec![],
        ))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(json_body(&reply.body)["error"], "invalid_request");
    assert!(
        reply
            .header("www-authenticate")
            .unwrap()
            .starts_with(r#"Bearer error="invalid_request""#)
    );
    assert_eq!(reply.header("cache-control"), Some("no-store"));
}

#[tokio::test]
async fn read_update_and_delete_with_the_token() {
    let h = harness(RegistrationMode::Open);
    let (id, token) = registered(&h).await;
    let uri = format!("/register/{id}");
    let bearer = format!("Bearer {token}");

    let read = h
        .send(request("GET", &uri, None, Some(&bearer), vec![]))
        .await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    assert_eq!(read.header("cache-control"), Some("no-store"));

    let mut body = json_body(&read.body);
    body["client_name"] = json!("Renamed");
    let update = h
        .send(request(
            "PUT",
            &uri,
            Some("application/json"),
            Some(&bearer),
            serde_json::to_vec(&body).unwrap(),
        ))
        .await;
    assert_eq!(update.status, StatusCode::OK, "{}", update.body);
    let rotated = json_body(&update.body)["registration_access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(rotated, token);

    // The old token no longer works.
    let stale = h
        .send(request("DELETE", &uri, None, Some(&bearer), vec![]))
        .await;
    assert_eq!(stale.status, StatusCode::UNAUTHORIZED);

    let deleted = h
        .send(request(
            "DELETE",
            &uri,
            None,
            Some(&format!("Bearer {rotated}")),
            vec![],
        ))
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn dpop_bound_access_tokens_round_trips_and_must_be_a_boolean() {
    let h = harness(RegistrationMode::Open);
    let register = |value: Option<Value>| {
        let mut body: Value = serde_json::from_slice(&public_metadata()).unwrap();
        if let Some(v) = value {
            body["dpop_bound_access_tokens"] = v;
        }
        post_json("application/json", serde_json::to_vec(&body).unwrap())
    };

    // Default: false, and always in the response.
    let default = h.send(register(None)).await;
    assert_eq!(default.status, StatusCode::CREATED, "{}", default.body);
    assert_eq!(json_body(&default.body)["dpop_bound_access_tokens"], false);

    for bad in [json!("true"), json!(1), json!(null)] {
        let r = h.send(register(Some(bad))).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        assert_eq!(json_body(&r.body)["error"], "invalid_client_metadata");
    }

    let direct = h.send(register(Some(json!(true)))).await;
    assert_eq!(direct.status, StatusCode::CREATED, "{}", direct.body);
    assert_eq!(json_body(&direct.body)["dpop_bound_access_tokens"], true);

    let created = h.send(register(None)).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let created = json_body(&created.body);
    let uri = format!("/register/{}", created["client_id"].as_str().unwrap());
    let mut bearer = format!(
        "Bearer {}",
        created["registration_access_token"].as_str().unwrap()
    );
    let put = |bearer: &str, body: &Value| {
        request(
            "PUT",
            &uri,
            Some("application/json"),
            Some(bearer),
            serde_json::to_vec(body).unwrap(),
        )
    };
    let get = |bearer: &str| request("GET", &uri, None, Some(bearer), vec![]);

    let read = h.send(get(&bearer)).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let mut body = json_body(&read.body);
    assert_eq!(body["dpop_bound_access_tokens"], false);

    // false -> true.
    body["dpop_bound_access_tokens"] = json!(true);
    let update = h.send(put(&bearer, &body)).await;
    assert_eq!(update.status, StatusCode::OK, "{}", update.body);
    let update = json_body(&update.body);
    assert_eq!(update["dpop_bound_access_tokens"], true);
    bearer = format!(
        "Bearer {}",
        update["registration_access_token"].as_str().unwrap()
    );
    let read = h.send(get(&bearer)).await;
    assert_eq!(json_body(&read.body)["dpop_bound_access_tokens"], true);

    // A non-boolean update is refused and leaves the value alone.
    body["dpop_bound_access_tokens"] = json!("no");
    let bad = h.send(put(&bearer, &body)).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST, "{}", bad.body);
    assert_eq!(json_body(&bad.body)["error"], "invalid_client_metadata");
    let read = h.send(get(&bearer)).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    assert_eq!(json_body(&read.body)["dpop_bound_access_tokens"], true);
}

#[tokio::test]
async fn initial_access_token_mode_needs_a_token() {
    let h = harness(RegistrationMode::InitialAccessToken);
    let missing = h
        .send(post_json("application/json", public_metadata()))
        .await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    assert_eq!(missing.header("www-authenticate"), Some("Bearer"));
    let wrong = h
        .send(request(
            "POST",
            "/register",
            Some("application/json"),
            Some("Bearer not-a-real-token"),
            public_metadata(),
        ))
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert!(
        wrong
            .header("www-authenticate")
            .unwrap()
            .contains(r#"error="invalid_token""#)
    );
}
