#![cfg(feature = "pg-tests")]
//! End-to-end dynamic client registration: a public client registers itself over HTTP, runs
//! the PKCE authorization code flow, and stops working once it is deleted (RFC 7591 / 7592).

mod common;

use std::time::{Duration, Instant};

use reqwest::header::{CACHE_CONTROL, LOCATION};
use reqwest::{Client, redirect::Policy};
use serde_json::{Value, json};
use url::Url;

const CODE_VERIFIER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CODE_CHALLENGE: &str = "ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA";
const REDIRECT_URI: &str = "https://app.example/cb";
const PASSWORD: &str = "e2e-correct-horse-battery";

async fn json(response: reqwest::Response) -> Value {
    serde_json::from_str(&response.text().await.unwrap()).unwrap()
}

fn form(pairs: &[(&str, &str)]) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

fn hidden(html: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let start = html.find(&marker).expect("hidden input") + marker.len();
    let end = html[start..].find('"').expect("closing quote") + start;
    html[start..end].to_owned()
}

fn location(response: &reqwest::Response) -> Url {
    Url::parse(response.headers()[LOCATION].to_str().unwrap()).unwrap()
}

fn query(url: &Url, key: &str) -> Option<String> {
    url.query_pairs()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
}

#[tokio::test(flavor = "multi_thread")]
async fn registered_public_client_runs_the_code_flow_until_it_is_deleted() {
    let db = common::start_db().await;
    let listeners = common::Listeners::bind();
    let (listen, ops) = (listeners.main_addr(), listeners.ops_addr());
    let config_path = common::write_config(&db.url, listen, ops);
    let mut file = std::fs::read_to_string(&config_path).unwrap();
    file.push_str("\n[clients]\nallow_public = true\n\n[registration]\nmode = \"open\"\n");
    std::fs::write(&config_path, file).unwrap();
    let output = common::run(&config_path, &["user", "create", "alice"], Some(PASSWORD));
    assert_eq!(output.status.code(), Some(0), "{output:?}");

    let mut server = common::ServeProcess::spawn(&config_path, listeners);
    let http = Client::builder()
        .cookie_store(true)
        .redirect(Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{listen}");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(response) = http.get(format!("http://{ops}/readyz")).send().await
            && response.status() == 200
        {
            break;
        }
        server.assert_running();
        assert!(Instant::now() < deadline, "server did not start");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // The metadata advertises the endpoint.
    let metadata = http
        .get(format!("{base}/.well-known/oauth-authorization-server"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let metadata: Value = serde_json::from_str(&metadata).unwrap();
    assert_eq!(
        metadata["registration_endpoint"],
        format!("{base}/register")
    );

    // RFC 7591: register a public client.
    let response = http
        .post(format!("{base}/register"))
        .header("content-type", "application/json")
        .body(
            json!({
                "client_name": "dynamic app",
                "redirect_uris": [REDIRECT_URI],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "scope": "read"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201);
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    let registered: Value = json(response).await;
    let client_id = registered["client_id"].as_str().unwrap().to_owned();
    let rat = registered["registration_access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        registered["registration_client_uri"],
        format!("{base}/register/{client_id}")
    );
    assert!(registered.get("client_secret").is_none());

    // PKCE authorization code flow.
    let authorize = format!(
        "{base}/authorize?{}",
        form(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", REDIRECT_URI),
            ("scope", "read"),
            ("state", "xyz"),
            ("code_challenge", CODE_CHALLENGE),
            ("code_challenge_method", "S256"),
        ])
    );
    let response = http.get(authorize).send().await.unwrap();
    assert_eq!(response.status(), 303);
    let login_url = location(&response);
    assert_eq!(login_url.path(), "/login");
    let request_id = query(&login_url, "request_id").unwrap();
    let page = http
        .get(login_url)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let response = http
        .post(format!("{base}/login"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form(&[
            ("request_id", &request_id),
            ("csrf_token", &hidden(&page, "csrf_token")),
            ("username", "alice"),
            ("password", PASSWORD),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 303);
    let response = http.get(location(&response)).send().await.unwrap();
    assert_eq!(response.status(), 200);
    let page = response.text().await.unwrap();
    let response = http
        .post(format!("{base}/authorize/decision"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form(&[
            ("request_id", &hidden(&page, "request_id")),
            ("csrf_token", &hidden(&page, "csrf_token")),
            ("decision", "approve"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 303);
    let to = location(&response);
    assert_eq!(to.as_str().split('?').next(), Some(REDIRECT_URI));
    let code = query(&to, "code").expect("code");

    let token = |code: String| {
        let http = http.clone();
        let (base, client_id) = (base.clone(), client_id.clone());
        async move {
            http.post(format!("{base}/token"))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(form(&[
                    ("grant_type", "authorization_code"),
                    ("client_id", &client_id),
                    ("code", &code),
                    ("redirect_uri", REDIRECT_URI),
                    ("code_verifier", CODE_VERIFIER),
                ]))
                .send()
                .await
                .unwrap()
        }
    };
    let response = token(code).await;
    assert_eq!(response.status(), 200);
    let tokens: Value = json(response).await;
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["scope"], "read");

    // RFC 7592: read, then delete. The client no longer authenticates afterwards.
    let response = http
        .get(format!("{base}/register/{client_id}"))
        .bearer_auth(&rat)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let response = http
        .delete(format!("{base}/register/{client_id}"))
        .bearer_auth(&rat)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    let response = token("anything".to_owned()).await;
    assert_eq!(response.status(), 401);
    let body: Value = json(response).await;
    assert_eq!(body["error"], "invalid_client");
    let response = http
        .get(format!("{base}/register/{client_id}"))
        .bearer_auth(&rat)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
}

/// Starts a server that allows open dynamic registration and a user `alice`.
async fn start_open_registration() -> (common::TestDb, common::ServeProcess, Client, String) {
    let db = common::start_db().await;
    let listeners = common::Listeners::bind();
    let (listen, ops) = (listeners.main_addr(), listeners.ops_addr());
    let config_path = common::write_config(&db.url, listen, ops);
    let mut file = std::fs::read_to_string(&config_path).unwrap();
    file.push_str("\n[clients]\nallow_public = true\n\n[registration]\nmode = \"open\"\n");
    std::fs::write(&config_path, file).unwrap();
    let output = common::run(&config_path, &["user", "create", "alice"], Some(PASSWORD));
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let mut server = common::ServeProcess::spawn(&config_path, listeners);
    let http = Client::builder()
        .cookie_store(true)
        .redirect(Policy::none())
        .build()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(response) = http.get(format!("http://{ops}/readyz")).send().await
            && response.status() == 200
        {
            break;
        }
        server.assert_running();
        assert!(Instant::now() < deadline, "server did not start");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    (db, server, http, format!("http://{listen}"))
}

/// A dynamic client is never sent an error without the user's confirmation, with or without a
/// session (design 3.2, item 5).
#[tokio::test(flavor = "multi_thread")]
async fn dynamic_client_errors_need_the_users_confirmation() {
    let (_db, _server, http, base) = start_open_registration().await;
    let response = http
        .post(format!("{base}/register"))
        .header("content-type", "application/json")
        .body(
            json!({
                "client_name": "dynamic app",
                "redirect_uris": ["https://app.example:8443/cb"],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "scope": "read"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 201);
    let client_id = json(response).await["client_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let bad_scope = format!(
        "{base}/authorize?{}",
        form(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", "https://app.example:8443/cb"),
            ("scope", "no-such-scope"),
            ("state", "xyz"),
            ("code_challenge", CODE_CHALLENGE),
            ("code_challenge_method", "S256"),
        ])
    );
    let post = |path: &str, pairs: &[(&str, &str)]| {
        http.post(format!("{base}{path}"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form(pairs))
            .send()
    };

    // Not signed in: deferred to the login screen, which already shows the unverified notice.
    let response = http.get(&bad_scope).send().await.unwrap();
    assert_eq!(response.status(), 303);
    let login_url = location(&response);
    assert_eq!(login_url.path(), "/login");
    let request_id = query(&login_url, "request_id").unwrap();
    let page = http
        .get(login_url)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(page.contains("Unverified application"), "{page}");
    assert!(page.contains("app.example:8443"), "{page}");
    let csrf = hidden(&page, "csrf_token");
    let response = post(
        "/login",
        &[
            ("request_id", &request_id),
            ("csrf_token", &csrf),
            ("username", "alice"),
            ("password", PASSWORD),
        ],
    )
    .await
    .unwrap();
    assert_eq!(response.status(), 303);
    let response = http.get(location(&response)).send().await.unwrap();
    assert_eq!(response.status(), 200, "no redirect before confirmation");
    let page = response.text().await.unwrap();
    assert!(page.contains("Unverified application"), "{page}");
    assert!(page.contains("app.example:8443"), "{page}");
    assert_eq!(hidden(&page, "request_id"), request_id);

    // A wrong CSRF token cannot continue; the right one can, once.
    let response = post(
        "/authorize/error-redirect",
        &[("request_id", &request_id), ("csrf_token", &"A".repeat(43))],
    )
    .await
    .unwrap();
    assert_eq!(response.status(), 400);
    assert!(response.headers().get(LOCATION).is_none());
    let csrf = hidden(&page, "csrf_token");
    let confirm = [("request_id", request_id.as_str()), ("csrf_token", &csrf)];
    let response = post("/authorize/error-redirect", &confirm).await.unwrap();
    assert_eq!(response.status(), 303);
    let to = location(&response);
    assert_eq!(
        to.as_str().split('?').next(),
        Some("https://app.example:8443/cb")
    );
    assert_eq!(query(&to, "error").as_deref(), Some("invalid_scope"));
    assert_eq!(query(&to, "state").as_deref(), Some("xyz"));
    assert_eq!(query(&to, "iss").as_deref(), Some(base.as_str()));
    let response = post("/authorize/error-redirect", &confirm).await.unwrap();
    assert_eq!(response.status(), 400);

    // Signed in: the confirmation screen comes first.
    let response = http.get(&bad_scope).send().await.unwrap();
    assert_eq!(response.status(), 200, "no redirect before confirmation");
    let page = response.text().await.unwrap();
    assert!(page.contains("app.example:8443"), "{page}");
    let request_id = hidden(&page, "request_id");
    let response = post(
        "/authorize/error-redirect",
        &[
            ("request_id", &request_id),
            ("csrf_token", &hidden(&page, "csrf_token")),
        ],
    )
    .await
    .unwrap();
    assert_eq!(response.status(), 303);
    assert_eq!(
        query(&location(&response), "error").as_deref(),
        Some("invalid_scope")
    );
}
