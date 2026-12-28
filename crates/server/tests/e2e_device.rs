#![cfg(feature = "pg-tests")]
//! Device Authorization Grant (RFC 8628) against a real `komainu serve` process.

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use common::field;
use reqwest::header::LOCATION;
use reqwest::{Client, StatusCode, redirect::Policy};
use serde_json::Value;

const DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const PASSWORD: &str = "e2e-correct-horse-battery";

struct Server {
    process: common::ServeProcess,
    config: PathBuf,
    base: String,
    http: Client,
    _db: common::TestDb,
}

/// Starts a server whose configuration has `extra` appended.
async fn start(extra: &str) -> Server {
    let db = common::start_db().await;
    let listeners = common::Listeners::bind();
    let (listen, ops): (SocketAddr, SocketAddr) = (listeners.main_addr(), listeners.ops_addr());
    let config = common::write_config(&db.url, listen, ops);
    let mut body = std::fs::read_to_string(&config).unwrap();
    body.push_str(extra);
    std::fs::write(&config, body).unwrap();
    let output = common::run(&config, &["user", "create", "alice"], Some(PASSWORD));
    assert_eq!(output.status.code(), Some(0), "{output:?}");

    let mut process = common::ServeProcess::spawn(&config, listeners);
    // The browser of the user keeps the cookies; the device sends none of its own.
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
        process.assert_running();
        assert!(Instant::now() < deadline, "server did not start");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Server {
        process,
        config,
        base: format!("http://{listen}"),
        http,
        _db: db,
    }
}

const ENABLED: &str = "
[device_authorization]
enabled = true
verification_uri_complete = true

[clients]
allow_public = true
";

/// Value of the hidden input `name` in an HTML page.
fn hidden(html: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let start = html
        .find(&marker)
        .unwrap_or_else(|| panic!("no {name} in {html}"))
        + marker.len();
    let end = html[start..].find('"').expect("closing quote") + start;
    html[start..end].to_owned()
}

fn text(value: &Value, key: &str) -> String {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("no {key} in {value}"))
        .to_owned()
}

impl Server {
    fn create_client(&self) -> String {
        let output = common::run(
            &self.config,
            &[
                "client",
                "create",
                "--name",
                "Living room TV",
                "--type",
                "public",
                "--grant-type",
                DEVICE_CODE,
                "--grant-type",
                "refresh_token",
                "--scope",
                "read",
            ],
            None,
        );
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        field(&common::stdout(&output), "client_id")
    }

    async fn get(&self, url: &str) -> (StatusCode, String) {
        let response = self.http.get(url).send().await.unwrap();
        (response.status(), response.text().await.unwrap())
    }

    async fn post(&self, path: &str, pairs: &[(&str, &str)]) -> reqwest::Response {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        self.http
            .post(format!("{}{path}", self.base))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .unwrap()
    }

    async fn json(&self, path: &str, pairs: &[(&str, &str)]) -> (StatusCode, Value) {
        let response = self.post(path, pairs).await;
        let status = response.status();
        let body = response.text().await.unwrap();
        (status, serde_json::from_str(&body).unwrap())
    }

    async fn poll(&self, client: &str, device_code: &str) -> (StatusCode, Value) {
        self.json(
            "/token",
            &[
                ("grant_type", DEVICE_CODE),
                ("client_id", client),
                ("device_code", device_code),
            ],
        )
        .await
    }

    /// Signs in at `/device`, enters `user_code` and sends `decision`. Returns the last page.
    async fn decide(&self, user_code: &str, decision: &str) -> String {
        let device = format!("{}/device", self.base);
        let (status, page) = self.get(&device).await;
        assert_eq!(status, 200, "{page}");
        let response = self
            .post(
                "/device/login",
                &[
                    ("csrf_token", &hidden(&page, "csrf_token")),
                    ("username", "alice"),
                    ("password", PASSWORD),
                ],
            )
            .await;
        assert_eq!(response.status(), 303);
        assert_eq!(response.headers()[LOCATION], device.as_str());

        let (status, page) = self.get(&device).await;
        assert_eq!(status, 200, "{page}");
        let csrf = hidden(&page, "csrf_token");
        let response = self
            .post(
                "/device",
                &[("csrf_token", &csrf), ("user_code", user_code)],
            )
            .await;
        assert_eq!(response.status(), 200);
        let page = response.text().await.unwrap();
        assert!(page.contains("Living room TV wants to access"), "{page}");
        let response = self
            .post(
                "/device/decision",
                &[
                    ("csrf_token", &csrf),
                    ("user_code", user_code),
                    ("decision", decision),
                ],
            )
            .await;
        assert_eq!(response.status(), 200);
        response.text().await.unwrap()
    }

    async fn metadata(&self) -> Value {
        let (status, body) = self
            .get(&format!(
                "{}/.well-known/oauth-authorization-server",
                self.base
            ))
            .await;
        assert_eq!(status, 200);
        serde_json::from_str(&body).unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_device_is_allowed_then_refreshes() {
    let mut server = start(ENABLED).await;
    let metadata = server.metadata().await;
    assert_eq!(
        metadata["device_authorization_endpoint"],
        format!("{}/device_authorization", server.base)
    );
    assert!(
        metadata["grant_types_supported"]
            .as_array()
            .unwrap()
            .contains(&Value::from(DEVICE_CODE))
    );

    let client = server.create_client();
    let (status, issued) = server
        .json(
            "/device_authorization",
            &[("client_id", &client), ("scope", "read")],
        )
        .await;
    assert_eq!(status, 200, "{issued}");
    let (device_code, user_code) = (text(&issued, "device_code"), text(&issued, "user_code"));
    let verification_uri = format!("{}/device", server.base);
    assert_eq!(issued["verification_uri"], verification_uri.as_str());
    assert_eq!(
        issued["verification_uri_complete"],
        format!("{verification_uri}?user_code={user_code}")
    );
    assert_eq!(issued["expires_in"], 600);
    assert_eq!(issued["interval"], 5);

    let (status, body) = server.poll(&client, &device_code).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "authorization_pending");
    let polled_at = Instant::now();

    let done = server.decide(&user_code, "approve").await;
    assert!(done.contains("Device connected"), "{done}");

    // The next poll must keep the interval, or it is answered with `slow_down`.
    tokio::time::sleep(Duration::from_secs(6).saturating_sub(polled_at.elapsed())).await;
    let (status, tokens) = server.poll(&client, &device_code).await;
    assert_eq!(status, 200, "{tokens}");
    text(&tokens, "access_token");
    let refresh_token = text(&tokens, "refresh_token");

    let (status, refreshed) = server
        .json(
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &client),
                ("refresh_token", &refresh_token),
            ],
        )
        .await;
    assert_eq!(status, 200, "{refreshed}");
    text(&refreshed, "access_token");
    server.process.assert_running();
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_device_is_denied() {
    let server = start(ENABLED).await;
    let client = server.create_client();
    let (status, issued) = server
        .json(
            "/device_authorization",
            &[("client_id", &client), ("scope", "read")],
        )
        .await;
    assert_eq!(status, 200, "{issued}");

    let done = server.decide(&text(&issued, "user_code"), "deny").await;
    assert!(done.contains("Request denied"), "{done}");
    let (status, body) = server.poll(&client, &text(&issued, "device_code")).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "access_denied");
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_device_routes_do_not_exist_by_default() {
    let server = start("").await;
    for path in ["/device_authorization", "/device/login", "/device/decision"] {
        assert_eq!(server.post(path, &[]).await.status(), 404, "{path}");
    }
    let (status, _) = server.get(&format!("{}/device", server.base)).await;
    assert_eq!(status, 404);
    let metadata = server.metadata().await;
    assert!(metadata.get("device_authorization_endpoint").is_none());
    assert!(!metadata.to_string().contains(DEVICE_CODE));
    let (status, body) = server.poll("any", "any").await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "unsupported_grant_type");
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_a_ttl_out_of_range_stops_the_start() {
    let listeners = common::Listeners::bind();
    for ttl in [59, 1801] {
        let config = common::write_config(
            "postgres://unused",
            listeners.main_addr(),
            listeners.ops_addr(),
        );
        let mut body = std::fs::read_to_string(&config).unwrap();
        body.push_str(&format!("\n[device_authorization]\nttl_secs = {ttl}\n"));
        std::fs::write(&config, body).unwrap();
        let output = common::run(&config, &["serve"], None);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("device_authorization.ttl_secs"), "{error}");
    }
}
