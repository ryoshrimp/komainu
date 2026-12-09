#![cfg(feature = "pg-tests")]
//! End-to-end client ID metadata document: a URL client id whose document is served by a
//! `StaticMetadataDocumentFetcher` runs the PKCE authorization code flow, and the consent
//! screen shows the host of the client id.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use komainu::adapter_postgres::PgUnitOfWorkFactory;
use komainu::domain::{ClientId, NewPassword, Secret, Username};
use komainu_server::{config, wiring};
use komainu_testkit::StaticMetadataDocumentFetcher;
use reqwest::header::LOCATION;
use reqwest::{Client, redirect::Policy};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use url::Url;

const CODE_VERIFIER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CODE_CHALLENGE: &str = "ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA";
const CLIENT_URL: &str = "https://app.example.com/client.json";
const REDIRECT_URI: &str = "https://app.example.com/cb";
const PASSWORD: &str = "e2e-correct-horse-battery";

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
async fn metadata_document_public_client_runs_the_code_flow() {
    let db = common::start_db().await;
    let listeners = common::Listeners::bind();
    let listen: SocketAddr = listeners.main_addr();
    let config_path = common::write_config(&db.url, listen, listeners.ops_addr());
    let mut file = std::fs::read_to_string(&config_path).unwrap();
    file.push_str(
        "\n[clients]\nallow_public = true\n\n[client_metadata_document]\nenabled = true\n\
         allowed_hosts = [\"*.example.com\"]\n",
    );
    std::fs::write(&config_path, file).unwrap();

    let mut cfg = config::load(Some(&config_path)).unwrap();
    config::validate(&mut cfg).unwrap();
    let mut settings = wiring::Settings::from_config(cfg).unwrap();
    // The seam: the settings carry the real fetcher; the test swaps in a static one.
    assert!(settings.metadata_document_fetcher.is_some());
    let fetcher = StaticMetadataDocumentFetcher::new();
    let client_url = ClientId::try_new(CLIENT_URL.to_owned()).unwrap();
    fetcher.set(
        &client_url,
        Ok(komainu::application::FetchedMetadataDocument {
            body: json!({
                "client_id": CLIENT_URL,
                "client_name": "Example App",
                "redirect_uris": [REDIRECT_URI],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
                "scope": "read"
            })
            .to_string(),
            max_age: None,
        }),
    );
    settings.metadata_document_fetcher = Some(Arc::new(fetcher.clone()));
    let services = wiring::services(
        PgUnitOfWorkFactory::new(db.pool.clone()),
        settings.application,
        settings.http,
        settings.key_sealer,
        settings.metadata_document_fetcher,
        settings.metadata,
        None,
        None,
    )
    .unwrap();
    services
        .komainu
        .admin()
        .create_user(
            &wiring::background_context(),
            Username::try_new("alice".to_owned()).unwrap(),
            NewPassword::try_new(Secret::new(PASSWORD.to_owned())).unwrap(),
        )
        .await
        .unwrap();
    let app = services
        .komainu
        .router()
        .into_make_service_with_connect_info::<SocketAddr>();
    let listener = listeners.main;
    listener.set_nonblocking(true).unwrap();
    let listener = TcpListener::from_std(listener).unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });

    let http = Client::builder()
        .cookie_store(true)
        .redirect(Policy::none())
        .build()
        .unwrap();
    let base = format!("http://{listen}");

    let metadata: Value = serde_json::from_str(
        &http
            .get(format!("{base}/.well-known/oauth-authorization-server"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(metadata["client_id_metadata_document_supported"], true);

    let authorize = format!(
        "{base}/authorize?{}",
        form(&[
            ("response_type", "code"),
            ("client_id", CLIENT_URL),
            ("redirect_uri", REDIRECT_URI),
            ("scope", "read"),
            ("state", "xyz"),
            ("code_challenge", CODE_CHALLENGE),
            ("code_challenge_method", "S256"),
        ])
    );
    let response = http.get(authorize).send().await.unwrap();
    assert_eq!(response.status(), 302);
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
    assert!(
        page.contains("Client ID host: <strong>app.example.com</strong>"),
        "{page}"
    );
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
    assert!(
        page.contains("Client ID host: <strong>app.example.com</strong>"),
        "{page}"
    );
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

    let response = http
        .post(format!("{base}/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form(&[
            ("grant_type", "authorization_code"),
            ("client_id", CLIENT_URL),
            ("code", &code),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", CODE_VERIFIER),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let tokens: Value = serde_json::from_str(&response.text().await.unwrap()).unwrap();
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["scope"], "read");
    assert!(fetcher.calls(&client_url) >= 1);
    server.abort();
}
