//! Client ID metadata documents over HTTP: error mapping of `/authorize`, `/token`, `/revoke`
//! and `/introspect` (design client-id-metadata-document §4.7).

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::*;
use komainu_application::{
    ClientMetadataDocumentPolicy, FetchedMetadataDocument, MetadataDocumentFetchError,
};
use komainu_domain::ClientId;
use komainu_http::HttpConfig;
use komainu_testkit::{StaticMetadataDocumentFetcher, TestEnv};
use serde_json::{Value, json};

const URL: &str = "https://app.example.com/client.json";
const CB: &str = "https://app.example.com/cb";

fn id() -> ClientId {
    ClientId::try_new(URL.to_owned()).unwrap()
}

fn harness() -> (Harness, StaticMetadataDocumentFetcher) {
    let fetcher = StaticMetadataDocumentFetcher::new();
    let env = TestEnv::new(
        app_config()
            .with_allow_public_clients(true)
            .with_client_metadata_document(ClientMetadataDocumentPolicy::new(true)),
    )
    .with_metadata_document_fetcher(Arc::new(fetcher.clone()));
    let config = HttpConfig::new(BASE)
        .unwrap()
        .with_cookie_secure(false)
        .with_csrf_cookie_ttl(env.deps.config.authorization_request_ttl);
    (Harness::from_config(env, config), fetcher)
}

fn document() -> Result<FetchedMetadataDocument, MetadataDocumentFetchError> {
    Ok(FetchedMetadataDocument {
        body: json!({
            "client_id": URL,
            "client_name": "Example App",
            "redirect_uris": [CB],
        })
        .to_string(),
        max_age: None,
    })
}

fn authorize_uri() -> String {
    let client_id: String = form_urlencoded::byte_serialize(URL.as_bytes()).collect();
    format!(
        "/authorize?response_type=code&client_id={client_id}&redirect_uri={CB}&state=xyz\
         &code_challenge=ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA&code_challenge_method=S256"
    )
}

fn client_body(extra: &str) -> String {
    let client_id: String = form_urlencoded::byte_serialize(URL.as_bytes()).collect();
    format!("client_id={client_id}&{extra}")
}

#[tokio::test]
async fn authorize_failures_are_error_screens_without_a_redirect() {
    let (h, fetcher) = harness();
    fetcher.set(&id(), Err(MetadataDocumentFetchError::Status(503)));
    let reply = h.send(get(&authorize_uri(), "")).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(reply.header("location").is_none());
    assert!(reply.body.contains("temporarily unavailable"));

    h.env.clock.advance(time::Duration::seconds(11));
    fetcher.set(
        &id(),
        Ok(FetchedMetadataDocument {
            body: "not json".to_owned(),
            max_age: None,
        }),
    );
    let reply = h.send(get(&authorize_uri(), "")).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(reply.header("location").is_none());
    assert!(reply.body.contains("could not be verified"));
}

#[tokio::test]
async fn token_endpoints_answer_503_temporarily_unavailable() {
    let (h, fetcher) = harness();
    fetcher.set(&id(), document());
    let reply = h.send(get(&authorize_uri(), "")).await;
    assert!(reply.status.is_redirection(), "{}", reply.status);
    h.env.clock.advance(time::Duration::hours(25));
    fetcher.set(&id(), Err(MetadataDocumentFetchError::Timeout));

    let cases = [
        (
            "/token",
            client_body("grant_type=refresh_token&refresh_token=x"),
        ),
        ("/revoke", client_body("token=x")),
        ("/introspect", client_body("token=x")),
    ];
    for (uri, body) in cases {
        let reply = h.send(post_form(uri, "", &body)).await;
        assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE, "{uri}");
        assert_eq!(reply.header("cache-control"), Some("no-store"), "{uri}");
        let json: Value = serde_json::from_str(&reply.body).unwrap();
        assert_eq!(json["error"], "temporarily_unavailable", "{uri}");
    }
}

#[tokio::test]
async fn the_metadata_advertises_support_only_when_enabled() {
    let (h, _) = harness();
    let body = |state: &komainu_http::AppState| serde_json::to_value(state.metadata()).unwrap();
    assert!(
        body(&h.state)
            .get("client_id_metadata_document_supported")
            .is_none()
    );
    let off = h.state.clone().with_client_metadata_document(false);
    assert!(
        body(&off)
            .get("client_id_metadata_document_supported")
            .is_none()
    );
    let on = h.state.clone().with_client_metadata_document(true);
    assert_eq!(body(&on)["client_id_metadata_document_supported"], true);
}
