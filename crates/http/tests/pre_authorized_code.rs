//! Pre-Authorized Code grant over HTTP (OID4VCI 1.0 section 3.5): `POST /token` parameters
//! and the authorization server metadata (design F-3, F-4, F-7, F-8).

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use komainu_application::{
    BoxFuture, CredentialDatasetError, CredentialDatasetRequest, CredentialDatasets,
    IssuerStateRequest, PreAuthorizationService, PreAuthorizedCodeRequest, TxCodeSpec,
};
use komainu_domain::{AuthorizationDetailType, GrantType, Subject};
use komainu_http::HttpConfig;
use komainu_testkit::TestEnv;
use serde_json::Value;

const URN: &str = "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code";

struct Datasets;

impl CredentialDatasets for Datasets {
    fn credential_configuration_ids(&self) -> Vec<String> {
        vec!["identity_sd_jwt".to_owned()]
    }

    fn credential_identifiers<'a>(
        &'a self,
        _request: CredentialDatasetRequest<'a>,
    ) -> BoxFuture<'a, Result<Vec<String>, CredentialDatasetError>> {
        Box::pin(async { Ok(vec!["ds-1".to_owned()]) })
    }

    fn accept_issuer_state<'a>(
        &'a self,
        _request: IssuerStateRequest<'a>,
    ) -> BoxFuture<'a, Result<bool, CredentialDatasetError>> {
        Box::pin(async { Ok(true) })
    }
}

fn harness(datasets: bool) -> Harness {
    let mut env = TestEnv::new(app_config());
    if datasets {
        env = env.with_credential_datasets(Arc::new(Datasets));
    }
    let config = HttpConfig::new(BASE).unwrap().with_cookie_secure(false);
    Harness::from_config(env, config)
}

async fn client(h: &Harness) -> Registered {
    let mut input = confidential(&[GrantType::PreAuthorizedCode]);
    input.redirect_uris.clear();
    input.authorization_details_types =
        vec![AuthorizationDetailType::try_new("openid_credential").unwrap()];
    h.register(input).await
}

fn auth(c: &Registered) -> String {
    format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", c.id(), c.secret()))
    )
}

fn request(h: &Harness, tx: Option<TxCodeSpec>) -> komainu_application::PreAuthorizedCodeIssued {
    let service = PreAuthorizationService::new(h.env.deps.clone());
    let mut request = PreAuthorizedCodeRequest::new(
        Subject::try_new("alice".to_owned()).unwrap(),
        vec!["identity_sd_jwt".to_owned()],
    );
    if let Some(tx) = tx {
        request = request.with_tx_code(tx);
    }
    futures_block(service.issue(&ctx(), request)).unwrap()
}

fn futures_block<F: std::future::Future>(f: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
}

fn token(auth: &str, body: &str) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .method("POST")
        .uri("/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("authorization", auth)
        .body(axum::body::Body::from(body.to_owned()))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn redeems_with_the_hyphenated_parameter_and_tx_code() {
    let h = harness(true);
    let c = client(&h).await;
    let issued = request(&h, Some(TxCodeSpec::numeric(6)));
    let code = issued.code.expose_secret_ref().clone();
    let tx = issued.tx_code.as_ref().unwrap().expose_secret_ref().clone();

    // The underscore spelling is not the parameter of the grant.
    let reply = h
        .send(token(
            &auth(&c),
            &format!("grant_type={URN}&pre_authorized_code={code}&tx_code={tx}"),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(reply.body.contains("invalid_request"), "{}", reply.body);

    let wrong = if tx == "000000" { "000001" } else { "000000" };
    let reply = h
        .send(token(
            &auth(&c),
            &format!("grant_type={URN}&pre-authorized_code={code}&tx_code={wrong}"),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(reply.body.contains("invalid_grant"), "{}", reply.body);

    let reply = h
        .send(token(
            &auth(&c),
            &format!("grant_type={URN}&pre-authorized_code={code}&tx_code={tx}"),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    assert_eq!(json["token_type"], "Bearer");
    assert_eq!(
        json["authorization_details"][0]["credential_configuration_id"],
        "identity_sd_jwt"
    );

    // A second redemption is a replay.
    let reply = h
        .send(token(
            &auth(&c),
            &format!("grant_type={URN}&pre-authorized_code={code}&tx_code={tx}"),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(reply.body.contains("invalid_grant"));
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_code_is_invalid_request() {
    let h = harness(true);
    let c = client(&h).await;
    let reply = h.send(token(&auth(&c), &format!("grant_type={URN}"))).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(reply.body.contains("invalid_request"));
}

#[tokio::test]
async fn the_grant_is_unsupported_without_datasets() {
    let h = harness(false);
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    let c = h.register(input).await;
    let reply = h
        .send(token(
            &auth(&c),
            &format!("grant_type={URN}&pre-authorized_code=x"),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(reply.body.contains("unsupported_grant_type"));
}

#[tokio::test]
async fn metadata_advertises_the_grant_only_when_enabled() {
    let urn = "urn:ietf:params:oauth:grant-type:pre-authorized_code";
    let path = "/.well-known/oauth-authorization-server";
    for (datasets, enabled) in [(true, true), (false, false)] {
        let h = harness(datasets);
        let reply = h.send(get(path, "")).await;
        let json: Value = serde_json::from_str(&reply.body).unwrap();
        let listed = json["grant_types_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g == urn);
        assert_eq!(listed, enabled);
        if enabled {
            assert_eq!(
                json["pre-authorized_grant_anonymous_access_supported"],
                false
            );
        } else {
            assert!(
                json.get("pre-authorized_grant_anonymous_access_supported")
                    .is_none()
            );
        }
    }
}
