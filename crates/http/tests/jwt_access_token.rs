//! JWT access tokens over HTTP: issue at `/token`, verify with `/jwks`, revoke at `/revoke`.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use komainu_application::{Clock, SigningConfig, TokenService};
use komainu_domain::{AccessTokenFormat, GrantType, ResourceUri, SigningAlgorithm, SigningPolicy};
use komainu_http::HttpConfig;
use komainu_jose::JwkSet;
use komainu_jose::jwt::{self, Validation};
use komainu_testkit::TestEnv;
use serde_json::Value;

const AUD: &str = "https://api.example";

fn form(uri: &str, auth: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::AUTHORIZATION, auth)
        .body(Body::from(body.to_owned()))
        .unwrap()
}

#[tokio::test]
async fn issue_verify_with_jwks_and_revoke() {
    let config =
        SigningConfig::new(vec![SigningAlgorithm::Rs256], SigningPolicy::default()).unwrap();
    let env = TestEnv::new(app_config()).with_signing(config);
    let service = env.deps.signing_keys.clone().unwrap();
    let harness = Harness::from_config(env, HttpConfig::new(BASE).unwrap());
    let state = harness.state.clone().with_signing_keys(service.clone());
    let h = Harness {
        router: komainu_http::router(state.clone()),
        state,
        ..harness
    };
    service.rotate_due(&ctx()).await.unwrap();

    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    input.access_token_format = AccessTokenFormat::Jwt;
    input.access_token_audiences = vec![ResourceUri::try_new(AUD).unwrap()];
    input.access_token_signing_alg = SigningAlgorithm::Rs256;
    let client = h.register(input).await;
    let auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", client.id(), client.secret()))
    );

    let reply = h
        .send(form("/token", &auth, "grant_type=client_credentials"))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    let token = json["access_token"].as_str().unwrap().to_owned();
    assert_eq!(token.matches('.').count(), 2);

    let jwks = h.send(get("/jwks", "")).await;
    assert_eq!(jwks.status, StatusCode::OK);
    let jwks = JwkSet::from_json(&jwks.body).unwrap();
    let validation = Validation::new(BASE, AUD).require_typ("at+jwt");
    let decoded: jwt::Decoded<Value> =
        jwt::decode(&token, jwks.keys(), &validation, h.env.clock.now()).unwrap();
    assert_eq!(decoded.header.algorithm().as_str(), "RS256");
    assert_eq!(
        decoded.claims.registered.sub.as_deref(),
        Some(client.id().as_str())
    );

    let tokens = TokenService::new(h.env.deps.clone());
    assert!(tokens.verify_access_token(&token).await.unwrap().is_some());

    let body = format!("token={token}");
    let reply = h.send(form("/revoke", &auth, &body)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    assert!(tokens.verify_access_token(&token).await.unwrap().is_none());
}

/// A token of about 15 KB (the issue limit is 15360) goes through `/introspect` and `/revoke`
/// as a form (`token=<token>&token_type_hint=access_token`) without hitting the 16384-byte
/// body limit.
#[tokio::test]
async fn a_token_of_the_issue_limit_fits_the_form_of_introspect_and_revoke() {
    use komainu_application::ScopeDefinition;
    use komainu_domain::ScopeToken;

    let base: Vec<String> = (0..420)
        .map(|i| format!("s{i:03}{}", "x".repeat(32)))
        .collect();
    let tune: Vec<String> = (0..60).map(|j| format!("t{}", "y".repeat(j))).collect();
    let scopes = base
        .iter()
        .chain(&tune)
        .map(|n| ScopeDefinition {
            name: ScopeToken::try_new(n.clone()).unwrap(),
            description: String::new(),
        })
        .collect();
    let config =
        SigningConfig::new(vec![SigningAlgorithm::Rs256], SigningPolicy::default()).unwrap();
    let env = TestEnv::new(app_config().with_scopes(scopes)).with_signing(config);
    let service = env.deps.signing_keys.clone().unwrap();
    let harness = Harness::from_config(env, HttpConfig::new(BASE).unwrap());
    let state = harness.state.clone().with_signing_keys(service.clone());
    let h = Harness {
        router: komainu_http::router(state.clone()),
        state,
        ..harness
    };
    service.rotate_due(&ctx()).await.unwrap();

    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    input.access_token_format = AccessTokenFormat::Jwt;
    input.access_token_audiences = vec![ResourceUri::try_new(AUD).unwrap()];
    input.access_token_signing_alg = SigningAlgorithm::Rs256;
    input.introspection_allowed = true;
    input.introspection_resources = vec![ResourceUri::try_new(AUD).unwrap()];
    input.allowed_scopes = komainu_domain::ScopeSet::parse(
        &base
            .iter()
            .chain(&tune)
            .cloned()
            .collect::<Vec<_>>()
            .join(" "),
    )
    .unwrap();
    input.default_scopes = input.allowed_scopes.clone();
    let client = h.register(input).await;
    let auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", client.id(), client.secret()))
    );

    // The longest token that still issues: binary search over the base scopes, then one longer
    // scope at a time (each step adds about one byte) until the next one is refused.
    let issue = |scopes: Vec<String>| {
        let h = &h;
        let auth = &auth;
        async move {
            let body = format!("grant_type=client_credentials&scope={}", scopes.join("+"));
            let reply = h.send(form("/token", auth, &body)).await;
            (reply.status == StatusCode::OK).then(|| {
                let json: Value = serde_json::from_str(&reply.body).unwrap();
                json["access_token"].as_str().unwrap().to_owned()
            })
        }
    };
    let names = |n: usize| base[..n].to_vec();
    let (mut lo, mut hi) = (1, base.len());
    assert!(issue(names(lo)).await.is_some());
    assert!(issue(names(hi)).await.is_none());
    while hi - lo > 1 {
        let mid = (lo + hi) / 2;
        if issue(names(mid)).await.is_some() {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let mut token = issue(names(lo)).await.unwrap();
    let mut refused = false;
    for t in &tune {
        let mut scopes = names(lo);
        scopes.push(t.clone());
        match issue(scopes).await {
            Some(longer) => token = longer,
            None => {
                refused = true;
                break;
            }
        }
    }
    assert!(refused, "the limit was not reached");
    assert!((15_357..=15_360).contains(&token.len()), "{}", token.len());

    let body = format!("token={token}&token_type_hint=access_token");
    assert!(body.len() < 16 * 1024);
    let reply = h.send(form("/introspect", &auth, &body)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    assert_eq!(json["active"], true);
    let reply = h.send(form("/revoke", &auth, &body)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let reply = h.send(form("/introspect", &auth, &body)).await;
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    assert_eq!(json["active"], false);
}

/// Any string of exactly 15360 bytes fits the form of `/introspect` and `/revoke`: 200, not 413.
#[tokio::test]
async fn a_15360_byte_token_parameter_is_not_a_413() {
    let h = Harness::new();
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    input.introspection_allowed = true;
    input.introspection_resources = vec![ResourceUri::try_new(AUD).unwrap()];
    let client = h.register(input).await;
    let auth = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", client.id(), client.secret()))
    );
    let body = format!("token={}&token_type_hint=access_token", "a".repeat(15_360));
    assert!(body.len() <= 16 * 1024);
    let reply = h.send(form("/introspect", &auth, &body)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let json: Value = serde_json::from_str(&reply.body).unwrap();
    assert_eq!(json["active"], false);
    let reply = h.send(form("/revoke", &auth, &body)).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
}
