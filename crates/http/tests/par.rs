//! Acceptance tests for `POST /par` (RFC 9126 design F-1 to F-3, F-9, N-1).

mod common;

use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::*;
use komainu_application::Clock;
use komainu_domain::{GrantType, Origin};
use komainu_jose::jws::SignOptions;
use komainu_jose::jwt::{self, Audience, Claims, RegisteredClaims};
use komainu_jose::{Kid, SigningKey};
use serde_json::{Map, Value, json};
use time::Duration;

const APP: &str = "https://app.example";
const EVIL: &str = "https://evil.example";
const PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

fn basic(id: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
}

fn par(origin: Option<&str>, content_type: &str, auth: Option<&str>, body: &str) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri("/par")
        .header(header::CONTENT_TYPE, content_type);
    if let Some(origin) = origin {
        builder = builder.header(header::ORIGIN, origin);
    }
    if let Some(auth) = auth {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    builder.body(Body::from(body.to_owned())).unwrap()
}

fn form(auth: Option<&str>, body: &str) -> Request<Body> {
    par(None, "application/x-www-form-urlencoded", auth, body)
}

/// The authorization request parameters without `client_id`.
fn pushed_params(extra: &str) -> String {
    authorize_uri("x", extra)
        .split_once('?')
        .unwrap()
        .1
        .replace("client_id=x&", "")
}

fn json(body: &str) -> serde_json::Value {
    serde_json::from_str(body).unwrap()
}

#[tokio::test]
async fn a_pushed_request_is_stored_and_answered_with_201() {
    let h = Harness::new();
    let c = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let reply = h
        .send(form(Some(&basic(&c.id(), &c.secret())), &pushed_params("")))
        .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    assert_eq!(reply.header("pragma"), Some("no-cache"));
    assert_eq!(
        reply.header("content-type"),
        Some("application/json;charset=UTF-8")
    );
    let body = json(&reply.body);
    let request_uri = body["request_uri"].as_str().unwrap();
    assert_eq!(request_uri.strip_prefix(PREFIX).unwrap().len(), 43);
    assert_eq!(body["expires_in"], 60);
    assert_eq!(h.env.store.state().pushed_authorization_requests.len(), 1);
}

#[tokio::test]
async fn client_id_in_the_body_is_accepted_with_post_authentication() {
    let h = Harness::new();
    let mut input = confidential(&[GrantType::AuthorizationCode]);
    input.auth_method = komainu_domain::TokenEndpointAuthMethod::ClientSecretPost;
    let c = h.register(input).await;
    let body = format!(
        "client_id={}&client_secret={}&{}",
        c.id(),
        c.secret(),
        pushed_params("")
    );
    assert_eq!(h.send(form(None, &body)).await.status, StatusCode::CREATED);
}

#[tokio::test]
async fn a_body_client_id_that_differs_from_the_authenticated_client_is_400() {
    let h = Harness::new();
    let c = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let other = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let body = format!("client_id={}&{}", other.id(), pushed_params(""));
    let reply = h
        .send(form(Some(&basic(&c.id(), &c.secret())), &body))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(json(&reply.body)["error"], "invalid_request");
    assert_eq!(h.env.store.state().pushed_authorization_requests.len(), 0);
}

#[tokio::test]
async fn an_invalid_request_is_400_with_the_authorize_error_code() {
    let h = Harness::new();
    let c = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let auth = basic(&c.id(), &c.secret());
    for (extra, error) in [
        ("&scope=admin", "invalid_scope"),
        ("&resource=not+a+uri", "invalid_target"),
        ("&request_uri=urn%3Ax", "invalid_request"),
        ("&dpop_jkt=short", "invalid_request"),
    ] {
        // Later duplicates are not allowed, so the scope is replaced by building the body by hand.
        let body = if extra.starts_with("&scope") {
            pushed_params("").replace("scope=read", &extra[1..])
        } else {
            pushed_params(extra)
        };
        let reply = h.send(form(Some(&auth), &body)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{extra}");
        let body = json(&reply.body);
        assert_eq!(body["error"], error, "{extra}");
        assert!(body["error_description"].is_string());
        assert_eq!(reply.header("cache-control"), Some("no-store"));
    }
    assert_eq!(h.env.store.state().pushed_authorization_requests.len(), 0);
}

#[tokio::test]
async fn failed_authentication_is_401_and_basic_adds_www_authenticate() {
    let h = Harness::new();
    let c = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let reply = h
        .send(form(Some(&basic(&c.id(), "wrong")), &pushed_params("")))
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(json(&reply.body)["error"], "invalid_client");
    assert_eq!(
        reply.header("www-authenticate"),
        Some(r#"Basic realm="komainu""#)
    );

    let body = format!(
        "client_id={}&client_secret=wrong&{}",
        c.id(),
        pushed_params("")
    );
    let reply = h.send(form(None, &body)).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.header("www-authenticate"), None);

    let reply = h.send(form(None, &pushed_params(""))).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_body_that_is_not_a_form_is_400() {
    let h = Harness::new();
    let c = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let reply = h
        .send(par(
            None,
            "application/json",
            Some(&basic(&c.id(), &c.secret())),
            "{}",
        ))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(json(&reply.body)["error"], "invalid_request");
}

#[tokio::test]
async fn an_oversized_body_is_413() {
    let h = Harness::new();
    let body = format!("{}&x={}", pushed_params(""), "a".repeat(17 * 1024));
    let reply = h.send(form(None, &body)).await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);
}

/// Pushes `pushed_params(extra)` for `c`, then goes through `/authorize` with the `request_uri`
/// as alice. Returns the code and the `/authorize` URI.
async fn push_and_authorize(h: &Harness, c: &Registered, extra: &str) -> (String, String) {
    push_and_authorize_with(h, c, extra, None).await
}

/// Pushes `pushed_params(extra)` for `c` and returns the `request_uri`.
async fn push_request_uri(
    h: &Harness,
    c: &Registered,
    extra: &str,
    proof: Option<String>,
) -> String {
    let mut request = form(Some(&basic(&c.id(), &c.secret())), &pushed_params(extra));
    if let Some(proof) = proof {
        request.headers_mut().insert("dpop", value(&proof));
    }
    let pushed = h.send(request).await;
    assert_eq!(pushed.status, StatusCode::CREATED);
    json(&pushed.body)["request_uri"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Gets `/authorize` with `request_uri` and returns the URI, the `request_id` and the CSRF value
/// of the login redirect.
async fn load_authorize(
    h: &Harness,
    c: &Registered,
    request_uri: &str,
) -> (String, String, String) {
    let uri = format!(
        "/authorize?client_id={}&request_uri={}",
        c.id(),
        request_uri.replace(':', "%3A")
    );
    let started = h.send(get(&uri, "")).await;
    assert_eq!(started.status, StatusCode::SEE_OTHER, "{}", started.body);
    let rid = query_param(started.location(), "request_id").unwrap();
    let csrf = started.cookie_value("komainu_csrf").unwrap();
    (uri, rid, csrf)
}

/// Logs in as `alice` and approves the request. Returns the decision reply and the session value.
async fn login_and_consent(h: &Harness, rid: &str, csrf: &str) -> (Reply, String) {
    let csrf_cookie = format!("komainu_csrf={csrf}");
    let login = h
        .send(post_form(
            "/login",
            &csrf_cookie,
            &format!("request_id={rid}&csrf_token={csrf}&username=alice&password=correct+horse"),
        ))
        .await;
    let session = login.cookie_value("komainu_session").unwrap();
    let decision = h
        .send(post_form(
            "/authorize/decision",
            &format!("{csrf_cookie}; komainu_session={session}"),
            &format!("request_id={rid}&csrf_token={csrf}&decision=approve"),
        ))
        .await;
    (decision, session)
}

async fn push_and_authorize_with(
    h: &Harness,
    c: &Registered,
    extra: &str,
    proof: Option<String>,
) -> (String, String) {
    let request_uri = push_request_uri(h, c, extra, proof).await;
    let (uri, rid, csrf) = load_authorize(h, c, &request_uri).await;
    let (decision, _) = login_and_consent(h, &rid, &csrf).await;
    assert_eq!(
        query_param(decision.location(), "state").as_deref(),
        Some("xyz")
    );
    (query_param(decision.location(), "code").unwrap(), uri)
}

/// The `request_uri` can be loaded twice before an authorization completes; once one completes,
/// the request made from the other load cannot.
#[tokio::test]
async fn a_request_made_from_a_used_request_uri_cannot_be_decided() {
    let h = Harness::new();
    h.create_user("alice").await;
    let c = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let request_uri = push_request_uri(&h, &c, "", None).await;
    let (_, rid_a, csrf_a) = load_authorize(&h, &c, &request_uri).await;
    let (_, rid_b, csrf_b) = load_authorize(&h, &c, &request_uri).await;
    assert_ne!(rid_a, rid_b);
    assert_ne!(csrf_a, csrf_b);

    let (decision, session) = login_and_consent(&h, &rid_b, &csrf_b).await;
    assert!(query_param(decision.location(), "code").is_some());

    let late = h
        .send(post_form(
            "/authorize/decision",
            &format!("komainu_csrf={csrf_a}; komainu_session={session}"),
            &format!("request_id={rid_a}&csrf_token={csrf_a}&decision=approve"),
        ))
        .await;
    assert_eq!(late.status, StatusCode::BAD_REQUEST);
    assert!(
        late.body
            .contains("The request_uri is invalid, expired or already used."),
        "{}",
        late.body
    );
}

const CODE_EXCHANGE: &str = "grant_type=authorization_code&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_verifier=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[tokio::test]
async fn push_authorize_and_redeem() {
    let h = Harness::new();
    h.create_user("alice").await;
    let c = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let (code, uri) = push_and_authorize(&h, &c, "").await;

    let tokens = h
        .send(form_to(
            "/token",
            Some(&basic(&c.id(), &c.secret())),
            &format!("{CODE_EXCHANGE}&code={code}"),
        ))
        .await;
    assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
    assert!(json(&tokens.body)["access_token"].is_string());

    // The `request_uri` is single use.
    let again = h.send(get(&uri, "")).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
}

/// RFC 9449 §10.1: a pushed `dpop_jkt` binds the code to the key like one sent to `/authorize`.
#[tokio::test]
async fn a_pushed_dpop_jkt_binds_the_code() {
    let h = Harness::new();
    h.create_user("alice").await;
    let c = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let key = DpopKey::new();
    let (code, _) = push_and_authorize(&h, &c, &format!("&dpop_jkt={}", key.jkt)).await;
    let auth = basic(&c.id(), &c.secret());
    let body = format!("{CODE_EXCHANGE}&code={code}");
    let without = h.send(form_to("/token", Some(&auth), &body)).await;
    assert_eq!(without.status, StatusCode::BAD_REQUEST);
    assert_eq!(json(&without.body)["error"], "invalid_grant");
    let mut request = form_to("/token", Some(&auth), &body);
    request
        .headers_mut()
        .insert("dpop", key.proof(&h, "j1", None).parse().unwrap());
    let with = h.send(request).await;
    assert_eq!(with.status, StatusCode::OK, "{}", with.body);
    assert_eq!(json(&with.body)["token_type"], "DPoP");
}

fn form_to(uri: &str, auth: Option<&str>, body: &str) -> Request<Body> {
    let mut request = form(auth, body);
    *request.uri_mut() = uri.parse().unwrap();
    request
}

async fn spa(h: &Harness) -> String {
    let mut input = public(&[GrantType::AuthorizationCode], REDIRECT);
    input.allowed_origins = vec![Origin::try_new(APP.to_owned()).unwrap()];
    h.register(input).await.id()
}

fn vary_has_origin(reply: &Reply) -> bool {
    reply
        .headers
        .get_all(header::VARY)
        .iter()
        .any(|v| v.to_str().unwrap().contains("Origin"))
}

#[tokio::test]
async fn cors_follows_the_public_clients_allowed_origins() {
    let h = Harness::with_public_clients();
    let id = spa(&h).await;
    let body = format!("client_id={id}&{}", pushed_params(""));
    let allowed = h
        .send(par(
            Some(APP),
            "application/x-www-form-urlencoded",
            None,
            &body,
        ))
        .await;
    assert_eq!(allowed.status, StatusCode::CREATED);
    assert_eq!(allowed.header("access-control-allow-origin"), Some(APP));
    assert!(vary_has_origin(&allowed));

    let evil = h
        .send(par(
            Some(EVIL),
            "application/x-www-form-urlencoded",
            None,
            &body,
        ))
        .await;
    assert_eq!(evil.status, StatusCode::CREATED);
    assert_eq!(evil.header("access-control-allow-origin"), None);
    assert!(vary_has_origin(&evil));
}

#[tokio::test]
async fn preflight_answers_any_origin() {
    let h = Harness::with_public_clients();
    let request = Request::builder()
        .method("OPTIONS")
        .uri("/par")
        .header(header::ORIGIN, EVIL)
        .header("access-control-request-method", "POST")
        .body(Body::empty())
        .unwrap();
    let reply = h.send(request).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    assert_eq!(reply.header("access-control-allow-origin"), Some(EVIL));
    assert_eq!(reply.header("access-control-allow-methods"), Some("POST"));
}

// ---- DPoP proof at /par (RFC 9449 section 10.1; design F-1, F-3, F-4, F-6, F-8) ----

fn dpop_par(auth: &str, proofs: &[HeaderValue], body: &str) -> Request<Body> {
    let mut request = form(Some(auth), body);
    for proof in proofs {
        request.headers_mut().append("dpop", proof.clone());
    }
    request
}

fn value(proof: &str) -> HeaderValue {
    proof.parse().unwrap()
}

#[tokio::test]
async fn a_proof_binds_the_code_to_its_key() {
    let h = Harness::new();
    h.create_user("alice").await;
    let c = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let key = DpopKey::new();
    let proof = key.proof_for(&h, "/par", "p1", None);
    let (code, _) = push_and_authorize_with(&h, &c, "", Some(proof)).await;
    let auth = basic(&c.id(), &c.secret());
    let body = format!("{CODE_EXCHANGE}&code={code}");
    let other = DpopKey::new();
    let mut request = form_to("/token", Some(&auth), &body);
    request
        .headers_mut()
        .insert("dpop", value(&other.proof(&h, "t1", None)));
    let wrong = h.send(request).await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert_eq!(json(&wrong.body)["error"], "invalid_grant");
    let mut request = form_to("/token", Some(&auth), &body);
    request
        .headers_mut()
        .insert("dpop", value(&key.proof(&h, "t2", None)));
    let ok = h.send(request).await;
    assert_eq!(ok.status, StatusCode::OK, "{}", ok.body);
    assert_eq!(json(&ok.body)["token_type"], "DPoP");
}

#[tokio::test]
async fn a_proof_for_token_is_invalid_and_a_par_proof_is_not_valid_at_token() {
    let h = Harness::new();
    let c = h
        .register(confidential(&[
            GrantType::AuthorizationCode,
            GrantType::ClientCredentials,
        ]))
        .await;
    let auth = basic(&c.id(), &c.secret());
    let key = DpopKey::new();
    let reply = h
        .send(dpop_par(
            &auth,
            &[value(&key.proof(&h, "j1", None))],
            &pushed_params(""),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(json(&reply.body)["error"], "invalid_dpop_proof");
    assert_eq!(h.env.store.state().pushed_authorization_requests.len(), 0);

    let mut request = form_to("/token", Some(&auth), "grant_type=client_credentials");
    request
        .headers_mut()
        .insert("dpop", value(&key.proof_for(&h, "/par", "j2", None)));
    let reply = h.send(request).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(json(&reply.body)["error"], "invalid_dpop_proof");
}

#[tokio::test]
async fn a_repeated_or_non_ascii_dpop_header_is_invalid_dpop_proof() {
    let h = Harness::new();
    let c = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let auth = basic(&c.id(), &c.secret());
    let key = DpopKey::new();
    let two = [
        value(&key.proof_for(&h, "/par", "j1", None)),
        value(&key.proof_for(&h, "/par", "j2", None)),
    ];
    let non_ascii = [HeaderValue::from_bytes(b"caf\xe9").unwrap()];
    for proofs in [&two[..], &non_ascii[..]] {
        let reply = h.send(dpop_par(&auth, proofs, &pushed_params(""))).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        let body = json(&reply.body);
        assert_eq!(body["error"], "invalid_dpop_proof");
        assert_eq!(body["error_description"], "The DPoP proof is invalid.");
    }
    assert_eq!(h.env.store.state().pushed_authorization_requests.len(), 0);
}

#[tokio::test]
async fn a_nonce_is_required_and_announced_when_configured() {
    let h = nonce_harness();
    let c = h
        .register(confidential(&[GrantType::AuthorizationCode]))
        .await;
    let auth = basic(&c.id(), &c.secret());
    let key = DpopKey::new();
    let reply = h
        .send(dpop_par(
            &auth,
            &[value(&key.proof_for(&h, "/par", "j1", None))],
            &pushed_params(""),
        ))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let body = json(&reply.body);
    assert_eq!(body["error"], "use_dpop_nonce");
    assert_eq!(
        body["error_description"],
        "The DPoP proof must contain the server-provided nonce."
    );
    let nonce = reply.header("dpop-nonce").expect("DPoP-Nonce").to_owned();
    let retry = h
        .send(dpop_par(
            &auth,
            &[value(&key.proof_for(&h, "/par", "j2", Some(&nonce)))],
            &pushed_params(""),
        ))
        .await;
    assert_eq!(retry.status, StatusCode::CREATED, "{}", retry.body);
    assert!(retry.header("dpop-nonce").is_some());
}

#[tokio::test]
async fn the_nonce_header_is_on_every_response_only_when_configured() {
    for (h, configured) in [(nonce_harness(), true), (Harness::new(), false)] {
        let c = h
            .register(confidential(&[GrantType::AuthorizationCode]))
            .await;
        let auth = basic(&c.id(), &c.secret());
        let created = h.send(form(Some(&auth), &pushed_params(""))).await;
        let invalid = h.send(form(Some(&auth), "response_type=code")).await;
        let denied = h
            .send(form(Some(&basic(&c.id(), "wrong")), &pushed_params("")))
            .await;
        assert_eq!(created.status, StatusCode::CREATED);
        assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
        assert_eq!(json(&invalid.body)["error"], "invalid_request");
        assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
        for reply in [created, invalid, denied] {
            assert_eq!(reply.header("dpop-nonce").is_some(), configured);
            assert_eq!(
                reply.header("access-control-expose-headers"),
                Some("DPoP-Nonce")
            );
        }
    }
}

// ---- request objects (RFC 9101) ----

const ASSERTION_TYPE: &str = "urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer";

fn signed(h: &Harness, key: &SigningKey, iss: &str, aud: &str, claims: Value, typ: &str) -> String {
    let now = h.env.clock.now();
    let Value::Object(custom) = claims else {
        panic!("claims must be an object")
    };
    jwt::encode(
        &Claims {
            registered: RegisteredClaims {
                iss: Some(iss.to_owned()),
                sub: None,
                aud: Some(Audience::One(aud.to_owned())),
                exp: Some(now + Duration::seconds(300)),
                nbf: Some(now),
                iat: None,
                jti: Some("obj".to_owned()),
            },
            custom,
        },
        key,
        &SignOptions::new().typ(typ),
    )
    .unwrap()
}

/// A `/par` request that authenticates with a client assertion and sends `request`.
fn par_with_request(
    h: &Harness,
    key: &SigningKey,
    id: &str,
    request: &str,
    extra: &str,
) -> Request<Body> {
    let now = h.env.clock.now();
    let assertion = jwt::encode(
        &Claims {
            registered: RegisteredClaims {
                iss: Some(id.to_owned()),
                sub: Some(id.to_owned()),
                aud: Some(Audience::One(BASE.to_owned())),
                exp: Some(now + Duration::seconds(60)),
                nbf: None,
                iat: None,
                jti: Some(format!("a-{}", request.len())),
            },
            custom: Map::new(),
        },
        key,
        &SignOptions::new(),
    )
    .unwrap();
    let body = format!(
        "client_assertion_type={ASSERTION_TYPE}&client_assertion={assertion}&request={request}{extra}"
    );
    form(None, &body)
}

fn object_claims(id: &str) -> Value {
    json!({
        "client_id": id,
        "response_type": "code",
        "redirect_uri": REDIRECT,
        "scope": "read",
        "state": "xyz",
        "code_challenge": CODE_CHALLENGE,
        "code_challenge_method": "S256",
    })
}

async fn jwks_client(h: &Harness) -> (Registered, SigningKey) {
    let key = SigningKey::generate_es256()
        .unwrap()
        .with_kid(Kid::try_new("k1".to_owned()).unwrap());
    let c = h
        .register(private_key_jwt(&[GrantType::AuthorizationCode], &[&key]))
        .await;
    (c, key)
}

#[tokio::test]
async fn a_signed_request_object_alone_is_pushed() {
    let h = Harness::new();
    let (c, key) = jwks_client(&h).await;
    let object = signed(
        &h,
        &key,
        &c.id(),
        BASE,
        object_claims(&c.id()),
        "oauth-authz-req+jwt",
    );
    // The body's other parameters are not used, so a bad one does not matter.
    let request = par_with_request(&h, &key, &c.id(), &object, "&scope=admin");
    let reply = h.send(request).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
    let body = json(&reply.body);
    assert!(body["request_uri"].as_str().unwrap().starts_with(PREFIX));
    let state = h.env.store.state();
    let row = state.pushed_authorization_requests.values().next().unwrap();
    assert!(
        row.parameters
            .contains(&("scope".to_owned(), "read".to_owned()))
    );
}

#[tokio::test]
async fn a_bad_request_object_is_400_invalid_request_object() {
    let h = Harness::new();
    let (c, key) = jwks_client(&h).await;
    let object = signed(&h, &key, &c.id(), BASE, object_claims(&c.id()), "JWT");
    let reply = h
        .send(par_with_request(&h, &key, &c.id(), &object, ""))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    assert_eq!(
        json(&reply.body),
        json!({
            "error": "invalid_request_object",
            "error_description": "request object typ is not allowed",
        })
    );
    assert_eq!(h.env.store.state().pushed_authorization_requests.len(), 0);
}

#[tokio::test]
async fn a_signed_request_object_can_be_required_for_a_client() {
    let h = Harness::new();
    let key = SigningKey::generate_es256().unwrap();
    let mut input = private_key_jwt(&[GrantType::AuthorizationCode], &[&key]);
    input.authorization.require_signed_request_object = true;
    let c = h.register(input).await;
    let reply = h.send(par_with_request(&h, &key, &c.id(), "", "")).await;
    // `request=` is empty, so it is absent.
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let body = json(&reply.body);
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(
        body["error_description"],
        "signed request object is required"
    );
}
