//! DPoP at the token endpoint (RFC 9449; design F-1 to F-6, F-8, F-10, F-12).

mod common;

use common::*;
use komainu_application::AuditKind;
use komainu_application::{DpopNonceSecret, DpopPolicy, IntrospectionRequest, TokenError};
use komainu_domain::GrantType;
use komainu_jose::SigningKey;
use std::time::Duration;

fn now(fx: &Fixture) -> i64 {
    fx.env.deps.clock.now().unix_timestamp()
}

fn cc() -> (Fixture, Registered) {
    let fx = Fixture::new();
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    let client = register(&fx, input);
    (fx, client)
}

fn cc_request(fx: &Fixture, key: &DpopKey, jti: &str) -> komainu_application::TokenRequest {
    with_dpop(
        grant_request("client_credentials", Some("read")),
        key.proof(jti, now(fx), None),
    )
}

fn nonce_fixture() -> Fixture {
    let policy = DpopPolicy::new()
        .with_nonce(
            DpopNonceSecret::new(vec![7; 32]).unwrap(),
            Duration::from_secs(300),
        )
        .unwrap();
    Fixture::with_config(config().with_dpop(policy))
}

#[test]
fn a_proof_makes_a_dpop_bound_token() {
    let (fx, client) = cc();
    let key = DpopKey::new();
    let response = exchange(&fx, client.basic(), cc_request(&fx, &key, "j1")).unwrap();
    assert_eq!(response.token_type, "DPoP");
    let info = block_on(fx.token.verify_access_token(response.access_token.expose()))
        .unwrap()
        .unwrap();
    assert_eq!(info.dpop_jkt.unwrap().as_str(), key.jkt);
}

#[test]
fn without_a_proof_the_token_is_a_bearer_token() {
    let (fx, client) = cc();
    let response = exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", None),
    )
    .unwrap();
    assert_eq!(response.token_type, "Bearer");
    let info = block_on(fx.token.verify_access_token(response.access_token.expose()))
        .unwrap()
        .unwrap();
    assert!(info.dpop_jkt.is_none());
}

#[test]
fn a_bad_proof_is_invalid_dpop_proof() {
    let (fx, client) = cc();
    let request = with_dpop(
        grant_request("client_credentials", None),
        "garbage".to_owned(),
    );
    assert!(matches!(
        exchange(&fx, client.basic(), request),
        Err(TokenError::InvalidDpopProof)
    ));
    // Wrong htu and wrong htm.
    let key = DpopKey::new();
    for proof in [
        key.proof_for("POST", "https://other.example/token", "j", now(&fx), None),
        key.proof_for("GET", &format!("{ISSUER}/token"), "j", now(&fx), None),
        key.proof("j", now(&fx) - 3600, None),
    ] {
        let request = with_dpop(grant_request("client_credentials", None), proof);
        assert!(matches!(
            exchange(&fx, client.basic(), request),
            Err(TokenError::InvalidDpopProof)
        ));
    }
}

#[test]
fn a_replayed_proof_is_rejected() {
    let (fx, client) = cc();
    let key = DpopKey::new();
    exchange(&fx, client.basic(), cc_request(&fx, &key, "same")).unwrap();
    assert!(matches!(
        exchange(&fx, client.basic(), cc_request(&fx, &key, "same")),
        Err(TokenError::InvalidDpopProof)
    ));
    // A fresh jti works.
    exchange(&fx, client.basic(), cc_request(&fx, &key, "other")).unwrap();
}

#[test]
fn a_proof_is_consumed_even_when_client_authentication_fails() {
    let (fx, client) = cc();
    let key = DpopKey::new();
    let wrong = komainu_application::ClientAuthentication::Basic {
        client_id: client.id.as_inner().to_string(),
        secret: komainu_domain::Secret::new("wrong".to_owned()),
    };
    assert!(exchange(&fx, wrong, cc_request(&fx, &key, "j")).is_err());
    assert!(matches!(
        exchange(&fx, client.basic(), cc_request(&fx, &key, "j")),
        Err(TokenError::InvalidDpopProof)
    ));
}

#[test]
fn a_dpop_bound_client_must_present_a_proof() {
    let (fx, client) = cc();
    require_dpop(&fx, &client.id);
    assert!(matches!(
        exchange(
            &fx,
            client.basic(),
            grant_request("client_credentials", None)
        ),
        Err(TokenError::InvalidDpopProof)
    ));
    let key = DpopKey::new();
    let response = exchange(&fx, client.basic(), cc_request(&fx, &key, "j")).unwrap();
    assert_eq!(response.token_type, "DPoP");
}

#[test]
fn introspection_shows_the_binding() {
    const API: &str = "https://api.example";
    let fx = Fixture::new();
    let api = komainu_domain::ResourceUri::try_new(API.to_owned()).unwrap();
    let rs = register(
        &fx,
        komainu_application::RegisterClient {
            client_id: None,
            introspection_allowed: true,
            introspection_resources: vec![api.clone()],
            ..confidential(&ALL_GRANTS)
        },
    );
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    input.access_token_audiences = vec![api];
    let client = register(&fx, input);
    let key = DpopKey::new();
    let bound = exchange(&fx, client.basic(), cc_request(&fx, &key, "j")).unwrap();
    let bearer = exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", None),
    )
    .unwrap();
    let introspect = |token: &str| {
        let result = block_on(fx.token.introspect(
            &ctx(),
            rs.basic(),
            IntrospectionRequest {
                token: Some(token.to_owned()),
                ..IntrospectionRequest::default()
            },
        ))
        .unwrap();
        serde_json::to_value(&result).unwrap()
    };
    let json = introspect(bound.access_token.expose());
    assert_eq!(json["active"], true);
    assert_eq!(json["token_type"], "DPoP");
    assert_eq!(json["cnf"]["jkt"], key.jkt);
    let json = introspect(bearer.access_token.expose());
    assert_eq!(json["active"], true);
    assert_eq!(json["token_type"], "Bearer");
    assert!(json.get("cnf").is_none());
}

#[test]
fn nonce_is_required_when_configured() {
    let fx = nonce_fixture();
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    let client = register(&fx, input);
    let key = DpopKey::new();
    let nonce = fx.token.dpop_nonce().unwrap();
    assert!(matches!(
        exchange(&fx, client.basic(), cc_request(&fx, &key, "j")),
        Err(TokenError::UseDpopNonce)
    ));
    // A wrong nonce is use_dpop_nonce too.
    let request = with_dpop(
        grant_request("client_credentials", None),
        key.proof("j", now(&fx), Some("bogus")),
    );
    assert!(matches!(
        exchange(&fx, client.basic(), request),
        Err(TokenError::UseDpopNonce)
    ));
    // The rejected proofs did not use up their jti.
    let request = with_dpop(
        grant_request("client_credentials", None),
        key.proof("j", now(&fx), Some(&nonce)),
    );
    exchange(&fx, client.basic(), request).unwrap();
    // No proof, no nonce needed.
    exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", None),
    )
    .unwrap();
}

#[test]
fn nonce_is_not_issued_when_off() {
    assert!(Fixture::new().token.dpop_nonce().is_none());
}

#[test]
fn a_public_clients_refresh_token_is_bound_to_the_proof_key() {
    let (fx, id, code) = public_client_flow(config(), "read");
    let auth = || komainu_application::ClientAuthentication::PublicId {
        client_id: id.clone(),
    };
    let key = DpopKey::new();
    let first = exchange(
        &fx,
        auth(),
        with_dpop(code_request(&code), key.proof("a", now(&fx), None)),
    )
    .unwrap();
    assert_eq!(first.token_type, "DPoP");
    let refresh = first.refresh_token.unwrap();
    // Without a proof, or with another key, the refresh fails and the token survives.
    assert!(matches!(
        exchange(&fx, auth(), refresh_request(refresh.expose(), None)),
        Err(TokenError::InvalidGrant)
    ));
    let other = DpopKey::new();
    assert!(matches!(
        exchange(
            &fx,
            auth(),
            with_dpop(
                refresh_request(refresh.expose(), None),
                other.proof("b", now(&fx), None)
            )
        ),
        Err(TokenError::InvalidGrant)
    ));
    let second = exchange(
        &fx,
        auth(),
        with_dpop(
            refresh_request(refresh.expose(), None),
            key.proof("c", now(&fx), None),
        ),
    )
    .unwrap();
    assert_eq!(second.token_type, "DPoP");
    // The token is sender-constrained, so it is not rotated and can be used again (F-2).
    assert!(second.refresh_token.is_none());
    let third = exchange(
        &fx,
        auth(),
        with_dpop(
            refresh_request(refresh.expose(), None),
            key.proof("d", now(&fx), None),
        ),
    )
    .unwrap();
    assert!(third.refresh_token.is_none());
}

#[test]
fn an_unbound_public_token_is_rotated_into_one_bound_to_the_proof_key() {
    let (fx, id, code) = public_client_flow(config(), "read");
    let auth = || komainu_application::ClientAuthentication::PublicId {
        client_id: id.clone(),
    };
    let first = exchange(&fx, auth(), code_request(&code)).unwrap();
    let r1 = first.refresh_token.unwrap();
    let key = DpopKey::new();
    let second = exchange(
        &fx,
        auth(),
        with_dpop(
            refresh_request(r1.expose(), None),
            key.proof("a", now(&fx), None),
        ),
    )
    .unwrap();
    // F-10: the unbound token is rotated, and the new one is bound to the key.
    let r2 = second.refresh_token.unwrap();
    // R2 is bound to the key: without a proof it is refused, and it is not consumed.
    assert!(matches!(
        exchange(&fx, auth(), refresh_request(r2.expose(), None)),
        Err(TokenError::InvalidGrant)
    ));
    let third = exchange(
        &fx,
        auth(),
        with_dpop(
            refresh_request(r2.expose(), None),
            key.proof("b", now(&fx), None),
        ),
    )
    .unwrap();
    assert!(third.refresh_token.is_none());
    let again = exchange(
        &fx,
        auth(),
        with_dpop(
            refresh_request(r2.expose(), None),
            key.proof("c", now(&fx), None),
        ),
    )
    .unwrap();
    assert!(again.refresh_token.is_none());
}

#[test]
fn audit_records_the_dpop_jkt() {
    let (fx, client) = cc();
    let key = DpopKey::new();
    exchange(&fx, client.basic(), cc_request(&fx, &key, "j")).unwrap();
    let events = fx.env.store.audit_events();
    let issued = events
        .iter()
        .find(|e| e.kind == AuditKind::TokenIssued)
        .unwrap();
    assert_eq!(issued.details["dpop_jkt"], key.jkt);
}

#[test]
fn a_confidential_clients_refresh_token_is_not_bound() {
    let fx = Fixture::new();
    let client = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    let code = obtain_code(&fx, &client.id, "alice", &[("scope", "read")]);
    let key = DpopKey::new();
    let first = exchange(
        &fx,
        client.basic(),
        with_dpop(code_request(&code), key.proof("a", now(&fx), None)),
    )
    .unwrap();
    assert_eq!(first.token_type, "DPoP");
    let refresh = first.refresh_token.unwrap();
    // Without a proof: a Bearer token. The refresh token is not rotated and stays unbound.
    let second = exchange(&fx, client.basic(), refresh_request(refresh.expose(), None)).unwrap();
    assert_eq!(second.token_type, "Bearer");
    assert!(second.refresh_token.is_none());
    // With another key.
    let other = DpopKey::new();
    let third = exchange(
        &fx,
        client.basic(),
        with_dpop(
            refresh_request(refresh.expose(), None),
            other.proof("b", now(&fx), None),
        ),
    )
    .unwrap();
    assert_eq!(third.token_type, "DPoP");
}

// ---- iat leeway per client (fapi2-mode design 5.6) ----

fn leeway_fixture(secs: u64) -> Fixture {
    let policy = DpopPolicy::new()
        .with_iat_leeway(Duration::from_secs(secs))
        .unwrap();
    Fixture::with_config(config().with_dpop(policy))
}

/// Registers a FAPI client and a plain one; returns each one's result for a proof made `offset`
/// seconds after the server's clock.
fn leeway_results(secs: u64, offset: i64) -> (bool, bool) {
    let fx = leeway_fixture(secs);
    let ec = SigningKey::generate_es256().unwrap();
    let fapi = register_fapi2(&fx, &ec);
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    let plain = register(&fx, input);
    let key = DpopKey::new();
    let request = |jti: &str| {
        with_dpop(
            grant_request("client_credentials", Some("read")),
            key.proof(jti, now(&fx) + offset, None),
        )
    };
    let fapi_auth = assertion_auth(Some(&fapi), assertion(&fx, &ec, &fapi, "a1"));
    let fapi_ok = match exchange(&fx, fapi_auth, request("p1")) {
        Ok(_) => true,
        Err(TokenError::InvalidDpopProof) => false,
        Err(other) => panic!("unexpected {other:?}"),
    };
    let plain_ok = match exchange(&fx, plain.basic(), request("p2")) {
        Ok(_) => true,
        Err(TokenError::InvalidDpopProof) => false,
        Err(other) => panic!("unexpected {other:?}"),
    };
    (fapi_ok, plain_ok)
}

#[test]
fn a_fapi_client_gets_at_most_60_seconds_of_iat_leeway() {
    // Server leeway 120: the FAPI client is held to 60.
    assert_eq!(leeway_results(120, 90), (false, true));
    assert_eq!(leeway_results(60, 60), (true, true));
    assert_eq!(leeway_results(60, 61), (false, false));
}

#[test]
fn a_fapi_client_gets_at_least_10_seconds_of_iat_leeway() {
    // Server leeway 5: the FAPI client is given 10.
    assert_eq!(leeway_results(5, 8), (true, false));
    assert_eq!(leeway_results(5, 10), (true, false));
    assert_eq!(leeway_results(5, 11), (false, false));
}

#[test]
fn a_proof_outside_the_client_leeway_is_still_recorded() {
    let fx = leeway_fixture(5);
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    let client = register(&fx, input);
    let key = DpopKey::new();
    let request = || {
        with_dpop(
            grant_request("client_credentials", Some("read")),
            key.proof("same", now(&fx) + 8, None),
        )
    };
    assert!(matches!(
        exchange(&fx, client.basic(), request()),
        Err(TokenError::InvalidDpopProof)
    ));
    // The jti was recorded by the first, unauthenticated step.
    let recorded = fx.env.store.state().used_assertions;
    assert!(
        recorded.keys().any(|(kind, issuer, jti)| {
            *kind == komainu_application::AssertionKind::DpopProof
                && issuer == &key.jkt
                && jti == "same"
        }),
        "{recorded:?}"
    );
}

// ---- RS256 proofs (fapi2-mode design 5.6, F-10) ----

#[test]
fn an_rs256_proof_is_refused_for_a_fapi_client_only() {
    let fx = Fixture::new();
    let ec = SigningKey::generate_es256().unwrap();
    let fapi = register_fapi2(&fx, &ec);
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    let plain = register(&fx, input);
    let rsa = rsa_key();
    let request = |jti: &str| {
        with_dpop(
            grant_request("client_credentials", Some("read")),
            rs256_dpop_proof(&rsa, "POST", &format!("{ISSUER}/token"), jti, now(&fx)),
        )
    };
    let fapi_auth = assertion_auth(Some(&fapi), assertion(&fx, &ec, &fapi, "a1"));
    let err = exchange(&fx, fapi_auth, request("p1")).unwrap_err();
    assert!(matches!(err, TokenError::InvalidDpopProof), "{err:?}");
    // The client authenticated (alg check, not a failed login), and the same proof passes a
    // plain client.
    assert!(failure_reasons(&fx).is_empty());
    exchange(&fx, plain.basic(), request("p2")).unwrap();
    // An ES256 proof still passes for the FAPI client.
    let key = DpopKey::new();
    let fapi_auth = assertion_auth(Some(&fapi), assertion(&fx, &ec, &fapi, "a2"));
    exchange(
        &fx,
        fapi_auth,
        with_dpop(
            grant_request("client_credentials", Some("read")),
            key.proof("p3", now(&fx), None),
        ),
    )
    .unwrap();
}
