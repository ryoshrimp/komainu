//! `resource` (RFC 8707) at the token endpoint: the audience of access tokens.

mod common;

use common::*;
use komainu_application::{
    AuditKind, InvalidTargetReason, RegisterIssuer, TokenError, TokenRequest, TokenResponse,
};
use komainu_domain::{
    AccessTokenUpdate, ClientUpdate, ExternalSubject, GrantType, IssuerId, ResourceUri, Username,
};

const A: &str = "https://a.example";
const B: &str = "https://b.example";
const C: &str = "https://c.example";

fn uri(s: &str) -> ResourceUri {
    ResourceUri::try_new(s).unwrap()
}

fn uris(list: &[&str]) -> Vec<ResourceUri> {
    list.iter().map(|s| uri(s)).collect()
}

/// A confidential client with the allow list `[A, B]` and a user.
fn setup() -> (Fixture, Registered) {
    setup_with(&[A, B])
}

fn setup_with(allowed: &[&str]) -> (Fixture, Registered) {
    let fx = Fixture::new();
    let client = register(&fx, {
        let mut v = confidential(&ALL_GRANTS);
        v.access_token.audiences = uris(allowed);
        v.client_id = None;
        v.authorization_details_types = Vec::new();
        v
    });
    create_user(&fx, "alice");
    (fx, client)
}

fn code_for(fx: &Fixture, client: &Registered, resources: &[&str]) -> String {
    let mut p = params(&client.id, &[("scope", "read")]);
    p.resources = resources.iter().map(|r| (*r).to_owned()).collect();
    obtain_code_with(fx, "alice", p)
}

fn reason(result: Result<TokenResponse, TokenError>) -> InvalidTargetReason {
    match result {
        Err(TokenError::InvalidTarget(reason)) => reason,
        other => panic!("expected invalid_target, got {other:?}"),
    }
}

fn stored_audiences(fx: &Fixture, response: &TokenResponse) -> Vec<ResourceUri> {
    fx.env.store.state().access_tokens[&response.access_token.hash()]
        .audiences
        .clone()
}

fn issued_audience(fx: &Fixture) -> String {
    fx.env
        .store
        .audit_events()
        .into_iter()
        .rfind(|e| e.kind == AuditKind::TokenIssued)
        .unwrap()
        .details["audience"]
        .clone()
}

#[test]
fn the_audience_of_a_code_exchange_is_the_requested_subset() {
    let (fx, client) = setup();
    let code = code_for(&fx, &client, &[]);
    let request = with_resources(code_request(&code), &[B]);
    let response = exchange(&fx, client.basic(), request).unwrap();
    assert_eq!(response.audiences, uris(&[B]));
    assert_eq!(stored_audiences(&fx, &response), uris(&[B]));
    assert_eq!(issued_audience(&fx), B);
    let state = fx.env.store.state();
    // The grant still covers both.
    let grant = state.grants.values().next().unwrap();
    assert_eq!(grant.resources, uris(&[A, B]));
}

#[test]
fn omitting_resource_with_several_targets_is_invalid_target() {
    let (fx, client) = setup();
    let code = code_for(&fx, &client, &[]);
    let r = exchange(&fx, client.basic(), code_request(&code));
    assert_eq!(reason(r), InvalidTargetReason::Required);
}

#[test]
fn omitting_resource_with_one_target_uses_it() {
    let (fx, client) = setup();
    let code = code_for(&fx, &client, &[A]);
    let response = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    assert_eq!(response.audiences, uris(&[A]));
    assert_eq!(issued_audience(&fx), A);
}

#[test]
fn an_opaque_client_without_allow_list_gets_an_empty_audience() {
    let (fx, client) = setup_with(&[]);
    let code = code_for(&fx, &client, &[]);
    let response = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    assert!(response.audiences.is_empty());
    assert_eq!(issued_audience(&fx), "");
}

#[test]
fn repeated_resources_are_deduplicated_in_request_order() {
    let (fx, client) = setup();
    let code = code_for(&fx, &client, &[]);
    let request = with_resources(code_request(&code), &[B, A, B]);
    let response = exchange(&fx, client.basic(), request).unwrap();
    assert_eq!(response.audiences, uris(&[B, A]));
    assert_eq!(issued_audience(&fx), format!("{B} {A}"));
}

#[test]
fn each_failure_reason_is_reported() {
    let (fx, client) = setup_with(&[A, B, C]);
    let code = code_for(&fx, &client, &[A, B]);
    let cases = [
        (vec![""], InvalidTargetReason::InvalidUri),
        (vec!["not a uri"], InvalidTargetReason::InvalidUri),
        (
            vec!["https://a.example/#f"],
            InvalidTargetReason::InvalidUri,
        ),
        (vec![A, C], InvalidTargetReason::NotAllowedForGrant),
        (vec![C, ""], InvalidTargetReason::InvalidUri),
    ];
    for (resources, expected) in cases {
        let request = with_resources(code_request(&code), &resources);
        let r = exchange(&fx, client.basic(), request);
        assert_eq!(reason(r), expected, "{resources:?}");
    }
}

#[test]
fn invalid_target_leaves_the_code_unused_and_stores_nothing() {
    let (fx, client) = setup();
    let code = code_for(&fx, &client, &[]);
    let request = with_resources(code_request(&code), &[C]);
    assert_eq!(
        reason(exchange(&fx, client.basic(), request)),
        InvalidTargetReason::NotAllowedForGrant
    );
    {
        let state = fx.env.store.state();
        assert!(state.grants.is_empty());
        assert!(state.access_tokens.is_empty());
        assert!(state.refresh_tokens.is_empty());
        assert!(
            fx.env
                .store
                .audit_events()
                .iter()
                .all(|e| e.kind != AuditKind::TokenIssued)
        );
    }
    // The same code still works with a valid value.
    let request = with_resources(code_request(&code), &[A]);
    assert!(exchange(&fx, client.basic(), request).is_ok());
}

#[test]
fn a_used_code_with_a_bad_resource_is_invalid_grant() {
    let (fx, client) = setup();
    let code = code_for(&fx, &client, &[]);
    exchange(
        &fx,
        client.basic(),
        with_resources(code_request(&code), &[A]),
    )
    .unwrap();
    let request = with_resources(code_request(&code), &[C]);
    let err = exchange(&fx, client.basic(), request).unwrap_err();
    assert!(matches!(err, TokenError::InvalidGrant), "{err:?}");
}

#[test]
fn refresh_can_pick_another_subset_each_time() {
    let (fx, client) = setup();
    let code = code_for(&fx, &client, &[]);
    let first = exchange(
        &fx,
        client.basic(),
        with_resources(code_request(&code), &[A]),
    )
    .unwrap();
    let refresh = first.refresh_token.as_ref().unwrap().expose().to_owned();
    let second = exchange(
        &fx,
        client.basic(),
        with_resources(refresh_request(&refresh, None), &[B]),
    )
    .unwrap();
    assert_eq!(second.audiences, uris(&[B]));
    assert_eq!(stored_audiences(&fx, &second), uris(&[B]));
    // The grant keeps both, so both are still reachable.
    let third = exchange(
        &fx,
        client.basic(),
        with_resources(refresh_request(&refresh, None), &[B, A]),
    )
    .unwrap();
    assert_eq!(third.audiences, uris(&[B, A]));
}

#[test]
fn refresh_cannot_widen_beyond_the_grant() {
    let (fx, client) = setup_with(&[A, B, C]);
    let code = code_for(&fx, &client, &[A]);
    let first = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    let refresh = first.refresh_token.as_ref().unwrap().expose().to_owned();
    let r = exchange(
        &fx,
        client.basic(),
        with_resources(refresh_request(&refresh, None), &[C]),
    );
    assert_eq!(reason(r), InvalidTargetReason::NotAllowedForGrant);
    // Nothing was rotated: the refresh token still works.
    let again = exchange(&fx, client.basic(), refresh_request(&refresh, None)).unwrap();
    assert_eq!(again.audiences, uris(&[A]));
}

#[test]
fn a_value_removed_from_the_allow_list_is_refused_at_refresh() {
    let (fx, client) = setup();
    let code = code_for(&fx, &client, &[]);
    let first = exchange(
        &fx,
        client.basic(),
        with_resources(code_request(&code), &[A, B]),
    )
    .unwrap();
    block_on(fx.admin.update_client(
        &ctx(),
        &client.id,
        ClientUpdate {
            access_token: AccessTokenUpdate {
                audiences: Some(uris(&[A])),
                ..Default::default()
            },
            ..ClientUpdate::default()
        },
    ))
    .unwrap();
    let refresh = first.refresh_token.as_ref().unwrap().expose().to_owned();
    let r = exchange(
        &fx,
        client.basic(),
        with_resources(refresh_request(&refresh, None), &[B]),
    );
    assert_eq!(reason(r), InvalidTargetReason::NoLongerAllowed);
    let ok = exchange(
        &fx,
        client.basic(),
        with_resources(refresh_request(&refresh, None), &[A]),
    )
    .unwrap();
    assert_eq!(ok.audiences, uris(&[A]));
}

#[test]
fn client_credentials_takes_the_audience_from_the_allow_list() {
    let (fx, client) = setup();
    let get = |resources: &[&str]| {
        exchange(
            &fx,
            client.basic(),
            with_resources(grant_request("client_credentials", None), resources),
        )
    };
    assert_eq!(reason(get(&[])), InvalidTargetReason::Required);
    assert_eq!(reason(get(&[C])), InvalidTargetReason::NotAllowedForGrant);
    assert_eq!(reason(get(&[""])), InvalidTargetReason::InvalidUri);
    assert!(fx.env.store.state().grants.is_empty());
    let ok = get(&[B, A]).unwrap();
    assert_eq!(ok.audiences, uris(&[B, A]));
    assert_eq!(stored_audiences(&fx, &ok), uris(&[B, A]));
    assert_eq!(issued_audience(&fx), format!("{B} {A}"));
    // The grant's resources are what was decided.
    let state = fx.env.store.state();
    assert_eq!(
        state.grants.values().next().unwrap().resources,
        uris(&[B, A])
    );
}

#[test]
fn client_credentials_with_one_allowed_value_needs_no_resource() {
    let (fx, client) = setup_with(&[A]);
    let ok = exchange(
        &fx,
        client.basic(),
        grant_request("client_credentials", None),
    )
    .unwrap();
    assert_eq!(ok.audiences, uris(&[A]));
}

#[test]
fn jwt_bearer_takes_the_audience_from_the_allow_list() {
    const IDP: &str = "https://idp.example.com";
    const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    let fx = Fixture::new();
    let client = register(&fx, {
        let mut v = confidential(&[GrantType::JwtBearer]);
        v.access_token.audiences = uris(&[A, B]);
        v.client_id = None;
        v.authorization_details_types = Vec::new();
        v.redirect_uris = vec![];
        v
    });
    let key = key_with_kid("idp-1");
    block_on(fx.admin.register_issuer(
        &ctx(),
        RegisterIssuer {
            id: IssuerId::try_new(IDP.to_owned()).unwrap(),
            keys: komainu_domain::ClientKeys::Jwks(
                komainu_domain::JwksDocument::try_new(jwks_json(&[&key])).unwrap(),
            ),
            allowed_clients: [client.id.clone()].into(),
            software_statements_allowed: false,
        },
    ))
    .unwrap();
    create_user(&fx, "alice");
    block_on(fx.admin.map_subject(
        &ctx(),
        &IssuerId::try_new(IDP.to_owned()).unwrap(),
        ExternalSubject::try_new("u-1".to_owned()).unwrap(),
        &Username::try_new("alice".to_owned()).unwrap(),
    ))
    .unwrap();
    let request = |jti: &str, resources: &[&str]| -> TokenRequest {
        with_resources(
            TokenRequest {
                assertion: Some(assertion_with(&fx, &key, IDP, "u-1", jti, ISSUER, 60)),
                ..grant_request(GRANT, None)
            },
            resources,
        )
    };
    let r = exchange(&fx, client.basic(), request("j-1", &[C]));
    assert_eq!(reason(r), InvalidTargetReason::NotAllowedForGrant);
    let r = exchange(&fx, client.basic(), request("j-1", &[""]));
    assert_eq!(reason(r), InvalidTargetReason::InvalidUri);
    // The failed requests did not consume the assertion's jti.
    let ok = exchange(&fx, client.basic(), request("j-1", &[B])).unwrap();
    assert_eq!(ok.audiences, uris(&[B]));
    assert_eq!(issued_audience(&fx), B);
    let state = fx.env.store.state();
    assert_eq!(state.grants.values().next().unwrap().resources, uris(&[B]));
}

#[test]
fn refresh_without_resource_is_required_when_the_grant_has_two_targets() {
    let (fx, client) = setup();
    let code = code_for(&fx, &client, &[]);
    let first = exchange(
        &fx,
        client.basic(),
        with_resources(code_request(&code), &[A]),
    )
    .unwrap();
    let refresh = first.refresh_token.as_ref().unwrap().expose().to_owned();
    let r = exchange(&fx, client.basic(), refresh_request(&refresh, None));
    assert_eq!(reason(r), InvalidTargetReason::Required);
}

#[test]
fn refresh_without_resource_is_required_even_when_the_allow_list_shrank() {
    let (fx, client) = setup();
    let code = code_for(&fx, &client, &[]);
    let first = exchange(
        &fx,
        client.basic(),
        with_resources(code_request(&code), &[A]),
    )
    .unwrap();
    block_on(fx.admin.update_client(
        &ctx(),
        &client.id,
        ClientUpdate {
            access_token: AccessTokenUpdate {
                audiences: Some(uris(&[A])),
                ..Default::default()
            },
            ..ClientUpdate::default()
        },
    ))
    .unwrap();
    let refresh = first.refresh_token.as_ref().unwrap().expose().to_owned();
    let r = exchange(&fx, client.basic(), refresh_request(&refresh, None));
    assert_eq!(reason(r), InvalidTargetReason::Required);
}

#[test]
fn an_empty_allow_list_refuses_every_resource() {
    let (fx, client) = setup_with(&[]);
    let r = exchange(
        &fx,
        client.basic(),
        with_resources(grant_request("client_credentials", None), &[A]),
    );
    assert_eq!(reason(r), InvalidTargetReason::NotAllowedForGrant);
}

#[test]
fn a_trailing_slash_is_a_different_resource() {
    let (fx, client) = setup();
    let code = code_for(&fx, &client, &[]);
    let request = with_resources(code_request(&code), &["https://a.example/"]);
    let r = exchange(&fx, client.basic(), request);
    assert_eq!(reason(r), InvalidTargetReason::NotAllowedForGrant);
}

#[test]
fn an_empty_resource_is_invalid_at_refresh() {
    let (fx, client) = setup();
    let code = code_for(&fx, &client, &[]);
    let first = exchange(
        &fx,
        client.basic(),
        with_resources(code_request(&code), &[A]),
    )
    .unwrap();
    let refresh = first.refresh_token.as_ref().unwrap().expose().to_owned();
    let r = exchange(
        &fx,
        client.basic(),
        with_resources(refresh_request(&refresh, None), &[""]),
    );
    assert_eq!(reason(r), InvalidTargetReason::InvalidUri);
}

fn verified_audiences(fx: &Fixture, response: &TokenResponse) -> Vec<ResourceUri> {
    block_on(fx.token.verify_access_token(response.access_token.expose()))
        .unwrap()
        .unwrap()
        .audiences
}

#[test]
fn verify_access_token_returns_the_audience_of_the_token() {
    let (fx, client) = setup();
    let code = code_for(&fx, &client, &[]);
    let request = with_resources(code_request(&code), &[B]);
    let response = exchange(&fx, client.basic(), request).unwrap();
    assert_eq!(verified_audiences(&fx, &response), uris(&[B]));
}

#[test]
fn verify_access_token_returns_empty_audiences_without_resource() {
    let (fx, client) = setup_with(&[]);
    let code = code_for(&fx, &client, &[]);
    let response = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    assert!(verified_audiences(&fx, &response).is_empty());
}
