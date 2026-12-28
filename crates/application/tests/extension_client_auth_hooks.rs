//! The extension points that Wallet Attestation builds on: additional methods, metadata, the
//! DPoP key, the used `jti`, the new rejections and the client instance key.

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use komainu_application::port::{
    AssertionKind, BoxFuture, RecordOutcome, UnitOfWorkFactory, UsedAssertion,
};
use komainu_application::{
    AuditKind, AuthorizationService, ClientAuthRejection, ClientAuthRequest, ClientAuthVerified,
    ClientAuthentication, CredentialNames, ExtensionClientAuth, IntrospectionError,
    IntrospectionRequest, PresentedClientCredentials, PushedAuthorizationError,
    PushedAuthorizationService, RESERVED_METADATA_MEMBERS, RevocationError, RevocationRequest,
    TokenError, TokenRequest, validate_extensions,
};
use komainu_domain::{GrantType, Jkt, TokenEndpointAuthMethod};
use komainu_testkit::TestEnv;
use time::Duration;

const METHOD: &str = "hook_jwt";
const EXTRA: &str = "hook_extra";
const HIDDEN: &str = "hook_hidden";

/// `(method, dpop_jkt)` of every `verify` call.
type Seen = Mutex<Vec<(String, Option<String>)>>;

/// `X-Hook: <client_id>:<mode>`; modes `ok`, `jti-<x>`, `key-<a|b>`, `challenge`, `fresh`,
/// `unavailable`.
struct Hook {
    seen: Arc<Seen>,
    /// Where the `side-write` mode opens its own unit of work.
    store: Arc<dyn UnitOfWorkFactory>,
    metadata: serde_json::Map<String, serde_json::Value>,
}

fn side_write() -> UsedAssertion {
    UsedAssertion {
        kind: AssertionKind::DpopProof,
        issuer: "side".to_owned(),
        jti: "side".to_owned(),
        expires_at: time::OffsetDateTime::UNIX_EPOCH + Duration::days(365 * 100),
    }
}

fn key(name: &str) -> Jkt {
    let last = if name == "a" { 'A' } else { 'E' };
    Jkt::parse(&format!("{}{last}", "A".repeat(42))).unwrap()
}

impl ExtensionClientAuth for Hook {
    fn method(&self) -> &str {
        METHOD
    }
    fn additional_methods(&self) -> Vec<String> {
        vec![EXTRA.to_owned(), HIDDEN.to_owned()]
    }
    fn advertised_methods(&self) -> Vec<String> {
        vec![METHOD.to_owned(), EXTRA.to_owned()]
    }
    fn metadata(&self, _: &str) -> serde_json::Map<String, serde_json::Value> {
        self.metadata.clone()
    }
    fn credential_names(&self) -> CredentialNames {
        CredentialNames::new(vec!["X-Hook".to_owned()], Vec::new())
    }
    fn identify(&self, presented: &PresentedClientCredentials) -> Option<String> {
        Some(presented.header("x-hook")?.split(':').next()?.to_owned())
    }
    fn verify<'a>(
        &'a self,
        request: ClientAuthRequest<'a>,
    ) -> BoxFuture<'a, Result<ClientAuthVerified, ClientAuthRejection>> {
        Box::pin(async move {
            self.seen.lock().unwrap().push((
                request.method.to_owned(),
                request.dpop_jkt.map(|j| j.as_str().to_owned()),
            ));
            let value = request.presented.header("x-hook").unwrap_or_default();
            let mode = value.split_once(':').map_or("", |(_, mode)| mode);
            match mode {
                "ok" => Ok(ClientAuthVerified::new()),
                "side-write" => {
                    // A unit of work of its own: none is open while `verify` runs.
                    let mut uow = self
                        .store
                        .begin()
                        .await
                        .map_err(|e| ClientAuthRejection::Failed(e.into()))?;
                    uow.used_assertions()
                        .record(&side_write())
                        .await
                        .map_err(|e| ClientAuthRejection::Failed(e.into()))?;
                    uow.commit()
                        .await
                        .map_err(|e| ClientAuthRejection::Failed(e.into()))?;
                    Ok(ClientAuthVerified::new())
                }
                "challenge" => Err(ClientAuthRejection::UseChallenge {
                    challenge: "c-1".to_owned(),
                }),
                "fresh" => Err(ClientAuthRejection::UseFreshAttestation),
                "unavailable" => Err(ClientAuthRejection::Unavailable { reason: "status" }),
                "jti-empty" => Ok(ClientAuthVerified::new()
                    .with_used_jti(String::new(), request.now + Duration::minutes(5))),
                m if m.starts_with("jti-") => Ok(ClientAuthVerified::new()
                    .with_used_jti(m.to_owned(), request.now + Duration::minutes(5))),
                m if m.starts_with("key-") => {
                    Ok(ClientAuthVerified::new().with_instance_key(key(&m[4..])))
                }
                _ => Err(ClientAuthRejection::Invalid { reason: "bad" }),
            }
        })
    }
}

fn hook(
    store: Arc<dyn UnitOfWorkFactory>,
    metadata: serde_json::Map<String, serde_json::Value>,
) -> (Arc<Hook>, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    (
        Arc::new(Hook {
            seen: seen.clone(),
            store,
            metadata,
        }),
        seen,
    )
}

fn fixture_with(metadata: serde_json::Map<String, serde_json::Value>) -> (Fixture, Arc<Seen>) {
    let env = TestEnv::new(config());
    let (hook, seen) = hook(env.deps.store.clone(), metadata);
    (
        Fixture::with_env(env.with_extension_client_auth(hook)),
        seen,
    )
}

fn fixture() -> (Fixture, Arc<Seen>) {
    fixture_with(serde_json::Map::new())
}

fn register_as(fx: &Fixture, method: &str, grants: &[GrantType]) -> String {
    let mut input = confidential(grants);
    input.auth_method = method.parse::<TokenEndpointAuthMethod>().unwrap();
    if !grants.contains(&GrantType::AuthorizationCode) {
        input.redirect_uris.clear();
    }
    let view = block_on(fx.admin.register_client(&ctx(), input)).unwrap();
    view.client.id.as_inner().to_owned()
}

fn present(id: &str, mode: &str) -> ClientAuthentication {
    ClientAuthentication::Extension(PresentedClientCredentials::new(
        None,
        vec![("x-hook".to_owned(), format!("{id}:{mode}"))],
        Vec::new(),
    ))
}

fn cc() -> TokenRequest {
    grant_request("client_credentials", None)
}

fn reasons(fx: &Fixture) -> Vec<String> {
    failure_reasons(fx)
}

#[test]
fn a_used_jti_is_recorded_and_a_replay_is_invalid_client() {
    let (fx, _) = fixture();
    let id = register_as(&fx, METHOD, &[GrantType::ClientCredentials]);
    exchange(&fx, present(&id, "jti-1"), cc()).unwrap();
    let err = exchange(&fx, present(&id, "jti-1"), cc()).unwrap_err();
    assert!(matches!(err, TokenError::InvalidClient { .. }));
    assert_eq!(reasons(&fx), ["replayed"]);
    // Another jti is fine.
    exchange(&fx, present(&id, "jti-2"), cc()).unwrap();
}

#[test]
fn the_jti_stays_recorded_when_the_grant_fails() {
    let (fx, _) = fixture();
    let id = register_as(
        &fx,
        METHOD,
        &[GrantType::AuthorizationCode, GrantType::RefreshToken],
    );
    let err = exchange(
        &fx,
        present(&id, "jti-9"),
        refresh_request("nonexistent", None),
    )
    .unwrap_err();
    assert!(matches!(err, TokenError::InvalidGrant));
    let err = exchange(
        &fx,
        present(&id, "jti-9"),
        refresh_request("nonexistent", None),
    )
    .unwrap_err();
    assert!(matches!(err, TokenError::InvalidClient { .. }));
    assert_eq!(reasons(&fx), ["replayed"]);
}

#[test]
fn additional_methods_authenticate_and_only_advertised_ones_are_listed() {
    let (fx, seen) = fixture();
    let id = register_as(&fx, EXTRA, &[GrantType::ClientCredentials]);
    exchange(&fx, present(&id, "ok"), cc()).unwrap();
    // `method` is the client's registered one, not `method()`.
    assert_eq!(seen.lock().unwrap().last().unwrap().0, EXTRA);
    let hidden = register_as(&fx, HIDDEN, &[GrantType::ClientCredentials]);
    exchange(&fx, present(&hidden, "ok"), cc()).unwrap();
    assert_eq!(seen.lock().unwrap().last().unwrap().0, HIDDEN);

    let caps = fx.token.server_capabilities();
    for list in [
        &caps.token_endpoint_auth_methods,
        &caps.revocation_endpoint_auth_methods,
        &caps.introspection_endpoint_auth_methods,
    ] {
        let names: Vec<_> = list.iter().map(|m| m.as_str().to_owned()).collect();
        assert!(names.contains(&METHOD.to_owned()));
        assert!(names.contains(&EXTRA.to_owned()));
        assert!(!names.contains(&HIDDEN.to_owned()));
    }
    // The audit event of a failure records the registered method.
    let err = exchange(&fx, present(&id, "nope"), cc()).unwrap_err();
    assert!(matches!(err, TokenError::InvalidClient { .. }));
    let events = fx.env.store.audit_events();
    assert_eq!(
        events
            .last()
            .unwrap()
            .details
            .get("method")
            .map(String::as_str),
        Some(EXTRA)
    );
}

struct Methods(&'static str, Vec<String>, Vec<String>);
impl ExtensionClientAuth for Methods {
    fn method(&self) -> &str {
        self.0
    }
    fn additional_methods(&self) -> Vec<String> {
        self.1.clone()
    }
    fn advertised_methods(&self) -> Vec<String> {
        self.2.clone()
    }
    fn credential_names(&self) -> CredentialNames {
        CredentialNames::new(vec![format!("x-{}", self.0)], Vec::new())
    }
    fn identify(&self, _: &PresentedClientCredentials) -> Option<String> {
        None
    }
    fn verify<'a>(
        &'a self,
        _: ClientAuthRequest<'a>,
    ) -> BoxFuture<'a, Result<ClientAuthVerified, ClientAuthRejection>> {
        Box::pin(async { Ok(ClientAuthVerified::new()) })
    }
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn method_names_are_checked_at_build_time() {
    let invalid = |list: Vec<Methods>| {
        let auths: Vec<Arc<dyn ExtensionClientAuth>> = list
            .into_iter()
            .map(|n| Arc::new(n) as Arc<dyn ExtensionClientAuth>)
            .collect();
        validate_extensions(&[], &auths).is_err()
    };
    assert!(!invalid(vec![Methods(
        "a",
        names(&["a2"]),
        names(&["a", "a2"])
    )]));
    // A built-in name, a duplicate, a name another extension uses.
    assert!(invalid(vec![Methods("a", names(&["none"]), names(&["a"]))]));
    assert!(invalid(vec![Methods(
        "a",
        names(&["a2", "a2"]),
        names(&["a"])
    )]));
    assert!(invalid(vec![Methods("a", names(&["a"]), names(&["a"]))]));
    assert!(invalid(vec![
        Methods("a", names(&["x"]), names(&["a"])),
        Methods("b", names(&["x"]), names(&["b"])),
    ]));
    assert!(invalid(vec![
        Methods("a", names(&["b"]), names(&["a"])),
        Methods("b", Vec::new(), names(&["b"])),
    ]));
    // Advertising a name the extension does not own.
    assert!(invalid(vec![Methods("a", Vec::new(), names(&["a", "z"]))]));
}

struct Meta(&'static str, serde_json::Map<String, serde_json::Value>);
impl ExtensionClientAuth for Meta {
    fn method(&self) -> &str {
        self.0
    }
    fn metadata(&self, _: &str) -> serde_json::Map<String, serde_json::Value> {
        self.1.clone()
    }
    fn credential_names(&self) -> CredentialNames {
        CredentialNames::new(vec![format!("x-{}", self.0)], Vec::new())
    }
    fn identify(&self, _: &PresentedClientCredentials) -> Option<String> {
        None
    }
    fn verify<'a>(
        &'a self,
        _: ClientAuthRequest<'a>,
    ) -> BoxFuture<'a, Result<ClientAuthVerified, ClientAuthRejection>> {
        Box::pin(async { Ok(ClientAuthVerified::new()) })
    }
}

fn member(name: &str) -> serde_json::Map<String, serde_json::Value> {
    let mut map = serde_json::Map::new();
    map.insert(name.to_owned(), serde_json::json!(true));
    map
}

#[test]
fn metadata_members_are_exposed_and_collisions_are_refused() {
    let invalid = |list: Vec<Meta>| {
        let auths: Vec<Arc<dyn ExtensionClientAuth>> = list
            .into_iter()
            .map(|n| Arc::new(n) as Arc<dyn ExtensionClientAuth>)
            .collect();
        validate_extensions(&[], &auths).is_err()
    };
    assert!(!invalid(vec![Meta("a", member("x_member"))]));
    assert!(invalid(vec![Meta("a", member("issuer"))]));
    for name in [
        "introspection_encryption_alg_values_supported",
        "introspection_encryption_enc_values_supported",
    ] {
        assert!(invalid(vec![Meta("a", member(name))]), "{name}");
    }
    assert!(invalid(vec![Meta(
        "a",
        member(RESERVED_METADATA_MEMBERS[0])
    )]));
    assert!(invalid(vec![
        Meta("a", member("x_member")),
        Meta("b", member("x_member")),
    ]));

    let (fx, _) = fixture_with(member("x_member"));
    let metadata = fx.token.extension_metadata("https://as.example.com");
    assert_eq!(metadata.get("x_member"), Some(&serde_json::json!(true)));
}

#[test]
fn dpop_jkt_is_given_when_the_request_has_a_proof() {
    let (fx, seen) = fixture();
    let id = register_as(&fx, METHOD, &[GrantType::ClientCredentials]);
    exchange(&fx, present(&id, "ok"), cc()).unwrap();
    assert_eq!(seen.lock().unwrap().last().unwrap().1, None);
    let dpop = DpopKey::new();
    let now = fx.env.deps.clock.now().unix_timestamp();
    exchange(
        &fx,
        present(&id, "ok"),
        with_dpop(cc(), dpop.proof("p1", now, None)),
    )
    .unwrap();
    assert_eq!(
        seen.lock().unwrap().last().unwrap().1.as_deref(),
        Some(dpop.jkt.as_str())
    );
    // Revocation does not carry one.
    block_on(fx.token.revoke(
        &ctx(),
        present(&id, "ok"),
        RevocationRequest {
            token: Some("t".to_owned()),
            ..RevocationRequest::default()
        },
    ))
    .unwrap();
    assert_eq!(seen.lock().unwrap().last().unwrap().1, None);
}

#[test]
fn the_new_rejections_map_at_every_endpoint() {
    let (fx, _) = fixture();
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.auth_method = METHOD.parse().unwrap();
    input.redirect_uris.clear();
    input.introspection.allowed = true;
    input.introspection.resources =
        vec![komainu_domain::ResourceUri::try_new("https://api.example.com").unwrap()];
    let view = block_on(fx.admin.register_client(&ctx(), input)).unwrap();
    let id = view.client.id.as_inner().to_owned();
    let par = PushedAuthorizationService::new(
        AuthorizationService::new(fx.env.deps.clone()),
        fx.token.clone(),
    );
    let revoke = |mode: &str| {
        block_on(fx.token.revoke(
            &ctx(),
            present(&id, mode),
            RevocationRequest {
                token: Some("t".to_owned()),
                ..RevocationRequest::default()
            },
        ))
    };
    let introspect = |mode: &str| {
        block_on(fx.token.introspect(
            &ctx(),
            present(&id, mode),
            IntrospectionRequest {
                token: Some("t".to_owned()),
                ..IntrospectionRequest::default()
            },
        ))
    };
    let push = |mode: &str| {
        block_on(par.push(
            &ctx(),
            present(&id, mode),
            params(&komainu_domain::ClientId::try_new(id.clone()).unwrap(), &[]),
            None,
        ))
    };

    assert!(matches!(
        exchange(&fx, present(&id, "challenge"), cc()),
        Err(TokenError::UseAttestationChallenge { challenge }) if challenge == "c-1"
    ));
    assert!(matches!(
        exchange(&fx, present(&id, "fresh"), cc()),
        Err(TokenError::UseFreshAttestation)
    ));
    assert!(matches!(
        exchange(&fx, present(&id, "unavailable"), cc()),
        Err(TokenError::TemporarilyUnavailable)
    ));
    assert!(matches!(
        revoke("challenge"),
        Err(RevocationError::UseAttestationChallenge { .. })
    ));
    assert!(matches!(
        revoke("fresh"),
        Err(RevocationError::UseFreshAttestation)
    ));
    assert!(matches!(
        revoke("unavailable"),
        Err(RevocationError::TemporarilyUnavailable)
    ));
    assert!(matches!(
        introspect("challenge"),
        Err(IntrospectionError::UseAttestationChallenge { .. })
    ));
    assert!(matches!(
        introspect("fresh"),
        Err(IntrospectionError::UseFreshAttestation)
    ));
    assert!(matches!(
        introspect("unavailable"),
        Err(IntrospectionError::TemporarilyUnavailable)
    ));
    assert!(matches!(
        push("challenge"),
        Err(PushedAuthorizationError::UseAttestationChallenge { .. })
    ));
    assert!(matches!(
        push("fresh"),
        Err(PushedAuthorizationError::UseFreshAttestation)
    ));
    assert!(matches!(
        push("unavailable"),
        Err(PushedAuthorizationError::TemporarilyUnavailable)
    ));
    assert_eq!(
        reasons(&fx)[..3],
        [
            "use_attestation_challenge",
            "use_fresh_attestation",
            "status"
        ]
    );
}

fn refresh_flow() -> (Fixture, String, String) {
    let (fx, _) = fixture();
    let id = register_as(
        &fx,
        METHOD,
        &[GrantType::AuthorizationCode, GrantType::RefreshToken],
    );
    create_user(&fx, "alice");
    let client = komainu_domain::ClientId::try_new(id.clone()).unwrap();
    let code = obtain_code(&fx, &client, "alice", &[("scope", "read")]);
    let first = exchange(&fx, present(&id, "key-a"), code_request(&code)).unwrap();
    let refresh = first.refresh_token.unwrap().expose().to_owned();
    (fx, id, refresh)
}

#[test]
fn a_refresh_token_is_refreshed_only_with_the_instance_key_it_is_bound_to() {
    let (fx, id, refresh) = refresh_flow();
    for mode in ["key-b", "ok"] {
        let err = exchange(&fx, present(&id, mode), refresh_request(&refresh, None)).unwrap_err();
        assert!(matches!(err, TokenError::InvalidGrant), "{mode}");
    }
    let events = fx.env.store.audit_events();
    let rejected = events
        .iter()
        .filter(|e| e.kind == AuditKind::TokenRejected)
        .all(|e| e.details.get("reason").map(String::as_str) == Some("instance_key_mismatch"));
    assert!(rejected);
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == AuditKind::TokenRejected)
            .count(),
        2
    );
    // The token survives the refusals and keeps the binding.
    let err = exchange(&fx, present(&id, "key-b"), refresh_request(&refresh, None)).unwrap_err();
    assert!(matches!(err, TokenError::InvalidGrant));
    exchange(&fx, present(&id, "key-a"), refresh_request(&refresh, None)).unwrap();
}

#[test]
fn extension_client_without_an_instance_key_is_not_rotated() {
    let (fx, _) = fixture();
    let id = register_as(
        &fx,
        METHOD,
        &[GrantType::AuthorizationCode, GrantType::RefreshToken],
    );
    create_user(&fx, "alice");
    let client = komainu_domain::ClientId::try_new(id.clone()).unwrap();
    let code = obtain_code(&fx, &client, "alice", &[("scope", "read")]);
    let first = exchange(&fx, present(&id, "ok"), code_request(&code)).unwrap();
    let refresh = first.refresh_token.unwrap().expose().to_owned();
    for _ in 0..2 {
        let res = exchange(&fx, present(&id, "ok"), refresh_request(&refresh, None)).unwrap();
        assert!(res.refresh_token.is_none());
    }
}

#[test]
fn builtin_clients_refresh_tokens_are_not_bound() {
    let (fx, _) = fixture();
    let client = register(&fx, confidential(&ALL_GRANTS));
    create_user(&fx, "alice");
    let code = obtain_code(&fx, &client.id, "alice", &[("scope", "read")]);
    let first = exchange(&fx, client.basic(), code_request(&code)).unwrap();
    let refresh = first.refresh_token.unwrap().expose().to_owned();
    exchange(&fx, client.basic(), refresh_request(&refresh, None)).unwrap();
}

/// Detects an implementation that holds a unit of work opened before `verify` and commits it
/// afterwards (that would drop the write `verify` committed). One that discards it without
/// committing cannot be detected with the in-memory store.
#[test]
fn verify_runs_with_no_unit_of_work_open() {
    let (fx, _) = fixture();
    let id = register_as(&fx, METHOD, &[GrantType::ClientCredentials]);
    exchange(&fx, present(&id, "side-write"), cc()).unwrap();
    // The write `verify` committed survives the request: no earlier unit of work was held
    // across `verify` and committed over it afterwards.
    let mut uow = block_on(fx.env.deps.store.begin()).unwrap();
    assert_eq!(
        block_on(uow.used_assertions().record(&side_write())).unwrap(),
        RecordOutcome::Replayed
    );
}

#[test]
fn the_jti_length_is_checked() {
    let (fx, _) = fixture();
    let id = register_as(&fx, METHOD, &[GrantType::ClientCredentials]);
    let jti = |len: usize| format!("jti-{}", "j".repeat(len - 4));
    exchange(&fx, present(&id, &jti(255)), cc()).unwrap();
    let err = exchange(&fx, present(&id, &jti(256)), cc()).unwrap_err();
    assert!(matches!(err, TokenError::InvalidClient { .. }));
    assert_eq!(reasons(&fx), ["invalid_jti"]);
}

#[test]
fn an_empty_jti_is_refused() {
    let (fx, _) = fixture();
    let id = register_as(&fx, METHOD, &[GrantType::ClientCredentials]);
    let err = exchange(&fx, present(&id, "jti-empty"), cc()).unwrap_err();
    assert!(matches!(err, TokenError::InvalidClient { .. }));
    assert_eq!(reasons(&fx), ["invalid_jti"]);
}

#[test]
fn advertising_a_method_twice_is_refused() {
    let auths: Vec<Arc<dyn ExtensionClientAuth>> =
        vec![Arc::new(Methods("a", Vec::new(), names(&["a", "a"])))];
    assert!(validate_extensions(&[], &auths).is_err());
}
