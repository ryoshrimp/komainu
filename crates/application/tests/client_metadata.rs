//! Client ID metadata document resolution (design client-id-metadata-document §5).

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use komainu_application::client_metadata::{
    ClientMetadataDocumentResolver, ResolveEndpoint, ResolveError, TerminalReason,
};
use komainu_application::port::BoxFuture;
use komainu_application::{
    ApplicationConfig, ApplicationConfigError, AuditActor, AuditKind, ClientMetadataDocumentPolicy,
    Dependencies, FetchedMetadataDocument, HostPattern, MetadataDocumentFetchError,
    MetadataDocumentFetcher, ScopeDefinition,
};
use komainu_domain::{
    AccessTokenFormat, AuthorizationDetailType, AuthorizationDetails, Client, ClientId,
    ClientOrigin, GrantId, IssuerId, NewTrustedIssuer, ResourceUri, ScopeSet, ScopeToken,
    SigningAlgorithm, TokenEndpointAuthMethod, TrustedIssuer,
};
use komainu_testkit::{StaticMetadataDocumentFetcher, TestEnv};
use serde_json::{Value, json};

const URL: &str = "https://app.example.com/client.json";

fn id(s: &str) -> ClientId {
    ClientId::try_new(s.to_owned()).unwrap()
}

fn scope(name: &str) -> ScopeDefinition {
    ScopeDefinition {
        name: ScopeToken::try_new(name.to_owned()).unwrap(),
        description: name.to_owned(),
    }
}

fn base_config() -> ApplicationConfig {
    ApplicationConfig::new("https://as.example.com")
        .with_scopes(vec![scope("read"), scope("write")])
        .with_allow_public_clients(true)
        .with_client_metadata_document(ClientMetadataDocumentPolicy::new(true))
}

struct Setup {
    env: TestEnv,
    fetcher: StaticMetadataDocumentFetcher,
}

fn setup() -> Setup {
    setup_with(base_config())
}

fn setup_with(config: ApplicationConfig) -> Setup {
    let fetcher = StaticMetadataDocumentFetcher::new();
    let env = TestEnv::new(config).with_metadata_document_fetcher(Arc::new(fetcher.clone()));
    Setup { env, fetcher }
}

/// A valid public client document with `extra` members merged in (`null` removes a member).
fn doc_for(url: &str, extra: Value) -> String {
    let mut doc = json!({
        "client_id": url,
        "client_name": "Example App",
        "redirect_uris": ["https://app.example.com/cb"],
    });
    for (k, v) in extra.as_object().unwrap() {
        if v.is_null() {
            doc.as_object_mut().unwrap().remove(k);
        } else {
            doc[k] = v.clone();
        }
    }
    doc.to_string()
}

fn doc(extra: Value) -> String {
    doc_for(URL, extra)
}

fn ok(body: String) -> Result<FetchedMetadataDocument, MetadataDocumentFetchError> {
    Ok(FetchedMetadataDocument {
        body,
        max_age: None,
    })
}

fn ok_age(body: String, secs: u64) -> Result<FetchedMetadataDocument, MetadataDocumentFetchError> {
    Ok(FetchedMetadataDocument {
        body,
        max_age: Some(Duration::from_secs(secs)),
    })
}

impl Setup {
    fn prepare(&self, url: &str, endpoint: ResolveEndpoint) -> Result<(), ResolveError> {
        let deps = &self.env.deps;
        block_on(
            deps.client_metadata_documents
                .prepare(deps, &ctx(), &id(url), endpoint),
        )
    }

    fn authorize(&self) -> Result<(), ResolveError> {
        self.prepare(URL, ResolveEndpoint::Authorize)
    }

    fn set(&self, response: Result<FetchedMetadataDocument, MetadataDocumentFetchError>) {
        self.fetcher.set(&id(URL), response);
    }

    fn client(&self, url: &str) -> Option<Client> {
        block_on(async {
            let mut uow = self.env.deps.store.begin().await.unwrap();
            uow.clients().find(&id(url)).await.unwrap()
        })
    }

    fn calls(&self) -> usize {
        self.fetcher.calls(&id(URL))
    }

    fn events(&self, kind: AuditKind) -> Vec<komainu_application::AuditEvent> {
        self.env
            .store
            .audit_events()
            .into_iter()
            .filter(|e| e.kind == kind)
            .collect()
    }

    fn add_grant(&self, n: u128) -> GrantId {
        let grant_id = GrantId::new(uuid::Uuid::from_u128(n));
        let grant = komainu_domain::Grant::for_client_credentials(
            grant_id,
            id(URL),
            ScopeSet::parse("read").unwrap(),
            Vec::new(),
            AuthorizationDetails::none(),
            self.env.deps.clock.now(),
        );
        block_on(async {
            let mut uow = self.env.deps.store.begin().await.unwrap();
            uow.grants().insert(&grant).await.unwrap();
            uow.commit().await.unwrap();
        });
        grant_id
    }

    fn grant_active(&self, grant_id: GrantId) -> bool {
        block_on(async {
            let mut uow = self.env.deps.store.begin().await.unwrap();
            uow.grants()
                .find(grant_id)
                .await
                .unwrap()
                .unwrap()
                .is_active()
        })
    }

    fn expire(&self) {
        self.env.clock.advance(time::Duration::hours(25));
    }
}

fn terminal(result: Result<(), ResolveError>) -> TerminalReason {
    match result {
        Err(ResolveError::Terminal(reason)) => reason,
        other => panic!("expected a terminal error, got {other:?}"),
    }
}

fn jwks_member() -> Value {
    let key = key_with_kid("k1");
    serde_json::from_str(&jwks_json(&[&key])).unwrap()
}

// ---- no-ops -------------------------------------------------------------------------------

#[test]
fn disabled_policy_and_plain_ids_do_nothing() {
    let s = setup_with(
        base_config().with_client_metadata_document(ClientMetadataDocumentPolicy::new(false)),
    );
    s.set(ok(doc(json!({}))));
    assert!(s.authorize().is_ok());
    assert_eq!(s.calls(), 0);
    assert!(s.client(URL).is_none());

    let s = setup();
    assert!(
        s.prepare("plain-client", ResolveEndpoint::Authorize)
            .is_ok()
    );
    assert_eq!(s.fetcher.calls(&id("plain-client")), 0);
}

#[test]
fn without_a_fetcher_nothing_happens() {
    let env = TestEnv::new(base_config());
    let deps = &env.deps;
    let result = block_on(deps.client_metadata_documents.prepare(
        deps,
        &ctx(),
        &id(URL),
        ResolveEndpoint::Authorize,
    ));
    assert!(result.is_ok());
}

// ---- registration ---------------------------------------------------------------------------

#[test]
fn valid_document_registers_the_client_once() {
    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    let client = s.client(URL).unwrap();
    assert_eq!(client.origin(), ClientOrigin::MetadataDocument);
    assert_eq!(client.auth_method(), TokenEndpointAuthMethod::None);
    let events = s.events(AuditKind::ClientRegistered);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].actor, AuditActor::System);
    assert_eq!(
        events[0].details.get("origin").map(String::as_str),
        Some("metadata_document")
    );

    // Fresh: no second fetch, from either endpoint.
    s.authorize().unwrap();
    s.prepare(URL, ResolveEndpoint::Token).unwrap();
    assert_eq!(s.calls(), 1);
}

#[test]
fn dpop_bound_access_tokens_defaults_off_and_must_be_a_boolean() {
    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    assert!(!s.client(URL).unwrap().dpop_bound_access_tokens());

    let s = setup();
    s.set(ok(doc(json!({"dpop_bound_access_tokens": true}))));
    s.authorize().unwrap();
    assert!(s.client(URL).unwrap().dpop_bound_access_tokens());

    for value in [json!("true"), json!(1), json!(null), json!([])] {
        let s = setup();
        // `null` removes the member in `doc_for`; build it by hand.
        let body = if value.is_null() {
            let mut d: Value = serde_json::from_str(&doc(json!({}))).unwrap();
            d["dpop_bound_access_tokens"] = Value::Null;
            d.to_string()
        } else {
            doc(json!({"dpop_bound_access_tokens": value}))
        };
        s.set(ok(body));
        assert_eq!(terminal(s.authorize()), TerminalReason::InvalidDocument);
        assert!(s.client(URL).is_none());
    }
}

#[test]
fn certificate_bound_flag_is_read_only_with_client_certificates() {
    let members = || {
        json!({
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": jwks_member(),
            "tls_client_certificate_bound_access_tokens": true,
        })
    };
    let s = setup_with(base_config().with_client_certificates(true));
    s.set(ok(doc(members())));
    s.authorize().unwrap();
    assert!(
        s.client(URL)
            .unwrap()
            .tls_client_certificate_bound_access_tokens()
    );

    // Without client certificates the member is ignored, even a value of the wrong type.
    for value in [json!(true), json!("true")] {
        let s = setup();
        let mut m = members();
        m["tls_client_certificate_bound_access_tokens"] = value;
        s.set(ok(doc(m)));
        s.authorize().unwrap();
        assert!(
            !s.client(URL)
                .unwrap()
                .tls_client_certificate_bound_access_tokens()
        );
    }

    // With them, a wrong type is an invalid document.
    let s = setup_with(base_config().with_client_certificates(true));
    let mut m = members();
    m["tls_client_certificate_bound_access_tokens"] = json!("true");
    s.set(ok(doc(m)));
    assert_eq!(terminal(s.authorize()), TerminalReason::InvalidDocument);
}

#[test]
fn fapi2_document_with_only_the_certificate_flag_needs_dpop_without_client_certificates() {
    let flag = || fapi2_doc(json!({ "tls_client_certificate_bound_access_tokens": true }));
    let s = setup_with(base_config().with_client_certificates(true));
    s.set(ok(flag()));
    s.authorize().unwrap();
    let client = s.client(URL).unwrap();
    assert!(!client.dpop_bound_access_tokens());
    assert!(client.tls_client_certificate_bound_access_tokens());

    let s = setup();
    s.set(ok(flag()));
    s.authorize().unwrap();
    let client = s.client(URL).unwrap();
    assert!(client.dpop_bound_access_tokens());
    assert!(!client.tls_client_certificate_bound_access_tokens());
}

#[test]
fn name_defaults_to_the_host() {
    let s = setup();
    s.set(ok(doc(json!({"client_name": null}))));
    s.authorize().unwrap();
    assert_eq!(s.client(URL).unwrap().name().as_inner(), "app.example.com");
}

#[test]
fn token_endpoint_does_not_register() {
    let s = setup();
    s.set(ok(doc(json!({}))));
    s.prepare(URL, ResolveEndpoint::Token).unwrap();
    assert_eq!(s.calls(), 0);
    assert!(s.client(URL).is_none());
}

#[test]
fn token_endpoint_refreshes_an_expired_client() {
    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    s.expire();
    s.prepare(URL, ResolveEndpoint::Token).unwrap();
    assert_eq!(s.calls(), 2);
}

// ---- invalid documents (F-5) --------------------------------------------------------------

#[test]
fn invalid_documents_are_rejected_without_a_row() {
    let key_with_d = json!({"keys": [{"kty": "oct", "k": "AAAA"}]});
    let cases: Vec<(&str, String, TerminalReason)> = vec![
        (
            "not json",
            "nope".to_owned(),
            TerminalReason::InvalidDocument,
        ),
        ("array", "[]".to_owned(), TerminalReason::InvalidDocument),
        (
            "mismatch",
            doc(json!({"client_id": "https://app.example.com/other"})),
            TerminalReason::ClientIdMismatch,
        ),
        (
            "no client_id",
            doc(json!({"client_id": null})),
            TerminalReason::InvalidDocument,
        ),
        (
            "client_secret",
            doc(json!({"client_secret": "x"})),
            TerminalReason::InvalidDocument,
        ),
        (
            "secret expiry",
            doc(json!({"client_secret_expires_at": 0})),
            TerminalReason::InvalidDocument,
        ),
        (
            "jwks and uri",
            doc(json!({"jwks": jwks_member(), "jwks_uri": "https://app.example.com/jwks"})),
            TerminalReason::InvalidDocument,
        ),
        (
            "private jwk",
            doc(json!({"jwks": key_with_d, "token_endpoint_auth_method": "private_key_jwt"})),
            TerminalReason::InvalidDocument,
        ),
        (
            "no authorization_code",
            doc(json!({"grant_types": ["refresh_token"]})),
            TerminalReason::InvalidDocument,
        ),
        (
            "empty grants",
            doc(json!({"grant_types": []})),
            TerminalReason::InvalidDocument,
        ),
        (
            "only unknown grants",
            doc(json!({"grant_types": ["urn:ietf:params:oauth:grant-type:jwt-bearer"]})),
            TerminalReason::InvalidDocument,
        ),
        (
            "response_types without code",
            doc(json!({"response_types": ["token"]})),
            TerminalReason::InvalidDocument,
        ),
        (
            "scope not allowed",
            doc(json!({"scope": "admin"})),
            TerminalReason::InvalidDocument,
        ),
        (
            "bad logo_uri",
            doc(json!({"logo_uri": "http://app.example.com/l.png"})),
            TerminalReason::InvalidDocument,
        ),
        (
            "too many contacts",
            doc(
                json!({"contacts": (0..11).map(|i| format!("a{i}@example.com")).collect::<Vec<_>>()}),
            ),
            TerminalReason::InvalidDocument,
        ),
        (
            "no redirect uris",
            doc(json!({"redirect_uris": null})),
            TerminalReason::InvalidDocument,
        ),
        (
            "bad redirect uri",
            doc(json!({"redirect_uris": ["not a uri"]})),
            TerminalReason::InvalidDocument,
        ),
        (
            "wrong type",
            doc(json!({"scope": 1})),
            TerminalReason::InvalidDocument,
        ),
    ];
    for (name, body, expected) in cases {
        let s = setup();
        s.set(ok(body));
        assert_eq!(terminal(s.authorize()), expected, "{name}");
        assert!(s.client(URL).is_none(), "{name}");
    }
}

#[test]
fn unknown_members_and_grants_are_ignored() {
    let s = setup();
    s.set(ok(doc(json!({
        "x_custom": 1,
        "grant_types": ["authorization_code", "urn:ietf:params:oauth:grant-type:jwt-bearer", "client_credentials"],
        "scope": "read admin",
    }))));
    s.authorize().unwrap();
    let client = s.client(URL).unwrap();
    // client_credentials needs private_key_jwt; the client is public.
    assert_eq!(client.grant_types().len(), 1);
    assert_eq!(client.allowed_scopes().iter().count(), 1);
}

fn detail_config(policy: ClientMetadataDocumentPolicy) -> ApplicationConfig {
    let definition = |t: &str| komainu_application::AuthorizationDetailTypeDefinition {
        detail_type: AuthorizationDetailType::try_new(t).unwrap(),
        description: t.to_owned(),
    };
    base_config()
        .with_authorization_details_types(vec![definition("payment"), definition("account")])
        .with_client_metadata_document(policy)
}

fn types_of(client: &Client) -> Vec<&str> {
    client
        .authorization_details_types()
        .iter()
        .map(AuthorizationDetailType::as_str)
        .collect()
}

#[test]
fn authorization_details_types_are_narrowed_not_rejected() {
    // No policy restriction: only the types the server supports stay.
    let s = setup_with(detail_config(ClientMetadataDocumentPolicy::new(true)));
    s.set(ok(doc(json!({
        "authorization_details_types": ["payment", "other", "account", "payment"]
    }))));
    s.authorize().unwrap();
    assert_eq!(types_of(&s.client(URL).unwrap()), ["payment", "account"]);

    // The policy narrows further.
    let kind = |t: &str| AuthorizationDetailType::try_new(t).unwrap();
    let s = setup_with(detail_config(
        ClientMetadataDocumentPolicy::new(true)
            .with_allowed_authorization_details_types(vec![kind("account")]),
    ));
    s.set(ok(doc(json!({
        "authorization_details_types": ["payment", "other", "account"]
    }))));
    s.authorize().unwrap();
    assert_eq!(types_of(&s.client(URL).unwrap()), ["account"]);

    // Nothing allowed, or nothing offered: empty.
    let s = setup_with(detail_config(
        ClientMetadataDocumentPolicy::new(true).with_allowed_authorization_details_types(vec![]),
    ));
    s.set(ok(doc(
        json!({ "authorization_details_types": ["payment"] }),
    )));
    s.authorize().unwrap();
    assert!(types_of(&s.client(URL).unwrap()).is_empty());
    let s = setup_with(detail_config(ClientMetadataDocumentPolicy::new(true)));
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    assert!(types_of(&s.client(URL).unwrap()).is_empty());
}

#[test]
fn authorization_details_types_beyond_twenty_are_truncated_not_rejected() {
    let names: Vec<String> = (0..25).map(|i| format!("t{i:02}")).collect();
    let definitions = names
        .iter()
        .map(|t| komainu_application::AuthorizationDetailTypeDefinition {
            detail_type: AuthorizationDetailType::try_new(t.clone()).unwrap(),
            description: t.clone(),
        })
        .collect();
    let config = base_config().with_authorization_details_types(definitions);
    let s = setup_with(config);
    s.set(ok(doc(json!({ "authorization_details_types": names }))));
    s.authorize().unwrap();
    let client = s.client(URL).unwrap();
    assert_eq!(types_of(&client), names[..20]);
}

#[test]
fn non_array_authorization_details_types_make_an_invalid_document() {
    for value in [json!("payment"), json!([1]), json!({"a": 1}), json!(1)] {
        let s = setup_with(detail_config(ClientMetadataDocumentPolicy::new(true)));
        s.set(ok(doc(json!({ "authorization_details_types": value }))));
        assert_eq!(terminal(s.authorize()), TerminalReason::InvalidDocument);
        assert!(s.client(URL).is_none());
    }
}

#[test]
fn http_errors_of_the_document_are_invalid_documents() {
    for error in [
        MetadataDocumentFetchError::Forbidden,
        MetadataDocumentFetchError::TooLarge,
        MetadataDocumentFetchError::NotJson,
        MetadataDocumentFetchError::Status(404),
    ] {
        let s = setup();
        s.set(Err(error));
        assert_eq!(terminal(s.authorize()), TerminalReason::InvalidDocument);
    }
}

// ---- authentication method (§5.3) ---------------------------------------------------------

#[test]
fn authentication_method_selection() {
    use TokenEndpointAuthMethod::{None as Public, PrivateKeyJwt as Pkj};
    let jwks = jwks_member();
    let cases: Vec<(&str, Value, bool, Option<TokenEndpointAuthMethod>)> = vec![
        (
            "plural only",
            json!({"token_endpoint_auth_methods_supported": ["none", "private_key_jwt"], "jwks": jwks}),
            true,
            Some(Pkj),
        ),
        (
            "plural none",
            json!({"token_endpoint_auth_methods_supported": ["none"]}),
            true,
            Some(Public),
        ),
        (
            "singular none",
            json!({"token_endpoint_auth_method": "none"}),
            true,
            Some(Public),
        ),
        (
            "singular pkj",
            json!({"token_endpoint_auth_method": "private_key_jwt", "jwks": jwks}),
            true,
            Some(Pkj),
        ),
        (
            "singular not in plural",
            json!({"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_methods_supported": ["none"], "jwks": jwks}),
            true,
            None,
        ),
        ("neither", json!({}), true, Some(Public)),
        (
            "shared secret only",
            json!({"token_endpoint_auth_method": "client_secret_basic"}),
            true,
            None,
        ),
        (
            "shared secret in list",
            json!({"token_endpoint_auth_methods_supported": ["client_secret_post", "none"]}),
            true,
            Some(Public),
        ),
        (
            "unknown ignored",
            json!({"token_endpoint_auth_methods_supported": ["tls_client_auth", "none"]}),
            true,
            Some(Public),
        ),
        (
            "pkj without keys",
            json!({"token_endpoint_auth_method": "private_key_jwt"}),
            true,
            None,
        ),
        ("public disabled, none only", json!({}), false, None),
        (
            "public disabled, pkj offered",
            json!({"token_endpoint_auth_methods_supported": ["none", "private_key_jwt"], "jwks": jwks}),
            false,
            Some(Pkj),
        ),
    ];
    for (name, extra, allow_public, expected) in cases {
        let s = setup_with(base_config().with_allow_public_clients(allow_public));
        s.set(ok(doc(extra)));
        let result = s.authorize();
        match expected {
            Some(method) => {
                result.unwrap_or_else(|e| panic!("{name}: {e:?}"));
                assert_eq!(s.client(URL).unwrap().auth_method(), method, "{name}");
            }
            None => {
                assert_eq!(terminal(result), TerminalReason::InvalidDocument, "{name}");
                assert!(s.client(URL).is_none(), "{name}");
            }
        }
    }
}

#[test]
fn private_key_jwt_client_may_use_client_credentials() {
    let s = setup();
    s.set(ok(doc(json!({
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": jwks_member(),
        "grant_types": ["authorization_code", "client_credentials"],
    }))));
    s.authorize().unwrap();
    assert_eq!(s.client(URL).unwrap().grant_types().len(), 2);
}

// ---- collisions and allowed hosts (§5.1) --------------------------------------------------

fn not_allowed_without_fetch(s: &Setup, url: &str) {
    s.fetcher.set(&id(url), ok(doc_for(url, json!({}))));
    assert_eq!(
        terminal(s.prepare(url, ResolveEndpoint::Authorize)),
        TerminalReason::NotAllowed
    );
    assert_eq!(s.fetcher.calls(&id(url)), 0);
    assert!(s.client(url).is_none());
}

#[test]
fn allowed_hosts_restrict_the_urls() {
    let policy = |hosts: &[&str]| {
        ClientMetadataDocumentPolicy::new(true).with_allowed_hosts(
            hosts
                .iter()
                .map(|h| HostPattern::parse(h).unwrap())
                .collect(),
        )
    };
    let s = setup_with(base_config().with_client_metadata_document(policy(&["other.example"])));
    not_allowed_without_fetch(&s, URL);

    let s = setup_with(base_config().with_client_metadata_document(policy(&["APP.example.com"])));
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();

    // `*.example.com` matches proper subdomains only.
    let s = setup_with(base_config().with_client_metadata_document(policy(&["*.example.com"])));
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    let s = setup_with(base_config().with_client_metadata_document(policy(&["*.example.com"])));
    not_allowed_without_fetch(&s, "https://example.com/client.json");
}

#[test]
fn trailing_dot_host_matches_no_allowed_host_entry() {
    for pattern in ["example.com", "*.example.com"] {
        let policy = ClientMetadataDocumentPolicy::new(true)
            .with_allowed_hosts(vec![HostPattern::parse(pattern).unwrap()]);
        let s = setup_with(base_config().with_client_metadata_document(policy));
        not_allowed_without_fetch(&s, "https://example.com./c");
        not_allowed_without_fetch(&s, "https://app.example.com./c");
    }
}

#[test]
fn ip_literal_hosts_are_not_allowed() {
    let s = setup();
    not_allowed_without_fetch(&s, "https://203.0.113.5/client.json");
    not_allowed_without_fetch(&s, "https://[2001:db8::1]/client.json");
}

#[test]
fn urls_of_this_server_are_not_allowed() {
    // The issuer.
    let s = setup_with(
        ApplicationConfig::new("https://as.example.com/issuer")
            .with_allow_public_clients(true)
            .with_client_metadata_document(ClientMetadataDocumentPolicy::new(true)),
    );
    not_allowed_without_fetch(&s, "https://as.example.com/issuer");

    // Audiences of the document policy and of the registration policy.
    let audience = ResourceUri::try_new("https://api.example.com/v1".to_owned()).unwrap();
    let s = setup_with(base_config().with_client_metadata_document(
        ClientMetadataDocumentPolicy::new(true).with_access_token_audiences(vec![audience.clone()]),
    ));
    not_allowed_without_fetch(&s, "https://api.example.com/v1");

    let registration =
        komainu_application::RegistrationPolicy::new(komainu_application::RegistrationMode::Open)
            .with_access_token_audiences(vec![audience]);
    let s = setup_with(base_config().with_registration(registration));
    not_allowed_without_fetch(&s, "https://api.example.com/v1");
}

#[test]
fn trusted_issuer_urls_are_not_allowed() {
    let s = setup();
    let key = key_with_kid("k1");
    let issuer = TrustedIssuer::register(
        NewTrustedIssuer {
            id: IssuerId::try_new("https://idp.example.com/tenant".to_owned()).unwrap(),
            keys: komainu_domain::ClientKeys::Jwks(
                komainu_domain::JwksDocument::try_new(jwks_json(&[&key])).unwrap(),
            ),
            allowed_clients: [id("some-client")].into(),
            software_statements_allowed: false,
        },
        s.env.deps.clock.now(),
    )
    .unwrap();
    block_on(async {
        let mut uow = s.env.deps.store.begin().await.unwrap();
        uow.trusted_issuers().insert(&issuer).await.unwrap();
        uow.commit().await.unwrap();
    });
    not_allowed_without_fetch(&s, "https://idp.example.com/tenant");
}

#[test]
fn not_allowed_revokes_the_grants_of_a_stored_client() {
    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    let grant = s.add_grant(1);
    // The policy is tightened afterwards.
    let policy = ClientMetadataDocumentPolicy::new(true)
        .with_allowed_hosts(vec![HostPattern::parse("other.example").unwrap()]);
    let mut deps: Dependencies = s.env.deps.clone();
    deps.config = Arc::new(base_config().with_client_metadata_document(policy));
    let result = block_on(deps.client_metadata_documents.prepare(
        &deps,
        &ctx(),
        &id(URL),
        ResolveEndpoint::Authorize,
    ));
    assert_eq!(terminal(result), TerminalReason::NotAllowed);
    assert!(!s.grant_active(grant));
    assert_eq!(
        s.events(AuditKind::ClientMetadataInvalidated)[0]
            .details
            .get("reason")
            .map(String::as_str),
        Some("not_allowed")
    );
}

// ---- refresh ------------------------------------------------------------------------------

#[test]
fn transient_failure_keeps_everything() {
    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    let grant = s.add_grant(1);
    let before = s.client(URL).unwrap();
    s.expire();
    for error in [
        MetadataDocumentFetchError::Timeout,
        MetadataDocumentFetchError::Transport("down".to_owned()),
        MetadataDocumentFetchError::Status(503),
        MetadataDocumentFetchError::Status(429),
        MetadataDocumentFetchError::Status(408),
    ] {
        let s2 = &s;
        s2.env.clock.advance(time::Duration::seconds(11));
        s2.set(Err(error));
        assert!(matches!(s2.authorize(), Err(ResolveError::Transient)));
    }
    assert!(s.grant_active(grant));
    assert_eq!(s.client(URL).unwrap(), before);
    assert!(s.events(AuditKind::ClientMetadataInvalidated).is_empty());
}

#[test]
fn invalid_refetch_revokes_grants_but_keeps_the_row() {
    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    let grant = s.add_grant(1);
    let before = s.client(URL).unwrap();
    s.expire();
    s.set(ok("nope".to_owned()));
    assert_eq!(terminal(s.authorize()), TerminalReason::InvalidDocument);
    assert!(!s.grant_active(grant));
    assert_eq!(s.client(URL).unwrap(), before);
    let events = s.events(AuditKind::ClientMetadataInvalidated);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].details.get("reason").map(String::as_str),
        Some("invalid_document")
    );
    assert_eq!(s.events(AuditKind::GrantRevoked).len(), 1);
}

#[test]
fn mismatching_client_id_on_refetch_is_reported() {
    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    s.expire();
    s.set(ok(doc(json!({"client_id": "https://app.example.com/x"}))));
    assert_eq!(terminal(s.authorize()), TerminalReason::ClientIdMismatch);
    assert_eq!(
        s.events(AuditKind::ClientMetadataInvalidated)[0]
            .details
            .get("reason")
            .map(String::as_str),
        Some("client_id_mismatch")
    );
}

#[test]
fn auth_family_change_updates_and_revokes() {
    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    let grant = s.add_grant(1);
    s.expire();
    s.set(ok(doc(json!({
        "token_endpoint_auth_method": "private_key_jwt",
        "jwks": jwks_member(),
    }))));
    s.authorize().unwrap();
    assert_eq!(
        s.client(URL).unwrap().auth_method(),
        TokenEndpointAuthMethod::PrivateKeyJwt
    );
    assert!(!s.grant_active(grant));
    let invalidated = s.events(AuditKind::ClientMetadataInvalidated);
    assert_eq!(invalidated.len(), 1);
    assert_eq!(
        invalidated[0].details.get("reason").map(String::as_str),
        Some("auth_method_changed")
    );
    let updated = s.events(AuditKind::ClientUpdated);
    assert_eq!(updated.len(), 1);
    assert_eq!(
        updated[0].details.get("reason").map(String::as_str),
        Some("metadata_refreshed")
    );
    assert_eq!(
        updated[0]
            .details
            .get("auth_method_changed")
            .map(String::as_str),
        Some("true")
    );
}

#[test]
fn identical_refetch_only_extends_the_expiry() {
    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    let first = s.client(URL).unwrap().metadata_document().unwrap().clone();
    let grant = s.add_grant(1);
    s.expire();
    s.authorize().unwrap();
    assert_eq!(s.calls(), 2);
    let second = s.client(URL).unwrap().metadata_document().unwrap().clone();
    assert!(second.expires_at > first.expires_at);
    assert_eq!(second.metadata, first.metadata);
    assert!(s.grant_active(grant));
    assert!(s.events(AuditKind::ClientUpdated).is_empty());
    assert!(s.events(AuditKind::ClientMetadataInvalidated).is_empty());
}

#[test]
fn changed_metadata_is_audited_as_updated() {
    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    let grant = s.add_grant(1);
    s.expire();
    s.set(ok(doc(json!({"client_name": "Renamed"}))));
    s.authorize().unwrap();
    assert_eq!(s.client(URL).unwrap().name().as_inner(), "Renamed");
    assert_eq!(s.events(AuditKind::ClientUpdated).len(), 1);
    assert!(s.grant_active(grant));
}

#[test]
fn dpop_bound_access_tokens_follows_a_refetched_document() {
    let s = setup();
    s.set(ok(doc(json!({"dpop_bound_access_tokens": false}))));
    s.authorize().unwrap();
    assert!(!s.client(URL).unwrap().dpop_bound_access_tokens());
    s.expire();
    s.set(ok(doc(json!({"dpop_bound_access_tokens": true}))));
    s.authorize().unwrap();
    assert!(s.client(URL).unwrap().dpop_bound_access_tokens());
}

#[test]
fn disabled_client_stays_disabled_after_refetch() {
    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    block_on(async {
        let mut uow = s.env.deps.store.begin().await.unwrap();
        let mut client = uow
            .clients()
            .find_for_update(&id(URL))
            .await
            .unwrap()
            .unwrap();
        client.disable(s.env.deps.clock.now()).unwrap();
        uow.clients().update(&client).await.unwrap();
        uow.commit().await.unwrap();
    });
    s.expire();
    s.authorize().unwrap();
    assert!(!s.client(URL).unwrap().is_active());
    assert_eq!(s.calls(), 2);
}

#[test]
fn ttl_follows_max_age_within_bounds() {
    for (max_age, expected) in [
        (Some(60), 300),
        (Some(999_999), 86_400),
        (None, 3_600),
        (Some(0), 300),
        (Some(1_800), 1_800),
    ] {
        let s = setup();
        s.set(match max_age {
            Some(secs) => ok_age(doc(json!({})), secs),
            None => ok(doc(json!({}))),
        });
        s.authorize().unwrap();
        let state = s.client(URL).unwrap().metadata_document().unwrap().clone();
        assert_eq!(
            (state.expires_at - state.fetched_at).whole_seconds(),
            expected,
            "{max_age:?}"
        );
    }
}

// ---- failure backoff ----------------------------------------------------------------------

#[test]
fn failures_are_remembered_for_ten_seconds() {
    let s = setup();
    s.set(Err(MetadataDocumentFetchError::Timeout));
    assert!(matches!(s.authorize(), Err(ResolveError::Transient)));
    assert!(matches!(s.authorize(), Err(ResolveError::Transient)));
    assert_eq!(s.calls(), 1);
    s.env.clock.advance(time::Duration::seconds(11));
    assert!(matches!(s.authorize(), Err(ResolveError::Transient)));
    assert_eq!(s.calls(), 2);

    // A terminal failure is remembered too, without revoking again.
    s.set(ok("nope".to_owned()));
    s.env.clock.advance(time::Duration::seconds(11));
    assert_eq!(terminal(s.authorize()), TerminalReason::InvalidDocument);
    assert_eq!(terminal(s.authorize()), TerminalReason::InvalidDocument);
    assert_eq!(s.calls(), 3);

    // A success clears the memory.
    s.set(ok(doc(json!({}))));
    s.env.clock.advance(time::Duration::seconds(11));
    s.authorize().unwrap();
    assert_eq!(s.env.deps.client_metadata_documents.tracked_urls(), 0);
}

// ---- concurrency --------------------------------------------------------------------------

/// Calls `prepare` for the same URL from inside `fetch`, like a concurrent request would.
struct Reentrant {
    inner: StaticMetadataDocumentFetcher,
    deps: Mutex<Option<Dependencies>>,
    nested: Mutex<Option<Result<(), String>>>,
    tracked_during: Mutex<usize>,
}

impl MetadataDocumentFetcher for Reentrant {
    fn fetch<'a>(
        &'a self,
        url: &'a ClientId,
    ) -> BoxFuture<'a, Result<FetchedMetadataDocument, MetadataDocumentFetchError>> {
        Box::pin(async move {
            let deps = self.deps.lock().unwrap().clone().unwrap();
            let result = block_on(deps.client_metadata_documents.prepare(
                &deps,
                &ctx(),
                url,
                ResolveEndpoint::Authorize,
            ));
            *self.nested.lock().unwrap() = Some(result.map_err(|e| e.to_string()));
            *self.tracked_during.lock().unwrap() = deps.client_metadata_documents.tracked_urls();
            self.inner.fetch(url).await
        })
    }
}

#[test]
fn a_concurrent_request_does_not_wait() {
    let inner = StaticMetadataDocumentFetcher::new();
    inner.set(&id(URL), ok(doc(json!({}))));
    let fetcher = Arc::new(Reentrant {
        inner: inner.clone(),
        deps: Mutex::new(None),
        nested: Mutex::new(None),
        tracked_during: Mutex::new(0),
    });
    let env = TestEnv::new(base_config()).with_metadata_document_fetcher(fetcher.clone());
    *fetcher.deps.lock().unwrap() = Some(env.deps.clone());
    let deps = &env.deps;
    block_on(deps.client_metadata_documents.prepare(
        deps,
        &ctx(),
        &id(URL),
        ResolveEndpoint::Authorize,
    ))
    .unwrap();
    assert_eq!(
        fetcher.nested.lock().unwrap().clone(),
        Some(Err("metadata document temporarily unavailable".to_owned()))
    );
    assert_eq!(*fetcher.tracked_during.lock().unwrap(), 1);
    assert_eq!(inner.calls(&id(URL)), 1);
    assert_eq!(deps.client_metadata_documents.tracked_urls(), 0);
    // Break the Arc cycle.
    *fetcher.deps.lock().unwrap() = None;
}

struct Never;

impl MetadataDocumentFetcher for Never {
    fn fetch<'a>(
        &'a self,
        _: &'a ClientId,
    ) -> BoxFuture<'a, Result<FetchedMetadataDocument, MetadataDocumentFetchError>> {
        Box::pin(std::future::pending())
    }
}

#[test]
fn a_dropped_request_leaves_no_state() {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    let env = TestEnv::new(base_config()).with_metadata_document_fetcher(Arc::new(Never));
    let deps = &env.deps;
    let (context, url) = (ctx(), id(URL));
    {
        let mut future = pin!(deps.client_metadata_documents.prepare(
            deps,
            &context,
            &url,
            ResolveEndpoint::Authorize,
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(future.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(deps.client_metadata_documents.tracked_urls(), 1);
    }
    assert_eq!(deps.client_metadata_documents.tracked_urls(), 0);
}

// ---- JWT access tokens (jwt-access-token-for-dcr-cimd F-2..F-5, N-2) ---------------------

fn jwt_config(alg: SigningAlgorithm) -> ApplicationConfig {
    let policy = ClientMetadataDocumentPolicy::new(true)
        .with_access_token_audiences(vec![ResourceUri::try_new("https://api.example").unwrap()])
        .with_access_token_format(AccessTokenFormat::Jwt)
        .with_access_token_signing_alg(alg);
    base_config().with_client_metadata_document(policy)
}

fn format_of(s: &Setup) -> (AccessTokenFormat, SigningAlgorithm) {
    let client = s.client(URL).unwrap();
    (
        client.access_token_format(),
        client.access_token_signing_alg(),
    )
}

#[test]
fn the_default_policy_stores_opaque_rs256_clients() {
    let policy = ClientMetadataDocumentPolicy::new(true);
    assert_eq!(policy.access_token_format, AccessTokenFormat::Opaque);
    assert_eq!(policy.access_token_signing_alg, SigningAlgorithm::Es256);
    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    assert_eq!(
        format_of(&s),
        (AccessTokenFormat::Opaque, SigningAlgorithm::Rs256)
    );
}

#[test]
fn a_jwt_policy_stores_jwt_clients_with_the_policy_algorithm() {
    for alg in [SigningAlgorithm::Es256, SigningAlgorithm::Rs256] {
        let s = setup_with(jwt_config(alg));
        s.set(ok(doc(json!({}))));
        s.authorize().unwrap();
        assert_eq!(format_of(&s), (AccessTokenFormat::Jwt, alg));
    }
}

#[test]
fn an_opaque_policy_fixes_the_algorithm_and_refetch_is_not_audited() {
    let policy = ClientMetadataDocumentPolicy::new(true)
        .with_access_token_signing_alg(SigningAlgorithm::Es256);
    let s = setup_with(base_config().with_client_metadata_document(policy));
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    assert_eq!(
        format_of(&s),
        (AccessTokenFormat::Opaque, SigningAlgorithm::Rs256)
    );
    s.expire();
    s.authorize().unwrap();
    assert_eq!(s.calls(), 2);
    assert!(s.events(AuditKind::ClientUpdated).is_empty());
}

#[test]
fn refetch_switches_the_format_and_keeps_the_grant() {
    const CB: &str = "https://app.example.com/cb";
    let fetcher = StaticMetadataDocumentFetcher::new();
    let opaque = base_config().with_client_metadata_document(
        ClientMetadataDocumentPolicy::new(true).with_access_token_audiences(vec![
            ResourceUri::try_new("https://api.example").unwrap(),
        ]),
    );
    let env = rotated_signing_env(opaque).with_metadata_document_fetcher(Arc::new(fetcher.clone()));
    let fx = Fixture::with_env(env);
    create_user(&fx, "alice");
    fetcher.set(
        &id(URL),
        ok(doc(
            json!({"grant_types": ["authorization_code", "refresh_token"]}),
        )),
    );
    let public = || komainu_application::ClientAuthentication::PublicId {
        client_id: URL.to_owned(),
    };
    let code = obtain_code_with(
        &fx,
        "alice",
        params(
            &id(URL),
            &[("redirect_uri", CB), ("resource", "https://api.example")],
        ),
    );
    let mut request = code_request(&code);
    request.redirect_uri = Some(CB.to_owned());
    let first = exchange(&fx, public(), request).unwrap();
    assert_eq!(first.access_token.expose().matches('.').count(), 0);
    let refresh = first.refresh_token.as_ref().unwrap().expose().to_string();

    // The policy changes; the store stays.
    let deps = reconfigured(&fx, jwt_config(SigningAlgorithm::Es256));
    fx.env.clock.advance(time::Duration::hours(25));
    block_on(deps.client_metadata_documents.prepare(
        &deps,
        &ctx(),
        &id(URL),
        ResolveEndpoint::Authorize,
    ))
    .unwrap();
    let client = block_on(async {
        let mut uow = fx.env.deps.store.begin().await.unwrap();
        uow.clients().find(&id(URL)).await.unwrap().unwrap()
    });
    assert_eq!(client.access_token_format(), AccessTokenFormat::Jwt);
    assert_eq!(client.access_token_signing_alg(), SigningAlgorithm::Es256);
    let updated = fx
        .env
        .store
        .audit_events()
        .into_iter()
        .filter(|e| e.kind == AuditKind::ClientUpdated)
        .count();
    assert_eq!(updated, 1);

    // The refresh token from before still works and now yields a JWT.
    let token = komainu_application::TokenService::new(deps.clone());
    let next = block_on(token.exchange(&ctx(), public(), refresh_request(&refresh, None))).unwrap();
    assert_eq!(jws_part(next.access_token.expose(), 0)["typ"], "at+jwt");
}

// ---- configuration ------------------------------------------------------------------------

#[test]
fn config_validation() {
    let config = |policy| base_config().with_client_metadata_document(policy);
    assert!(
        config(ClientMetadataDocumentPolicy::new(true))
            .validate()
            .is_ok()
    );
    assert_eq!(
        config(
            ClientMetadataDocumentPolicy::new(true)
                .with_unused_client_ttl(Some(time::Duration::minutes(59)))
        )
        .validate(),
        Err(ApplicationConfigError::ClientMetadataUnusedTtlTooShort)
    );
    assert_eq!(
        config(
            ClientMetadataDocumentPolicy::new(true)
                .with_allowed_scopes(vec![ScopeToken::try_new("undefined".to_owned()).unwrap()])
        )
        .validate(),
        Err(ApplicationConfigError::ClientMetadataScopeUndefined)
    );
}

#[allow(dead_code)]
fn _resolver_type(_: &ClientMetadataDocumentResolver) {}

#[test]
fn expired_failures_of_other_urls_are_swept() {
    let s = setup();
    let (a, b, c) = (
        "https://a.example.com/c",
        "https://b.example.com/c",
        "https://c.example.com/c",
    );
    for url in [a, b] {
        s.fetcher
            .set(&id(url), Err(MetadataDocumentFetchError::Timeout));
        assert!(s.prepare(url, ResolveEndpoint::Authorize).is_err());
    }
    assert_eq!(s.env.deps.client_metadata_documents.tracked_urls(), 2);
    s.env.clock.advance(time::Duration::seconds(11));
    s.fetcher.set(&id(c), ok(doc_for(c, json!({}))));
    s.prepare(c, ResolveEndpoint::Authorize).unwrap();
    assert_eq!(s.env.deps.client_metadata_documents.tracked_urls(), 0);
}

#[test]
fn private_use_redirect_uri_document_is_rejected_by_default() {
    let s = setup();
    s.set(ok(doc(json!({"redirect_uris": ["com.example.app:/cb"]}))));
    assert_eq!(terminal(s.authorize()), TerminalReason::InvalidDocument);
}

#[test]
fn private_use_redirect_uri_document_is_accepted_when_allowed() {
    let s = setup_with(base_config().with_allow_private_use_redirect_schemes(true));
    s.set(ok(doc(json!({"redirect_uris": ["com.example.app:/cb"]}))));
    s.authorize().unwrap();
    let client = s.client(URL).unwrap();
    assert_eq!(
        client
            .redirect_uris()
            .iter()
            .map(|u| u.as_str())
            .collect::<Vec<_>>(),
        ["com.example.app:/cb"]
    );
}

#[test]
fn require_pushed_authorization_requests_is_read_from_the_document() {
    let s = setup();
    s.set(ok(doc(
        json!({ "require_pushed_authorization_requests": true }),
    )));
    s.authorize().unwrap();
    assert!(
        s.client(URL)
            .unwrap()
            .require_pushed_authorization_requests()
    );

    let s = setup();
    s.set(ok(doc(
        json!({ "require_pushed_authorization_requests": false }),
    )));
    s.authorize().unwrap();
    assert!(
        !s.client(URL)
            .unwrap()
            .require_pushed_authorization_requests()
    );

    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    assert!(
        !s.client(URL)
            .unwrap()
            .require_pushed_authorization_requests()
    );
}

#[test]
fn require_signed_request_object_is_read_from_the_document() {
    let signed = |value: Value| {
        doc(json!({
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": jwks_member(),
            "require_signed_request_object": value,
        }))
    };
    let s = setup();
    s.set(ok(signed(json!(true))));
    s.authorize().unwrap();
    assert!(s.client(URL).unwrap().require_signed_request_object());

    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    assert!(!s.client(URL).unwrap().require_signed_request_object());

    let s = setup();
    s.set(ok(signed(json!("yes"))));
    assert_eq!(terminal(s.authorize()), TerminalReason::InvalidDocument);
}

#[test]
fn non_boolean_require_pushed_authorization_requests_makes_an_invalid_document() {
    for value in [json!("true"), json!(1), json!([true])] {
        let s = setup();
        s.set(ok(doc(
            json!({ "require_pushed_authorization_requests": value }),
        )));
        assert_eq!(terminal(s.authorize()), TerminalReason::InvalidDocument);
        assert!(s.client(URL).is_none());
    }

    // `doc()` drops a null member, so a null is written as raw JSON.
    let s = setup();
    let raw = json!({
        "client_id": URL,
        "client_name": "Example App",
        "redirect_uris": ["https://app.example.com/cb"],
    })
    .to_string()
    .replacen('}', r#","require_pushed_authorization_requests":null}"#, 1);
    assert!(raw.contains("null"));
    s.set(ok(raw));
    assert_eq!(terminal(s.authorize()), TerminalReason::InvalidDocument);
    assert!(s.client(URL).is_none());
}

// ---- security_profile (FAPI mode; fapi2-mode design §5.4) ---------------------------------

/// A `fapi2` document with `jwks` and, unless `extra` names a method, `private_key_jwt`.
fn fapi2_doc(extra: Value) -> String {
    let mut members = json!({ "security_profile": "fapi2", "jwks": jwks_member() });
    if extra.get("token_endpoint_auth_method").is_none()
        && extra.get("token_endpoint_auth_methods_supported").is_none()
    {
        members["token_endpoint_auth_method"] = json!("private_key_jwt");
    }
    members
        .as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    doc(members)
}

#[test]
fn fapi2_document_gets_the_fapi_values() {
    let s = setup();
    s.set(ok(fapi2_doc(json!({}))));
    s.authorize().unwrap();
    let client = s.client(URL).unwrap();
    assert_eq!(client.auth_method(), TokenEndpointAuthMethod::PrivateKeyJwt);
    assert!(client.dpop_bound_access_tokens());
    assert!(client.require_pushed_authorization_requests());
    assert_eq!(client.access_token_signing_alg(), SigningAlgorithm::Es256);
    assert_eq!(
        client.introspection_signed_response_alg(),
        SigningAlgorithm::Es256
    );
    assert_eq!(
        client.security_profile(),
        Some(komainu_domain::SecurityProfile::Fapi2)
    );
}

#[test]
fn invalid_fapi2_documents_are_rejected() {
    for extra in [
        json!({ "token_endpoint_auth_method": "none" }),
        json!({ "token_endpoint_auth_methods_supported": ["none"] }),
        // No method at all is `none`.
        json!({ "token_endpoint_auth_method": null }),
        json!({ "dpop_bound_access_tokens": false }),
        json!({ "require_pushed_authorization_requests": false }),
        json!({ "security_profile": "other" }),
        json!({ "security_profile": 1 }),
        json!({ "jwks": null }),
    ] {
        let s = setup();
        s.set(ok(fapi2_doc(extra.clone())));
        assert_eq!(
            terminal(s.authorize()),
            TerminalReason::InvalidDocument,
            "{extra}"
        );
        assert!(s.client(URL).is_none());
    }
}

#[test]
fn fapi2_with_a_public_candidate_picks_private_key_jwt() {
    let s = setup();
    s.set(ok(fapi2_doc(
        json!({ "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"] }),
    )));
    s.authorize().unwrap();
    assert_eq!(
        s.client(URL).unwrap().auth_method(),
        TokenEndpointAuthMethod::PrivateKeyJwt
    );
}

#[test]
fn removing_the_profile_on_refetch_is_an_invalid_document() {
    let s = setup();
    s.set(ok(fapi2_doc(json!({}))));
    s.authorize().unwrap();
    // Control: a refetch that keeps the profile succeeds.
    s.expire();
    s.authorize().unwrap();
    s.expire();
    s.set(ok(doc(
        json!({ "jwks": jwks_member(), "token_endpoint_auth_method": "private_key_jwt" }),
    )));
    assert_eq!(terminal(s.authorize()), TerminalReason::InvalidDocument);
}

#[test]
fn fapi2_needs_es256_signing_for_jwt_access_tokens() {
    let config = jwt_config(SigningAlgorithm::Rs256);
    let signing = komainu_application::SigningConfig::new(
        vec![SigningAlgorithm::Rs256],
        komainu_domain::SigningPolicy::default(),
    )
    .unwrap();
    let fetcher = StaticMetadataDocumentFetcher::new();
    let env = TestEnv::new(config)
        .with_signing(signing)
        .with_metadata_document_fetcher(Arc::new(fetcher.clone()));
    let s = Setup { env, fetcher };
    s.set(ok(fapi2_doc(json!({}))));
    assert_eq!(terminal(s.authorize()), TerminalReason::InvalidDocument);
}

#[test]
fn response_modes_and_authorization_signed_response_alg_are_read_from_the_document() {
    let signing = komainu_application::SigningConfig::new(
        vec![SigningAlgorithm::Es256],
        komainu_domain::SigningPolicy::default(),
    )
    .unwrap();
    let signed_setup = || {
        let fetcher = StaticMetadataDocumentFetcher::new();
        let env = TestEnv::new(base_config())
            .with_signing(signing.clone())
            .with_metadata_document_fetcher(Arc::new(fetcher.clone()));
        Setup { env, fetcher }
    };

    let s = signed_setup();
    s.set(ok(doc(json!({
        "response_modes": ["jwt"],
        "authorization_signed_response_alg": "ES256",
    }))));
    s.authorize().unwrap();
    let client = s.client(URL).unwrap();
    assert_eq!(
        client.response_modes(),
        Some(&[komainu_domain::ResponseMode::Jwt][..])
    );
    assert_eq!(
        client.authorization_signed_response_alg(),
        SigningAlgorithm::Es256
    );

    // Omitted: RS256 and no list (ES256 for fapi2).
    let s = setup();
    s.set(ok(doc(json!({}))));
    s.authorize().unwrap();
    let client = s.client(URL).unwrap();
    assert_eq!(client.response_modes(), None);
    assert_eq!(
        client.authorization_signed_response_alg(),
        SigningAlgorithm::Rs256
    );
    let s = setup();
    s.set(ok(fapi2_doc(json!({}))));
    s.authorize().unwrap();
    assert_eq!(
        s.client(URL).unwrap().authorization_signed_response_alg(),
        SigningAlgorithm::Es256
    );

    // Unknown mode, jwt without an enabled algorithm (RS256 default), jwt without signing.
    for (s, extra) in [
        (signed_setup(), json!({ "response_modes": ["fragment"] })),
        (signed_setup(), json!({ "response_modes": ["jwt"] })),
        (
            setup(),
            json!({ "response_modes": ["jwt"], "authorization_signed_response_alg": "ES256" }),
        ),
    ] {
        s.set(ok(doc(extra)));
        assert_eq!(terminal(s.authorize()), TerminalReason::InvalidDocument);
    }
}
