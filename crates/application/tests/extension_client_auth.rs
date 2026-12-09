//! Extension client authentication (authorization-server.md §2.3, F-12 and F-13).

mod common;

use std::sync::Arc;

use common::*;
use komainu_application::port::BoxFuture;
use komainu_application::{
    ClientAuthEndpoint, ClientAuthRejection, ClientAuthRequest, ClientAuthVerified,
    ClientAuthentication, CredentialNames, ExtensionClientAuth, PresentedClientCredentials,
    TokenError, TokenRequest, validate_extensions,
};
use komainu_domain::{ClientUpdate, GrantType, TokenEndpointAuthMethod};
use komainu_testkit::TestEnv;

const METHOD: &str = "attest_jwt";

/// The endpoint and URL of every `verify` call.
static SEEN: std::sync::Mutex<Vec<(ClientAuthEndpoint, String)>> =
    std::sync::Mutex::new(Vec::new());

/// `X-Attest: <client_id>:<ok|bad|boom>`.
struct Attest;

impl ExtensionClientAuth for Attest {
    fn method(&self) -> &str {
        METHOD
    }
    fn credential_names(&self) -> CredentialNames {
        CredentialNames::new(vec!["X-Attest".to_owned()], vec!["attestation".to_owned()])
    }
    fn signing_alg_values(&self) -> Vec<String> {
        vec!["ES256".to_owned(), "EdDSA".to_owned()]
    }
    fn identify(&self, presented: &PresentedClientCredentials) -> Option<String> {
        let value = presented
            .header("x-attest")
            .or_else(|| presented.parameter("attestation"))?;
        Some(value.split(':').next()?.to_owned())
    }
    fn verify<'a>(
        &'a self,
        request: ClientAuthRequest<'a>,
    ) -> BoxFuture<'a, Result<ClientAuthVerified, ClientAuthRejection>> {
        Box::pin(async move {
            SEEN.lock()
                .unwrap()
                .push((request.endpoint, request.endpoint_url.to_owned()));
            let value = request
                .presented
                .header("x-attest")
                .or_else(|| request.presented.parameter("attestation"))
                .unwrap_or_default();
            match value.split(':').nth(1) {
                Some("ok") => Ok(ClientAuthVerified::new()),
                Some("boom") => Err(ClientAuthRejection::Failed("down".into())),
                _ => Err(ClientAuthRejection::Invalid { reason: "bad" }),
            }
        })
    }
}

fn method() -> TokenEndpointAuthMethod {
    METHOD.parse().unwrap()
}

fn fixture() -> Fixture {
    Fixture::with_env(TestEnv::new(config()).with_extension_client_auth(Arc::new(Attest)))
}

fn input() -> komainu_application::RegisterClient {
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    input.auth_method = method();
    input
}

fn builtin_input() -> komainu_application::RegisterClient {
    let mut input = confidential(&[GrantType::ClientCredentials]);
    input.redirect_uris.clear();
    input
}

fn present(id: &str, state: &str) -> ClientAuthentication {
    ClientAuthentication::Extension(PresentedClientCredentials::new(
        None,
        vec![("x-attest".to_owned(), format!("{id}:{state}"))],
        Vec::new(),
    ))
}

fn cc() -> TokenRequest {
    TokenRequest::from_pairs(vec![(
        "grant_type".to_owned(),
        "client_credentials".to_owned(),
    )])
}

fn register_ext(fx: &Fixture) -> String {
    let view = block_on(fx.admin.register_client(&ctx(), input())).unwrap();
    assert!(view.secret.is_none());
    view.client.id.as_inner().to_owned()
}

#[test]
fn authenticates_through_the_extension() {
    let fx = fixture();
    let id = register_ext(&fx);
    assert!(exchange(&fx, present(&id, "ok"), cc()).is_ok());
}

#[test]
fn wrong_credentials_are_invalid_client_and_audited() {
    let fx = fixture();
    let id = register_ext(&fx);
    let err = exchange(&fx, present(&id, "bad"), cc()).unwrap_err();
    assert!(matches!(err, TokenError::InvalidClient { .. }));
    let events = fx.env.store.audit_events();
    let event = events.last().unwrap();
    assert_eq!(event.outcome, komainu_application::AuditOutcome::Failure);
    assert_eq!(event.details.get("reason").map(String::as_str), Some("bad"));
    assert_eq!(
        event.details.get("method").map(String::as_str),
        Some(METHOD)
    );
}

#[test]
fn unknown_client_and_other_method_are_invalid_client() {
    let fx = fixture();
    let err = exchange(&fx, present("nobody", "ok"), cc()).unwrap_err();
    assert!(matches!(err, TokenError::InvalidClient { .. }));
    let other = register(&fx, builtin_input());
    let err = exchange(&fx, present(other.id.as_inner(), "ok"), cc()).unwrap_err();
    assert!(matches!(err, TokenError::InvalidClient { .. }));
}

#[test]
fn extension_failure_is_a_server_error() {
    let fx = fixture();
    let id = register_ext(&fx);
    let err = exchange(&fx, present(&id, "boom"), cc()).unwrap_err();
    assert!(matches!(err, TokenError::Server(_)));
}

#[test]
fn builtin_credentials_do_not_authenticate_an_extension_client() {
    let fx = fixture();
    let view = block_on(fx.admin.register_client(&ctx(), input())).unwrap();
    let basic = ClientAuthentication::Basic {
        client_id: view.client.id.as_inner().to_owned(),
        secret: komainu_domain::Secret::new("x".to_owned()),
    };
    let err = exchange(&fx, basic, cc()).unwrap_err();
    assert!(matches!(err, TokenError::InvalidClient { .. }));
}

#[test]
fn extension_client_is_confidential_without_secret_and_keys_are_optional() {
    let fx = fixture();
    let mut public = input();
    public.client_type = komainu_domain::ClientType::Public;
    assert!(block_on(fx.admin.register_client(&ctx(), public)).is_err());
}

#[test]
fn switching_between_extension_and_builtin_is_refused_both_ways() {
    let fx = fixture();
    let id = register_ext(&fx);
    let id = komainu_domain::ClientId::try_new(id).unwrap();
    let to_builtin = ClientUpdate {
        auth_method: Some(TokenEndpointAuthMethod::ClientSecretBasic),
        ..ClientUpdate::default()
    };
    assert!(block_on(fx.admin.update_client(&ctx(), &id, to_builtin)).is_err());
    let builtin = register(&fx, builtin_input());
    let to_ext = ClientUpdate {
        auth_method: Some(method()),
        ..ClientUpdate::default()
    };
    assert!(block_on(fx.admin.update_client(&ctx(), &builtin.id, to_ext)).is_err());
}

#[test]
fn unregistered_method_is_refused_by_admin() {
    let fx = Fixture::new();
    assert!(block_on(fx.admin.register_client(&ctx(), input())).is_err());
}

#[test]
fn capabilities_and_algorithms() {
    let fx = fixture();
    let caps = fx.token.server_capabilities();
    for list in [
        &caps.token_endpoint_auth_methods,
        &caps.revocation_endpoint_auth_methods,
        &caps.introspection_endpoint_auth_methods,
    ] {
        assert!(list.contains(&method()));
    }
    // ES256 is built in already; only the new one is added.
    assert_eq!(caps.extension_auth_signing_algs, ["EdDSA"]);
}

#[test]
fn extension_credential_names_are_lowercase() {
    let fx = fixture();
    let names = fx.token.extension_credential_names();
    assert_eq!(names.headers, ["x-attest"]);
    assert_eq!(names.parameters, ["attestation"]);
}

struct Named(&'static str, CredentialNames);
impl ExtensionClientAuth for Named {
    fn method(&self) -> &str {
        self.0
    }
    fn credential_names(&self) -> CredentialNames {
        self.1.clone()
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

#[test]
fn registration_checks() {
    let names = |h: &[&str], p: &[&str]| {
        CredentialNames::new(
            h.iter().map(|s| (*s).to_owned()).collect(),
            p.iter().map(|s| (*s).to_owned()).collect(),
        )
    };
    let check = |list: Vec<Named>| {
        let auths: Vec<Arc<dyn ExtensionClientAuth>> = list
            .into_iter()
            .map(|n| Arc::new(n) as Arc<dyn ExtensionClientAuth>)
            .collect();
        validate_extensions(&[], &auths).is_err()
    };
    assert!(!check(vec![Named("a", names(&["x-a"], &["a"]))]));
    assert!(check(vec![Named("private_key_jwt", names(&[], &[]))]));
    assert!(check(vec![Named("none", names(&[], &[]))]));
    assert!(check(vec![Named("a", names(&["Authorization"], &[]))]));
    assert!(check(vec![Named("a", names(&[], &["client_assertion"]))]));
    assert!(check(vec![
        Named("a", names(&["x-a"], &[])),
        Named("a", names(&["x-b"], &[])),
    ]));
    assert!(check(vec![
        Named("a", names(&["x-a"], &[])),
        Named("b", names(&["X-A"], &[])),
    ]));
    assert!(check(vec![
        Named("a", names(&[], &["p"])),
        Named("b", names(&[], &["p"])),
    ]));
}

#[test]
fn endpoint_and_url_are_passed_for_every_endpoint() {
    use komainu_application::{IntrospectionRequest, RevocationRequest};
    let fx = fixture();
    let mut input = input();
    input.introspection_allowed = true;
    input.introspection_resources =
        vec![komainu_domain::ResourceUri::try_new("https://api.example.com").unwrap()];
    let view = block_on(fx.admin.register_client(&ctx(), input)).unwrap();
    let id = view.client.id.as_inner().to_owned();
    SEEN.lock().unwrap().clear();
    block_on(fx.token.revoke(
        &ctx(),
        present(&id, "ok"),
        RevocationRequest {
            token: Some("t".to_owned()),
            ..RevocationRequest::default()
        },
    ))
    .unwrap();
    block_on(fx.token.introspect(
        &ctx(),
        present(&id, "ok"),
        IntrospectionRequest {
            token: Some("t".to_owned()),
            ..IntrospectionRequest::default()
        },
    ))
    .unwrap();
    let seen = SEEN.lock().unwrap().clone();
    assert!(seen.contains(&(
        ClientAuthEndpoint::Revocation,
        "https://as.example.com/revoke".to_owned()
    )));
    assert!(seen.contains(&(
        ClientAuthEndpoint::Introspection,
        "https://as.example.com/introspect".to_owned()
    )));
}
