use super::*;
use std::collections::BTreeSet;

use ddd_toolkit::AggregateRoot;
use time::OffsetDateTime;

use crate::error::DomainError;
use crate::{
    AuthorizationDetailType, ClientId, ClientKeys, ClientName, IssuerId, JweSettings, OpaqueToken,
    Origin, RedirectUri, ResourceUri, ScopeSet, SigningAlgorithm, TokenHash,
};

mod accessors;
mod auth_method;
mod client;
mod input;
mod invariants;
mod kinds;
mod registration_metadata;
mod security_profile;
mod settings;
mod update;

fn now() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH
}

fn uri(s: &str) -> RedirectUri {
    RedirectUri::try_new(s.to_owned()).unwrap()
}

fn scopes(s: &str) -> ScopeSet {
    if s.is_empty() {
        ScopeSet::empty()
    } else {
        ScopeSet::parse(s).unwrap()
    }
}

fn secret(s: &str) -> OpaqueToken {
    OpaqueToken::try_new(crate::Secret::new(s.to_owned())).unwrap()
}

fn new_client(client_type: ClientType) -> NewClient {
    let confidential = client_type == ClientType::Confidential;
    NewClient {
        id: ClientId::try_new("c1".to_owned()).unwrap(),
        name: ClientName::try_new("App".to_owned()).unwrap(),
        client_type,
        auth_method: if confidential {
            TokenEndpointAuthMethod::ClientSecretBasic
        } else {
            TokenEndpointAuthMethod::None
        },
        redirect_uris: vec![uri("https://a.example/cb")],
        grant_types: [GrantType::AuthorizationCode, GrantType::RefreshToken].into(),
        allowed_scopes: scopes("read write"),
        default_scopes: scopes("read"),
        skip_consent: false,
        keys: None,
        allowed_origins: Vec::new(),
        frame_ancestors: Vec::new(),
        authorization_details_types: Vec::new(),
        security_profile: None,
        tls_client_auth_subject: None,
        access_token: AccessTokenSettings {
            format: AccessTokenFormat::Opaque,
            audiences: Vec::new(),
            signing_alg: SigningAlgorithm::Rs256,
            dpop_bound: false,
            tls_client_certificate_bound: false,
        },
        introspection: IntrospectionSettings {
            allowed: false,
            signed_response_alg: SigningAlgorithm::Rs256,
            encryption: None,
            resources: Vec::new(),
        },
        authorization: AuthorizationSettings {
            require_pushed_requests: false,
            require_signed_request_object: false,
            response_modes: None,
            signed_response_alg: SigningAlgorithm::Es256,
        },
    }
}

fn confidential() -> Client {
    Client::register(
        new_client(ClientType::Confidential),
        Some(secret("s3cret").hash()),
        now(),
    )
    .unwrap()
}

fn loopback_client() -> Client {
    let mut new = new_client(ClientType::Public);
    new.redirect_uris = vec![uri("http://127.0.0.1/cb")];
    Client::register(new, None, now()).unwrap()
}

/// A confidential client with an `http` loopback URI, as stored before RFC 9700 §2.6 was
/// enforced. `from_record` does not check invariants, so it still loads.
fn legacy_loopback_confidential() -> Client {
    let mut record = confidential().to_record();
    record.redirect_uris = vec![uri("http://127.0.0.1/cb")];
    Client::from_record(record)
}

fn ext_method() -> TokenEndpointAuthMethod {
    TokenEndpointAuthMethod::Extension(ExtensionName::new("attest_jwt").unwrap())
}

fn ext_new() -> NewClient {
    let mut new = new_client(ClientType::Confidential);
    new.auth_method = ext_method();
    new
}

fn jwks() -> ClientKeys {
    ClientKeys::Jwks(crate::JwksDocument::try_new("{\"keys\":[]}".to_owned()).unwrap())
}

fn jwt_client_input() -> NewClient {
    let mut new = new_client(ClientType::Confidential);
    new.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
    new.grant_types = [GrantType::JwtBearer].into();
    new.redirect_uris = Vec::new();
    new.keys = Some(jwks());
    new
}

fn origin(s: &str) -> Origin {
    Origin::try_new(s).unwrap()
}

fn public_with_origins(origins: &[&str]) -> Result<Client, DomainError> {
    let mut new = new_client(ClientType::Public);
    new.allowed_origins = origins.iter().map(|o| origin(o)).collect();
    Client::register(new, None, now())
}

fn admin_with_frame_ancestors(origins: &[&str]) -> Result<Client, DomainError> {
    let mut new = new_client(ClientType::Public);
    new.frame_ancestors = origins.iter().map(|o| origin(o)).collect();
    Client::register(new, None, now())
}

fn resource(s: &str) -> ResourceUri {
    ResourceUri::try_new(s).unwrap()
}

fn audiences(n: usize) -> Vec<ResourceUri> {
    (0..n)
        .map(|i| resource(&format!("https://api{i}.example")))
        .collect()
}

fn jwt_input(audiences: Vec<ResourceUri>) -> NewClient {
    let mut new = new_client(ClientType::Public);
    new.access_token.format = AccessTokenFormat::Jwt;
    new.access_token.audiences = audiences;
    new
}

fn introspection_input(allowed: bool, resources: Vec<ResourceUri>) -> NewClient {
    let mut new = new_client(ClientType::Confidential);
    new.introspection.allowed = allowed;
    new.introspection.resources = resources;
    new
}

fn register_confidential(new: NewClient) -> Result<Client, DomainError> {
    Client::register(new, Some(secret("s3cret").hash()), now())
}

fn dynamic_registration(name_ja: &str) -> DynamicRegistration {
    let mut metadata = RegistrationMetadata::default();
    metadata.client_name.tagged.insert(
        LanguageTag::try_new("ja-JP".to_owned()).unwrap(),
        name_ja.to_owned(),
    );
    metadata.client_uri.default =
        Some(HttpsUrl::try_new("https://app.example/".to_owned()).unwrap());
    metadata.software_statement_issuer =
        Some(IssuerId::try_new("https://idp.example".to_owned()).unwrap());
    DynamicRegistration {
        metadata,
        registration_token_hash: TokenHash::from_bytes([9; 32]),
    }
}

fn md_id() -> ClientId {
    ClientId::try_new("https://app.example/c".to_owned()).unwrap()
}

fn md_new() -> NewClient {
    let mut new = new_client(ClientType::Public);
    new.id = md_id();
    new
}

fn md_state(at: i64) -> MetadataDocumentState {
    MetadataDocumentState {
        metadata: RegistrationMetadata::default(),
        fetched_at: now() + time::Duration::seconds(at),
        expires_at: now() + time::Duration::seconds(at + 3600),
    }
}

fn md_client() -> Client {
    Client::register_from_metadata_document(md_new(), md_state(0), now()).unwrap()
}

// ---- FAPI mode (security_profile) ----

fn fapi2_input() -> NewClient {
    let mut new = new_client(ClientType::Confidential);
    new.auth_method = TokenEndpointAuthMethod::PrivateKeyJwt;
    new.keys = Some(jwks());
    new.access_token.dpop_bound = true;
    new.authorization.require_pushed_requests = true;
    new.access_token.signing_alg = SigningAlgorithm::Es256;
    new.introspection.signed_response_alg = SigningAlgorithm::Es256;
    new.security_profile = Some(SecurityProfile::Fapi2);
    new
}

fn fapi2_client() -> Client {
    Client::register(fapi2_input(), None, now()).unwrap()
}

fn with_modes(modes: Option<Vec<ResponseMode>>) -> Result<Client, DomainError> {
    let mut new = new_client(ClientType::Confidential);
    new.authorization.response_modes = modes;
    Client::register(new, Some(secret("s3cret").hash()), now())
}

// ---- mutual TLS (RFC 8705) ----

fn mtls_input(method: TokenEndpointAuthMethod) -> NewClient {
    let mut new = jwt_client_input();
    new.auth_method = method;
    new.tls_client_auth_subject = None;
    new
}

fn dn() -> TlsClientAuthSubject {
    TlsClientAuthSubject::new("tls_client_auth_subject_dn", "CN=app,O=Example").unwrap()
}
