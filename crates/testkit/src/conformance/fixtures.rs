//! Fixed values written by the cases.

use komainu_domain::AuthorizationDetails;
use std::collections::BTreeMap;
use std::collections::BTreeSet;

use komainu_domain::*;
use time::OffsetDateTime;

pub(super) fn t(secs: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000 + secs).unwrap()
}

pub(super) fn hash(n: u8) -> TokenHash {
    TokenHash::from_bytes([n; 32])
}

pub(super) fn cid(s: &str) -> ClientId {
    ClientId::try_new(s.to_owned()).unwrap()
}

pub(super) fn subject(s: &str) -> Subject {
    Subject::try_new(s.to_owned()).unwrap()
}

pub(super) fn scope(s: &str) -> ScopeSet {
    ScopeSet::parse(s).unwrap()
}

pub(super) fn code_verifier() -> CodeVerifier {
    CodeVerifier::try_new(Secret::new("a".repeat(43))).unwrap()
}

/// The S256 challenge of [`code_verifier`].
pub(super) fn pkce() -> PkceChallenge {
    PkceChallenge::new(
        CodeChallenge::try_new("ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA".to_owned()).unwrap(),
        CodeChallengeMethod::S256,
    )
}

pub(super) fn uri(s: &str) -> RedirectUri {
    RedirectUri::try_new(s.to_owned()).unwrap()
}

pub(super) fn client_record(id: &str) -> ClientRecord {
    ClientRecord {
        id: cid(id),
        name: ClientName::try_new(format!("Client {id}")).unwrap(),
        client_type: ClientType::Confidential,
        auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
        secret_hash: Some(hash(9)),
        redirect_uris: vec![uri("https://b.example/cb"), uri("https://a.example/cb")],
        grant_types: BTreeSet::from([GrantType::AuthorizationCode, GrantType::RefreshToken]),
        allowed_scopes: scope("read write"),
        default_scopes: scope("read"),
        skip_consent: true,
        keys: None,
        allowed_origins: Vec::new(),
        frame_ancestors: Vec::new(),
        authorization_details_types: Vec::new(),
        tls_client_auth_subject: None,
        security_profile: None,
        status: ClientStatus::Active,
        origin: ClientOrigin::Admin,
        registration_metadata: None,
        registration_token_hash: None,
        metadata_document: None,
        first_used_at: None,
        deleted_at: None,
        created_at: t(0),
        updated_at: t(1),
        access_token: AccessTokenSettings {
            tls_client_certificate_bound: false,
            dpop_bound: false,
            format: AccessTokenFormat::Opaque,
            audiences: Vec::new(),
            signing_alg: SigningAlgorithm::Rs256,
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

/// A dynamically registered client with language-tagged metadata and registration token
/// hash `hash(token)`.
pub(super) fn dynamic_client_record(id: &str, token: u8, created: i64) -> ClientRecord {
    let tag = |v: &str| LanguageTag::try_new(v.to_owned()).unwrap();
    let url = |v: &str| HttpsUrl::try_new(v.to_owned()).unwrap();
    let mut record = client_record(id);
    record.origin = ClientOrigin::Dynamic;
    record.registration_token_hash = Some(hash(token));
    record.registration_metadata = Some(RegistrationMetadata {
        client_name: Localized {
            default: None,
            tagged: BTreeMap::from([(tag("ja"), "アプリ".to_owned())]),
        },
        client_uri: Localized {
            default: Some(url("https://app.example/")),
            tagged: BTreeMap::from([(tag("en-us"), url("https://app.example/en"))]),
        },
        contacts: vec!["ops@app.example".to_owned()],
        software_id: Some("sw".to_owned()),
        ..Default::default()
    });
    record.created_at = t(created);
    record.updated_at = t(created);
    record
}

/// A client resolved from a metadata document: public, no secret, created at `created`.
pub(super) fn metadata_document_client_record(id: &str, created: i64) -> ClientRecord {
    let mut record = client_record(id);
    record.client_type = ClientType::Public;
    record.auth_method = TokenEndpointAuthMethod::None;
    record.secret_hash = None;
    record.skip_consent = false;
    record.origin = ClientOrigin::MetadataDocument;
    record.created_at = t(created);
    record.updated_at = t(created);
    record.metadata_document = Some(MetadataDocumentState {
        metadata: RegistrationMetadata {
            client_uri: Localized {
                default: Some(HttpsUrl::try_new("https://app.example/".to_owned()).unwrap()),
                tagged: BTreeMap::new(),
            },
            contacts: vec!["ops@app.example".to_owned()],
            ..Default::default()
        },
        fetched_at: t(created),
        expires_at: t(created + 3600),
    });
    record.registration_metadata = None;
    record
}

pub(super) fn user_record(n: u128, name: &str) -> UserRecord {
    UserRecord {
        id: UserId::new(uuid::Uuid::from_u128(n)),
        username: Username::try_new(name.to_owned()).unwrap(),
        password_hash: PasswordHash::try_new("$argon2id$v=19$dummy".to_owned()).unwrap(),
        status: UserStatus::Active,
        created_at: t(0),
        updated_at: t(0),
    }
}

pub(super) fn gid(n: u128) -> GrantId {
    GrantId::new(uuid::Uuid::from_u128(n))
}

pub(super) fn grant_record(n: u128, client: &str) -> GrantRecord {
    GrantRecord {
        authentication: None,
        id: gid(n),
        client_id: cid(client),
        subject: Some(subject("alice")),
        scope: scope("read"),
        resources: Vec::new(),
        authorization_details: AuthorizationDetails::none(),
        issuer_state: None,
        origin: GrantOrigin::AuthorizationCode { code_hash: hash(1) },
        status: GrantStatus::Active,
        created_at: t(0),
    }
}

pub(super) fn auth_context() -> AuthenticationContext {
    AuthenticationContext::try_new(
        t(-30),
        Some(Acr::try_new("urn:example:acr:2".to_owned()).unwrap()),
        ["pwd", "otp"]
            .map(|v| Amr::try_new(v.to_owned()).unwrap())
            .to_vec(),
    )
    .unwrap()
}

pub(super) fn jwks_document() -> JwksDocument {
    JwksDocument::try_new(r#"{"keys":[]}"#.to_owned()).unwrap()
}

pub(super) fn issuer_id(s: &str) -> IssuerId {
    IssuerId::try_new(s.to_owned()).unwrap()
}

pub(super) fn external_subject(s: &str) -> ExternalSubject {
    ExternalSubject::try_new(s.to_owned()).unwrap()
}

pub(super) fn issuer_record(id: &str, clients: &[&str]) -> TrustedIssuerRecord {
    TrustedIssuerRecord {
        id: issuer_id(id),
        jwks: jwks_document(),
        allowed_clients: clients.iter().map(|c| cid(c)).collect(),
        software_statements_allowed: false,
        status: IssuerStatus::Active,
        created_at: t(0),
        updated_at: t(1),
    }
}

pub(super) fn resource_uri(s: &str) -> ResourceUri {
    ResourceUri::try_new(s.to_owned()).unwrap()
}

pub(super) fn resource_server_record(uri: &str) -> ResourceServerRecord {
    ResourceServerRecord {
        uri: resource_uri(uri),
        keys: ClientKeys::Jwks(jwks_document()),
        encryption: JweSettings {
            alg: JweAlgorithm::EcdhEs,
            enc: JweEncryption::A128Gcm,
        },
        created_at: t(0),
        updated_at: t(1),
    }
}

pub(super) fn mapping(issuer: &str, sub: &str, user: u128, at: i64) -> SubjectMapping {
    SubjectMapping {
        issuer_id: issuer_id(issuer),
        subject: external_subject(sub),
        user_id: UserId::new(uuid::Uuid::from_u128(user)),
        updated_at: t(at),
    }
}

pub(super) fn signing_key(
    kid: &str,
    activates: i64,
    retires: i64,
    deletes: i64,
) -> ServerSigningKey {
    signing_key_with(SigningAlgorithm::Es256, kid, activates, retires, deletes)
}

pub(super) fn signing_key_with(
    algorithm: SigningAlgorithm,
    kid: &str,
    activates: i64,
    retires: i64,
    deletes: i64,
) -> ServerSigningKey {
    ServerSigningKey::from_record(ServerSigningKeyRecord {
        kid: SigningKeyId::try_new(kid.to_owned()).unwrap(),
        algorithm,
        sealed_private_key: SealedPrivateKey::new(vec![1, 2, 3, 4]).unwrap(),
        public_jwk: PublicJwk::try_new(format!(r#"{{"kid":"{kid}"}}"#)).unwrap(),
        created_at: t(0),
        activates_at: t(activates),
        retires_at: t(retires),
        deletes_at: t(deletes),
    })
}

pub(super) fn signing_key_id(s: &str) -> SigningKeyId {
    SigningKeyId::try_new(s.to_owned()).unwrap()
}

pub(super) fn credential_certificate(not_before: i64, not_after: i64) -> CredentialCertificate {
    CredentialCertificate {
        chain: vec![vec![1, 2, 3], vec![4, 5]],
        not_before: t(not_before),
        not_after: t(not_after),
    }
}

/// A 43-character kid (the `credential_signing_keys` table requires it) that sorts like `s`.
pub(super) fn credential_kid(s: &str) -> SigningKeyId {
    signing_key_id(&format!("{s:A<43}"))
}

pub(super) fn credential_key(
    kid: &str,
    created: i64,
    certificate: Option<CredentialCertificate>,
) -> CredentialSigningKey {
    credential_key_for(kid, CredentialKeyUsage::Mdoc, created, certificate)
}

pub(super) fn credential_key_for(
    kid: &str,
    usage: CredentialKeyUsage,
    created: i64,
    certificate: Option<CredentialCertificate>,
) -> CredentialSigningKey {
    CredentialSigningKey::from_record(CredentialSigningKeyRecord {
        kid: credential_kid(kid),
        usage,
        algorithm: SigningAlgorithm::Es256,
        sealed_private_key: SealedPrivateKey::new(vec![1, 2, 3, 4]).unwrap(),
        public_jwk: PublicJwk::try_new(format!(r#"{{"kid":"{kid}"}}"#)).unwrap(),
        certificate,
        created_at: t(created),
    })
}
