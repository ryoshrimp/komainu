use std::collections::BTreeSet;

use time::OffsetDateTime;

use super::auth_method::{TlsClientAuthSubject, TokenEndpointAuthMethod};
#[cfg(doc)]
use super::client::Client;
use super::kinds::{
    AccessTokenFormat, ClientOrigin, ClientStatus, ClientType, GrantType, ResponseMode,
};
use super::registration_metadata::{MetadataDocumentState, RegistrationMetadata};
use super::security_profile::SecurityProfile;
use crate::{
    AuthorizationDetailType, ClientId, ClientKeys, ClientName, JweSettings, Origin, RedirectUri,
    ResourceUri, ScopeSet, SigningAlgorithm, TokenHash,
};

/// Input of [`Client::register`].
#[derive(Debug, Clone)]
pub struct NewClient {
    pub id: ClientId,
    pub name: ClientName,
    pub client_type: ClientType,
    pub auth_method: TokenEndpointAuthMethod,
    pub redirect_uris: Vec<RedirectUri>,
    pub grant_types: BTreeSet<GrantType>,
    pub allowed_scopes: ScopeSet,
    pub default_scopes: ScopeSet,
    pub skip_consent: bool,
    pub keys: Option<ClientKeys>,
    pub allowed_origins: Vec<Origin>,
    /// Origins that may frame the login and consent screens (RFC 9700 §4.16).
    pub frame_ancestors: Vec<Origin>,
    pub access_token_format: AccessTokenFormat,
    pub access_token_audiences: Vec<ResourceUri>,
    /// RFC 9396 `type`s the client may request; unique, at most 20.
    pub authorization_details_types: Vec<AuthorizationDetailType>,
    pub access_token_signing_alg: SigningAlgorithm,
    pub introspection_allowed: bool,
    pub introspection_signed_response_alg: SigningAlgorithm,
    /// Encrypts JWT introspection responses to the client's `keys` (RFC 9701 §5). `Some` needs `keys`.
    pub introspection_encryption: Option<JweSettings>,
    pub introspection_resources: Vec<ResourceUri>,
    /// RFC 9449 `dpop_bound_access_tokens`.
    pub dpop_bound_access_tokens: bool,
    /// RFC 8705 `tls_client_certificate_bound_access_tokens`.
    pub tls_client_certificate_bound_access_tokens: bool,
    /// Requests to `/authorize` must use a `request_uri` from `/par` (RFC 9126 §6).
    pub require_pushed_authorization_requests: bool,
    /// FAPI mode. `Some` makes `check_invariants` enforce the profile's values.
    pub security_profile: Option<SecurityProfile>,
    /// The client must push a signed request object (RFC 9101 §10.5). Needs `keys`.
    pub require_signed_request_object: bool,
    /// FAPI 2.0 Message Signing §5.3.3 `response_modes`. `None`: any mode the server supports.
    /// `Some` is non-empty and has no duplicates.
    pub response_modes: Option<Vec<ResponseMode>>,
    /// JARM §3 `authorization_signed_response_alg`.
    pub authorization_signed_response_alg: SigningAlgorithm,
    /// How a `tls_client_auth` client is identified (RFC 8705 §2.1.2); `None` for other methods.
    pub tls_client_auth_subject: Option<TlsClientAuthSubject>,
}

/// Persistence form of [`Client`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRecord {
    pub id: ClientId,
    pub name: ClientName,
    pub client_type: ClientType,
    pub auth_method: TokenEndpointAuthMethod,
    pub secret_hash: Option<TokenHash>,
    pub redirect_uris: Vec<RedirectUri>,
    pub grant_types: BTreeSet<GrantType>,
    pub allowed_scopes: ScopeSet,
    pub default_scopes: ScopeSet,
    pub skip_consent: bool,
    pub keys: Option<ClientKeys>,
    pub allowed_origins: Vec<Origin>,
    pub frame_ancestors: Vec<Origin>,
    pub access_token_format: AccessTokenFormat,
    pub access_token_audiences: Vec<ResourceUri>,
    /// RFC 9396 `type`s the client may request; unique, at most 20.
    pub authorization_details_types: Vec<AuthorizationDetailType>,
    pub access_token_signing_alg: SigningAlgorithm,
    pub introspection_allowed: bool,
    pub introspection_signed_response_alg: SigningAlgorithm,
    /// Encrypts JWT introspection responses to the client's `keys` (RFC 9701 §5). `Some` needs `keys`.
    pub introspection_encryption: Option<JweSettings>,
    pub introspection_resources: Vec<ResourceUri>,
    /// RFC 9449 §5.2: every access token issued to the client is DPoP-bound.
    pub dpop_bound_access_tokens: bool,
    /// RFC 8705 §3: every access token issued to the client is bound to its certificate.
    pub tls_client_certificate_bound_access_tokens: bool,
    /// Requests to `/authorize` must use a `request_uri` from `/par` (RFC 9126 §6).
    pub require_pushed_authorization_requests: bool,
    /// FAPI mode; `None`: no profile.
    pub security_profile: Option<SecurityProfile>,
    /// The client must push a signed request object (RFC 9101 §10.5). Needs `keys`.
    pub require_signed_request_object: bool,
    /// FAPI 2.0 Message Signing §5.3.3 `response_modes`. `None`: any mode the server supports.
    pub response_modes: Option<Vec<ResponseMode>>,
    /// JARM §3 `authorization_signed_response_alg`.
    pub authorization_signed_response_alg: SigningAlgorithm,
    /// How a `tls_client_auth` client is identified (RFC 8705 §2.1.2); `None` for other methods.
    pub tls_client_auth_subject: Option<TlsClientAuthSubject>,
    pub status: ClientStatus,
    pub origin: ClientOrigin,
    /// `Some` exactly when `origin` is `Dynamic` (enforced by storage, not by `from_record`).
    /// A metadata document client keeps its display metadata in `metadata_document` instead.
    pub registration_metadata: Option<RegistrationMetadata>,
    /// `Some` exactly when `origin` is `Dynamic`.
    pub registration_token_hash: Option<TokenHash>,
    /// `Some` exactly when `origin` is `MetadataDocument` (enforced by storage, not by
    /// `from_record`).
    pub metadata_document: Option<MetadataDocumentState>,
    pub first_used_at: Option<OffsetDateTime>,
    /// `Some` exactly when `status` is `Deleted`.
    pub deleted_at: Option<OffsetDateTime>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}
