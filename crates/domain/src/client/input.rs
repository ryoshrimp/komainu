use std::collections::BTreeSet;

use time::OffsetDateTime;

use super::auth_method::{TlsClientAuthSubject, TokenEndpointAuthMethod};
#[cfg(doc)]
use super::client::Client;
use super::kinds::{ClientOrigin, ClientStatus, ClientType, GrantType};
use super::registration_metadata::{MetadataDocumentState, RegistrationMetadata};
use super::security_profile::SecurityProfile;
use super::settings::{AccessTokenSettings, AuthorizationSettings, IntrospectionSettings};
use crate::{
    AuthorizationDetailType, ClientId, ClientKeys, ClientName, Origin, RedirectUri, ScopeSet,
    TokenHash,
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
    pub access_token: AccessTokenSettings,
    pub introspection: IntrospectionSettings,
    pub authorization: AuthorizationSettings,
    /// RFC 9396 `type`s the client may request; unique, at most 20.
    pub authorization_details_types: Vec<AuthorizationDetailType>,
    /// FAPI mode. `Some` makes `check_invariants` enforce the profile's values.
    pub security_profile: Option<SecurityProfile>,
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
    pub access_token: AccessTokenSettings,
    pub introspection: IntrospectionSettings,
    pub authorization: AuthorizationSettings,
    /// RFC 9396 `type`s the client may request; unique, at most 20.
    pub authorization_details_types: Vec<AuthorizationDetailType>,
    /// FAPI mode; `None`: no profile.
    pub security_profile: Option<SecurityProfile>,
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
