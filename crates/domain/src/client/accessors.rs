use std::collections::BTreeSet;

use time::OffsetDateTime;

use super::auth_method::{TlsClientAuthSubject, TokenEndpointAuthMethod};
use super::client::Client;
use super::kinds::{
    AccessTokenFormat, ClientOrigin, ClientStatus, ClientType, GrantType, ResponseMode,
};
use super::registration_metadata::{MetadataDocumentState, RegistrationMetadata};
use super::security_profile::SecurityProfile;
use super::settings::{AccessTokenSettings, AuthorizationSettings, IntrospectionSettings};
use crate::{
    AuthorizationDetailType, ClientKeys, ClientName, JweSettings, OpaqueToken, Origin, RedirectUri,
    ResourceUri, ScopeSet, SigningAlgorithm, TokenHash,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectUriError {
    NotRegistered,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeError {
    NotAllowed,
    NoDefault,
}

impl Client {
    pub fn origin(&self) -> ClientOrigin {
        self.origin
    }

    /// `Some` for dynamically registered clients.
    pub fn registration_metadata(&self) -> Option<&RegistrationMetadata> {
        self.registration_metadata.as_ref()
    }

    /// `Some` for metadata document clients.
    pub fn metadata_document(&self) -> Option<&MetadataDocumentState> {
        self.metadata_document.as_ref()
    }

    pub fn registration_token_hash(&self) -> Option<&TokenHash> {
        self.registration_token_hash.as_ref()
    }

    pub fn first_used_at(&self) -> Option<OffsetDateTime> {
        self.first_used_at
    }

    pub fn deleted_at(&self) -> Option<OffsetDateTime> {
        self.deleted_at
    }

    pub fn is_deleted(&self) -> bool {
        self.status == ClientStatus::Deleted
    }

    pub fn name(&self) -> &ClientName {
        &self.name
    }

    pub fn client_type(&self) -> ClientType {
        self.client_type
    }

    pub fn auth_method(&self) -> TokenEndpointAuthMethod {
        self.auth_method.clone()
    }

    pub fn keys(&self) -> Option<&ClientKeys> {
        self.keys.as_ref()
    }

    pub fn is_active(&self) -> bool {
        self.status == ClientStatus::Active
    }

    pub fn skip_consent(&self) -> bool {
        self.skip_consent
    }

    pub fn supports_grant(&self, grant: &GrantType) -> bool {
        self.grant_types.contains(grant)
    }

    pub fn redirect_uris(&self) -> &[RedirectUri] {
        &self.redirect_uris
    }

    pub fn allowed_origins(&self) -> &[Origin] {
        &self.allowed_origins
    }

    /// Origins that may frame the login and consent screens. Empty: no framing.
    pub fn frame_ancestors(&self) -> &[Origin] {
        &self.frame_ancestors
    }

    /// How access tokens are issued to the client.
    pub fn access_token(&self) -> &AccessTokenSettings {
        &self.access_token
    }

    /// What the client may introspect, and how the response is protected.
    pub fn introspection(&self) -> &IntrospectionSettings {
        &self.introspection
    }

    /// How the client sends authorization requests and gets the responses.
    pub fn authorization(&self) -> &AuthorizationSettings {
        &self.authorization
    }

    pub fn access_token_format(&self) -> AccessTokenFormat {
        self.access_token.format
    }

    pub fn access_token_audiences(&self) -> &[ResourceUri] {
        &self.access_token.audiences
    }

    /// RFC 9396 `type`s the client may request.
    pub fn authorization_details_types(&self) -> &[AuthorizationDetailType] {
        &self.authorization_details_types
    }

    pub fn access_token_signing_alg(&self) -> SigningAlgorithm {
        self.access_token.signing_alg
    }

    pub fn introspection_allowed(&self) -> bool {
        self.introspection.allowed
    }

    pub fn introspection_signed_response_alg(&self) -> SigningAlgorithm {
        self.introspection.signed_response_alg
    }

    /// The `alg` and `enc` that encrypt JWT introspection responses, if any.
    pub fn introspection_encryption(&self) -> Option<JweSettings> {
        self.introspection.encryption
    }

    pub fn dpop_bound_access_tokens(&self) -> bool {
        self.access_token.dpop_bound
    }

    /// RFC 8705 §3: every access token issued to the client is bound to its certificate.
    pub fn tls_client_certificate_bound_access_tokens(&self) -> bool {
        self.access_token.tls_client_certificate_bound
    }

    pub fn require_pushed_authorization_requests(&self) -> bool {
        self.authorization.require_pushed_requests
    }

    pub fn require_signed_request_object(&self) -> bool {
        self.authorization.require_signed_request_object
    }

    pub fn response_modes(&self) -> Option<&[ResponseMode]> {
        self.authorization.response_modes.as_deref()
    }

    pub fn authorization_signed_response_alg(&self) -> SigningAlgorithm {
        self.authorization.signed_response_alg
    }

    /// True when `response_modes` is `None`, or has a mode with the same `is_jwt()` as `mode`
    /// (`jwt` and `query.jwt` are interchangeable).
    pub fn allows_response_mode(&self, mode: ResponseMode) -> bool {
        self.authorization
            .response_modes
            .as_ref()
            .is_none_or(|modes| modes.iter().any(|m| m.is_jwt() == mode.is_jwt()))
    }

    /// True when `response_modes` is `Some` and has no `Query`: every response is signed.
    pub fn requires_signed_response(&self) -> bool {
        self.authorization
            .response_modes
            .as_ref()
            .is_some_and(|modes| !modes.contains(&ResponseMode::Query))
    }

    /// True when `response_modes` is `Some` and has `QueryJwt` or `Jwt`.
    pub fn declares_signed_response(&self) -> bool {
        self.authorization
            .response_modes
            .as_ref()
            .is_some_and(|modes| modes.iter().any(ResponseMode::is_jwt))
    }

    pub fn tls_client_auth_subject(&self) -> Option<&TlsClientAuthSubject> {
        self.tls_client_auth_subject.as_ref()
    }

    pub fn security_profile(&self) -> Option<SecurityProfile> {
        self.security_profile
    }

    pub fn introspection_resources(&self) -> &[ResourceUri] {
        &self.introspection.resources
    }

    /// Whether `origin` may call the token endpoints from a browser: the client must be
    /// active, public and have registered the origin.
    pub fn allows_origin(&self, origin: &Origin) -> bool {
        self.is_active()
            && self.client_type == ClientType::Public
            && self.allowed_origins.contains(origin)
    }

    pub fn grant_types(&self) -> &BTreeSet<GrantType> {
        &self.grant_types
    }

    pub fn allowed_scopes(&self) -> &ScopeSet {
        &self.allowed_scopes
    }

    pub fn default_scopes(&self) -> &ScopeSet {
        &self.default_scopes
    }

    pub fn created_at(&self) -> OffsetDateTime {
        self.created_at
    }

    pub fn updated_at(&self) -> OffsetDateTime {
        self.updated_at
    }

    /// Constant-time. Always false for public clients.
    pub fn verify_secret(&self, presented: &OpaqueToken) -> bool {
        match (self.client_type, &self.secret_hash) {
            (ClientType::Confidential, Some(hash)) => hash.ct_eq(&presented.hash()),
            _ => false,
        }
    }

    /// §3.1.2.3: some registered URI must accept the requested one (exact match, except that
    /// loopback URIs ignore the port, RFC 8252 §7.3); returns the *requested* URI, port included.
    /// When omitted, succeeds only if exactly one URI is registered, and returns it unchanged.
    pub fn resolve_redirect_uri(
        &self,
        requested: Option<&RedirectUri>,
    ) -> Result<RedirectUri, RedirectUriError> {
        match requested {
            Some(uri) => self
                .redirect_uris
                .iter()
                .any(|registered| registered.accepts(uri))
                .then(|| uri.clone())
                .ok_or(RedirectUriError::NotRegistered),
            None => match self.redirect_uris.as_slice() {
                [only] => Ok(only.clone()),
                _ => Err(RedirectUriError::Missing),
            },
        }
    }

    /// §3.3: None -> default_scopes (error if empty); Some -> must be a subset of allowed_scopes.
    pub fn resolve_scope(&self, requested: Option<&ScopeSet>) -> Result<ScopeSet, ScopeError> {
        match requested {
            None if self.default_scopes.is_empty() => Err(ScopeError::NoDefault),
            None => Ok(self.default_scopes.clone()),
            Some(scope) if scope.is_subset(&self.allowed_scopes) => Ok(scope.clone()),
            Some(_) => Err(ScopeError::NotAllowed),
        }
    }
}
