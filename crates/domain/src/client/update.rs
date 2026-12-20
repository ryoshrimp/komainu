use std::collections::BTreeSet;

use ddd_toolkit::AggregateRoot;
use time::OffsetDateTime;

use super::auth_method::{TlsClientAuthSubject, TokenEndpointAuthMethod};
use super::client::{Client, dedup_types};
use super::event::ClientEvent;
use super::kinds::{AccessTokenFormat, GrantType, ResponseMode};
use super::security_profile::SecurityProfile;
use crate::error::DomainError;
use crate::{
    AuthorizationDetailType, ClientKeys, ClientName, JweSettings, Origin, RedirectUri, ResourceUri,
    ScopeSet, SigningAlgorithm,
};

/// Input of [`Client::update`]. `None` means "leave unchanged".
#[derive(Debug, Clone, Default)]
pub struct ClientUpdate {
    pub name: Option<ClientName>,
    pub redirect_uris: Option<Vec<RedirectUri>>,
    pub grant_types: Option<BTreeSet<GrantType>>,
    pub allowed_scopes: Option<ScopeSet>,
    pub default_scopes: Option<ScopeSet>,
    pub skip_consent: Option<bool>,
    pub auth_method: Option<TokenEndpointAuthMethod>,
    /// `Some` replaces the keys.
    pub keys: Option<ClientKeys>,
    /// `Some` replaces the allowed origins.
    pub allowed_origins: Option<Vec<Origin>>,
    /// `Some` replaces the origins that may frame the screens.
    pub frame_ancestors: Option<Vec<Origin>>,
    /// `Some` replaces the access token format.
    pub access_token_format: Option<AccessTokenFormat>,
    /// `Some` replaces the access token audiences.
    pub access_token_audiences: Option<Vec<ResourceUri>>,
    /// `Some` replaces the allowed authorization details types.
    pub authorization_details_types: Option<Vec<AuthorizationDetailType>>,
    /// `Some` replaces the access token signing algorithm.
    pub access_token_signing_alg: Option<SigningAlgorithm>,
    /// `Some` replaces the introspection permission.
    pub introspection_allowed: Option<bool>,
    /// `Some` replaces the introspection response signing algorithm.
    pub introspection_signed_response_alg: Option<SigningAlgorithm>,
    /// `Some(Some(..))` replaces the introspection response encryption, `Some(None)` removes it.
    /// Removing it also removes the `keys` of a client whose authentication method has none of
    /// its own (a secret-authenticated client); `private_key_jwt`, mutual TLS and extension clients keep them.
    pub introspection_encryption: Option<Option<JweSettings>>,
    /// `Some` replaces the resources an introspection client may introspect tokens for.
    pub introspection_resources: Option<Vec<ResourceUri>>,
    /// `Some` replaces `dpop_bound_access_tokens`.
    pub dpop_bound_access_tokens: Option<bool>,
    /// `Some` replaces `tls_client_certificate_bound_access_tokens`.
    pub tls_client_certificate_bound_access_tokens: Option<bool>,
    /// `Some` replaces whether PAR is required.
    pub require_pushed_authorization_requests: Option<bool>,
    /// `Some(Some(..))` sets the security profile, `Some(None)` removes it. Setting `fapi2`
    /// fills the omitted FAPI values; the sender constraint is filled by
    /// [`SecurityProfile::fapi2_sender_constraint`] only while the client has neither
    /// `dpop_bound_access_tokens` nor `tls_client_certificate_bound_access_tokens`.
    pub security_profile: Option<Option<SecurityProfile>>,
    /// `Some` replaces whether a signed request object is required.
    pub require_signed_request_object: Option<bool>,
    /// `Some(Some(..))` replaces the response modes, `Some(None)` removes the list (any mode).
    pub response_modes: Option<Option<Vec<ResponseMode>>>,
    /// `Some` replaces the authorization response signing algorithm.
    pub authorization_signed_response_alg: Option<SigningAlgorithm>,
    /// `Some` replaces the `tls_client_auth` subject. `None` keeps it while the method is
    /// `tls_client_auth` and removes it otherwise.
    pub tls_client_auth_subject: Option<TlsClientAuthSubject>,
}

impl Client {
    pub fn update(&mut self, update: ClientUpdate, now: OffsetDateTime) -> Result<(), DomainError> {
        self.ensure_not_deleted()?;
        self.ensure_metadata_document_immutable()?;
        if let Some(method) = &update.auth_method {
            use TokenEndpointAuthMethod::{ClientSecretBasic, ClientSecretPost, Extension};
            if matches!(method, Extension(_)) != matches!(self.auth_method, Extension(_)) {
                return Err(DomainError::invalid(
                    "auth_method",
                    "cannot switch between an extension method and a built-in one",
                ));
            }
            let secret_pair = matches!(method, ClientSecretBasic | ClientSecretPost)
                && matches!(self.auth_method, ClientSecretBasic | ClientSecretPost);
            let involves_jwt = *method == TokenEndpointAuthMethod::PrivateKeyJwt
                || self.auth_method == TokenEndpointAuthMethod::PrivateKeyJwt;
            let is_mtls = |m: &TokenEndpointAuthMethod| {
                matches!(
                    m,
                    TokenEndpointAuthMethod::TlsClientAuth
                        | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
                )
            };
            if *method != self.auth_method
                && involves_jwt
                && !secret_pair
                && !is_mtls(method)
                && !is_mtls(&self.auth_method)
            {
                return Err(DomainError::invalid(
                    "auth_method",
                    "cannot switch between secret and private_key_jwt",
                ));
            }
            let is_secret =
                |m: &TokenEndpointAuthMethod| matches!(m, ClientSecretBasic | ClientSecretPost);
            if (is_secret(method) && is_mtls(&self.auth_method))
                || (is_mtls(method) && is_secret(&self.auth_method))
            {
                return Err(DomainError::invalid(
                    "auth_method",
                    "cannot switch between secret and mutual TLS methods",
                ));
            }
        }
        let encryption = update
            .introspection_encryption
            .unwrap_or(self.introspection_encryption);
        if update.keys.is_some()
            && encryption.is_none()
            && !matches!(
                self.auth_method,
                TokenEndpointAuthMethod::PrivateKeyJwt
                    | TokenEndpointAuthMethod::TlsClientAuth
                    | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
                    | TokenEndpointAuthMethod::Extension(_)
            )
        {
            return Err(DomainError::invalid(
                "keys",
                "only private_key_jwt, mutual TLS, extension and introspection-encrypting clients have keys",
            ));
        }
        if encryption.is_some() && update.keys.is_none() && self.keys.is_none() {
            return Err(DomainError::invalid(
                "keys",
                "introspection encryption requires keys",
            ));
        }
        // Keys that were kept only for the introspection encryption go away with it.
        let auth_method_has_keys = matches!(
            update.auth_method.as_ref().unwrap_or(&self.auth_method),
            TokenEndpointAuthMethod::PrivateKeyJwt
                | TokenEndpointAuthMethod::TlsClientAuth
                | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
                | TokenEndpointAuthMethod::Extension(_)
        );
        let keys_after_update = match update.keys {
            Some(keys) => Some(keys),
            None if encryption.is_none() && !auth_method_has_keys => None,
            None => self.keys.clone(),
        };
        let tls_client_auth_subject = match update.tls_client_auth_subject {
            Some(subject) => Some(subject),
            None if *update.auth_method.as_ref().unwrap_or(&self.auth_method)
                == TokenEndpointAuthMethod::TlsClientAuth =>
            {
                self.tls_client_auth_subject.clone()
            }
            None => None,
        };
        let security_profile = update.security_profile.unwrap_or(self.security_profile);
        let fapi2 = security_profile == Some(SecurityProfile::Fapi2);
        // Omitted values stay. A FAPI client with neither constraint (a client that just got the
        // profile) gets the profile's defaults.
        let (dpop_bound_access_tokens, tls_client_certificate_bound_access_tokens) = if fapi2
            && !self.dpop_bound_access_tokens
            && !self.tls_client_certificate_bound_access_tokens
        {
            SecurityProfile::fapi2_sender_constraint(
                update.auth_method.as_ref().unwrap_or(&self.auth_method),
                update.dpop_bound_access_tokens,
                update.tls_client_certificate_bound_access_tokens,
            )
        } else {
            (
                update
                    .dpop_bound_access_tokens
                    .unwrap_or(self.dpop_bound_access_tokens),
                update
                    .tls_client_certificate_bound_access_tokens
                    .unwrap_or(self.tls_client_certificate_bound_access_tokens),
            )
        };
        let mut next = Client {
            id: self.id.clone(),
            name: update.name.unwrap_or_else(|| self.name.clone()),
            client_type: self.client_type,
            auth_method: update
                .auth_method
                .unwrap_or_else(|| self.auth_method.clone()),
            secret_hash: self.secret_hash,
            redirect_uris: update
                .redirect_uris
                .unwrap_or_else(|| self.redirect_uris.clone()),
            grant_types: update
                .grant_types
                .unwrap_or_else(|| self.grant_types.clone()),
            allowed_scopes: update
                .allowed_scopes
                .unwrap_or_else(|| self.allowed_scopes.clone()),
            default_scopes: update
                .default_scopes
                .unwrap_or_else(|| self.default_scopes.clone()),
            skip_consent: update.skip_consent.unwrap_or(self.skip_consent),
            keys: keys_after_update,
            allowed_origins: update
                .allowed_origins
                .unwrap_or_else(|| self.allowed_origins.clone()),
            frame_ancestors: update
                .frame_ancestors
                .unwrap_or_else(|| self.frame_ancestors.clone()),
            access_token_format: update
                .access_token_format
                .unwrap_or(self.access_token_format),
            access_token_audiences: update
                .access_token_audiences
                .unwrap_or_else(|| self.access_token_audiences.clone()),
            authorization_details_types: update
                .authorization_details_types
                .map_or_else(|| self.authorization_details_types.clone(), dedup_types),
            access_token_signing_alg: update.access_token_signing_alg.unwrap_or(if fapi2 {
                SecurityProfile::FAPI2_SIGNING_ALG
            } else {
                self.access_token_signing_alg
            }),
            introspection_allowed: update
                .introspection_allowed
                .unwrap_or(self.introspection_allowed),
            introspection_signed_response_alg: update.introspection_signed_response_alg.unwrap_or(
                if fapi2 {
                    SecurityProfile::FAPI2_SIGNING_ALG
                } else {
                    self.introspection_signed_response_alg
                },
            ),
            introspection_encryption: update
                .introspection_encryption
                .unwrap_or(self.introspection_encryption),
            introspection_resources: update
                .introspection_resources
                .unwrap_or_else(|| self.introspection_resources.clone()),
            dpop_bound_access_tokens,
            tls_client_certificate_bound_access_tokens,
            require_pushed_authorization_requests: update
                .require_pushed_authorization_requests
                .unwrap_or(if fapi2 {
                    SecurityProfile::FAPI2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS
                } else {
                    self.require_pushed_authorization_requests
                }),
            security_profile,
            require_signed_request_object: update
                .require_signed_request_object
                .unwrap_or(self.require_signed_request_object),
            response_modes: update
                .response_modes
                .unwrap_or_else(|| self.response_modes.clone()),
            authorization_signed_response_alg: update.authorization_signed_response_alg.unwrap_or(
                if fapi2 {
                    SecurityProfile::FAPI2_SIGNING_ALG
                } else {
                    self.authorization_signed_response_alg
                },
            ),
            tls_client_auth_subject,
            status: self.status,
            origin: self.origin,
            registration_metadata: self.registration_metadata.clone(),
            registration_token_hash: self.registration_token_hash,
            metadata_document: self.metadata_document.clone(),
            first_used_at: self.first_used_at,
            deleted_at: self.deleted_at,
            created_at: self.created_at,
            updated_at: now,
            events: Vec::new(),
        };
        next.check_invariants()?;
        // Keep the queued events; only the validated fields replace the current ones.
        next.events = std::mem::take(&mut self.events);
        *self = next;
        let client_id = self.id.clone();
        self.record_event(ClientEvent::Updated {
            client_id,
            occurred_at: now,
        });
        Ok(())
    }
}
