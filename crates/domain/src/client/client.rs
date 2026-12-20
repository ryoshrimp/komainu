use std::collections::BTreeSet;

use ddd_toolkit::{AggregateRoot, Entity};
use time::OffsetDateTime;

use super::auth_method::{TlsClientAuthSubject, TokenEndpointAuthMethod};
use super::event::ClientEvent;
use super::input::{ClientRecord, NewClient};
use super::kinds::{
    AccessTokenFormat, ClientOrigin, ClientStatus, ClientType, GrantType, ResponseMode,
};
use super::registration_metadata::{
    DynamicRegistration, MetadataDocumentState, MetadataRefresh, RegistrationMetadata,
};
use super::security_profile::SecurityProfile;
use crate::error::DomainError;
use crate::{
    AuthorizationDetailType, ClientId, ClientKeys, ClientName, JweSettings, Origin, RedirectUri,
    ResourceUri, ScopeSet, SigningAlgorithm, TokenHash,
};

/// A registered OAuth 2.0 client.
#[derive(Debug, Entity, AggregateRoot)]
pub struct Client {
    #[entity(id)]
    pub(super) id: ClientId,
    pub(super) name: ClientName,
    pub(super) client_type: ClientType,
    pub(super) auth_method: TokenEndpointAuthMethod,
    pub(super) secret_hash: Option<TokenHash>,
    pub(super) redirect_uris: Vec<RedirectUri>,
    pub(super) grant_types: BTreeSet<GrantType>,
    pub(super) allowed_scopes: ScopeSet,
    pub(super) default_scopes: ScopeSet,
    pub(super) skip_consent: bool,
    pub(super) keys: Option<ClientKeys>,
    pub(super) allowed_origins: Vec<Origin>,
    pub(super) frame_ancestors: Vec<Origin>,
    pub(super) access_token_format: AccessTokenFormat,
    pub(super) access_token_audiences: Vec<ResourceUri>,
    pub(super) authorization_details_types: Vec<AuthorizationDetailType>,
    pub(super) access_token_signing_alg: SigningAlgorithm,
    pub(super) introspection_allowed: bool,
    pub(super) introspection_signed_response_alg: SigningAlgorithm,
    pub(super) introspection_encryption: Option<JweSettings>,
    pub(super) introspection_resources: Vec<ResourceUri>,
    pub(super) dpop_bound_access_tokens: bool,
    pub(super) tls_client_certificate_bound_access_tokens: bool,
    pub(super) require_pushed_authorization_requests: bool,
    pub(super) security_profile: Option<SecurityProfile>,
    pub(super) require_signed_request_object: bool,
    pub(super) response_modes: Option<Vec<ResponseMode>>,
    pub(super) authorization_signed_response_alg: SigningAlgorithm,
    pub(super) tls_client_auth_subject: Option<TlsClientAuthSubject>,
    pub(super) status: ClientStatus,
    pub(super) origin: ClientOrigin,
    pub(super) registration_metadata: Option<RegistrationMetadata>,
    pub(super) registration_token_hash: Option<TokenHash>,
    pub(super) metadata_document: Option<MetadataDocumentState>,
    pub(super) first_used_at: Option<OffsetDateTime>,
    pub(super) deleted_at: Option<OffsetDateTime>,
    pub(super) created_at: OffsetDateTime,
    pub(super) updated_at: OffsetDateTime,
    #[aggregate(events)]
    pub(super) events: Vec<ClientEvent>,
}

/// Drops repeated types, keeping the first of each.
pub(super) fn dedup_types(types: Vec<AuthorizationDetailType>) -> Vec<AuthorizationDetailType> {
    let mut out: Vec<AuthorizationDetailType> = Vec::with_capacity(types.len());
    for t in types {
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// The fields of a client that `register_with`, `replace_registration` and
/// `refresh_metadata_document` do not take from a [`NewClient`].
struct Carried {
    secret_hash: Option<TokenHash>,
    status: ClientStatus,
    origin: ClientOrigin,
    registration_metadata: Option<RegistrationMetadata>,
    registration_token_hash: Option<TokenHash>,
    metadata_document: Option<MetadataDocumentState>,
    first_used_at: Option<OffsetDateTime>,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

impl Client {
    /// The largest number of `access_token_audiences` a client can have.
    pub const MAX_ACCESS_TOKEN_AUDIENCES: usize = 10;

    /// The largest number of `authorization_details_types` a client can have.
    pub const MAX_AUTHORIZATION_DETAILS_TYPES: usize = 20;

    pub fn register(
        new: NewClient,
        secret_hash: Option<TokenHash>,
        now: OffsetDateTime,
    ) -> Result<Client, DomainError> {
        Self::register_with(new, secret_hash, None, None, now)
    }

    /// Registers a client through dynamic client registration (RFC 7591).
    pub fn register_dynamic(
        new: NewClient,
        secret_hash: Option<TokenHash>,
        registration: DynamicRegistration,
        now: OffsetDateTime,
    ) -> Result<Client, DomainError> {
        Self::register_with(new, secret_hash, Some(registration), None, now)
    }

    /// Registers a client resolved from a client ID metadata document. The id must be a
    /// metadata document URL and the client has no secret.
    pub fn register_from_metadata_document(
        new: NewClient,
        state: MetadataDocumentState,
        now: OffsetDateTime,
    ) -> Result<Client, DomainError> {
        Self::register_with(new, None, None, Some(state), now)
    }

    fn register_with(
        new: NewClient,
        secret_hash: Option<TokenHash>,
        registration: Option<DynamicRegistration>,
        metadata_document: Option<MetadataDocumentState>,
        now: OffsetDateTime,
    ) -> Result<Client, DomainError> {
        let origin = if registration.is_some() {
            ClientOrigin::Dynamic
        } else if metadata_document.is_some() {
            ClientOrigin::MetadataDocument
        } else {
            ClientOrigin::Admin
        };
        let (registration_metadata, registration_token_hash) = match registration {
            Some(r) => (Some(r.metadata), Some(r.registration_token_hash)),
            None => (None, None),
        };
        let mut client = Client::from_new(
            new,
            Carried {
                secret_hash,
                status: ClientStatus::Active,
                origin,
                registration_metadata,
                registration_token_hash,
                metadata_document,
                first_used_at: None,
                created_at: now,
                updated_at: now,
            },
        );
        client.check_invariants()?;
        let client_id = client.id.clone();
        client.record_event(ClientEvent::Registered {
            client_id,
            occurred_at: now,
        });
        Ok(client)
    }

    /// RFC 7592 PUT. Replaces every field of `new` except `id` (which must equal the current
    /// one). The secret, origin, status and `created_at` are kept; `keys: None` removes the
    /// keys. Only a live dynamic client can be replaced, and neither the client type nor the
    /// family of the authentication method (secret / `none` / `private_key_jwt`) may change.
    pub fn replace_registration(
        &mut self,
        new: NewClient,
        registration: DynamicRegistration,
        now: OffsetDateTime,
    ) -> Result<(), DomainError> {
        self.ensure_not_deleted()?;
        if self.origin != ClientOrigin::Dynamic {
            return Err(DomainError::InvalidState("client is not dynamic"));
        }
        if new.id != self.id {
            return Err(DomainError::invalid("client_id", "must not change"));
        }
        self.ensure_security_profile_kept(new.security_profile)?;
        if new.client_type != self.client_type {
            return Err(DomainError::invalid("client_type", "must not change"));
        }
        let family = |m: &TokenEndpointAuthMethod| match m {
            TokenEndpointAuthMethod::ClientSecretBasic
            | TokenEndpointAuthMethod::ClientSecretPost => 0,
            TokenEndpointAuthMethod::None => 1,
            TokenEndpointAuthMethod::PrivateKeyJwt
            | TokenEndpointAuthMethod::TlsClientAuth
            | TokenEndpointAuthMethod::SelfSignedTlsClientAuth => 2,
            TokenEndpointAuthMethod::Extension(_) => 3,
        };
        if family(&new.auth_method) != family(&self.auth_method) {
            return Err(DomainError::invalid(
                "token_endpoint_auth_method",
                "cannot change between secret, none, private_key_jwt and extension methods",
            ));
        }
        let mut next = Client::from_new(
            new,
            Carried {
                secret_hash: self.secret_hash,
                status: self.status,
                origin: self.origin,
                registration_metadata: Some(registration.metadata),
                registration_token_hash: Some(registration.registration_token_hash),
                metadata_document: None,
                first_used_at: self.first_used_at,
                created_at: self.created_at,
                updated_at: now,
            },
        );
        next.check_invariants()?;
        next.events = std::mem::take(&mut self.events);
        *self = next;
        let client_id = self.id.clone();
        self.record_event(ClientEvent::Updated {
            client_id,
            occurred_at: now,
        });
        Ok(())
    }

    /// Replaces every field of `new` (whose `id` must equal the current one) and the state.
    /// Keeps `status` (a disabled client stays disabled), `first_used_at` and `created_at`.
    /// Records `ClientEvent::Updated` only when `changed`. Error when deleted or not a
    /// metadata document client.
    pub fn refresh_metadata_document(
        &mut self,
        new: NewClient,
        state: MetadataDocumentState,
        now: OffsetDateTime,
    ) -> Result<MetadataRefresh, DomainError> {
        self.ensure_not_deleted()?;
        if self.origin != ClientOrigin::MetadataDocument {
            return Err(DomainError::InvalidState(
                "client is not a metadata document client",
            ));
        }
        if new.id != self.id {
            return Err(DomainError::invalid("client_id", "must not change"));
        }
        self.ensure_security_profile_kept(new.security_profile)?;
        let mut next = Client::from_new(
            new,
            Carried {
                secret_hash: None,
                status: self.status,
                origin: self.origin,
                registration_metadata: None,
                registration_token_hash: None,
                metadata_document: Some(state),
                first_used_at: self.first_used_at,
                created_at: self.created_at,
                updated_at: self.updated_at,
            },
        );
        next.check_invariants()?;
        let changed = {
            let (a, b) = (self.to_record(), next.to_record());
            let strip = |mut r: ClientRecord| {
                r.metadata_document = r.metadata_document.map(|m| MetadataDocumentState {
                    fetched_at: OffsetDateTime::UNIX_EPOCH,
                    expires_at: OffsetDateTime::UNIX_EPOCH,
                    ..m
                });
                r
            };
            strip(a) != strip(b)
        };
        let family = |m: &TokenEndpointAuthMethod| *m == TokenEndpointAuthMethod::PrivateKeyJwt;
        let auth_family_changed = family(&self.auth_method) != family(&next.auth_method);
        if changed {
            next.updated_at = now;
        }
        next.events = std::mem::take(&mut self.events);
        *self = next;
        if changed {
            let client_id = self.id.clone();
            self.record_event(ClientEvent::Updated {
                client_id,
                occurred_at: now,
            });
        }
        Ok(MetadataRefresh {
            changed,
            auth_family_changed,
        })
    }

    /// Builds a client from `new` and the parts a registration, a replacement and a metadata
    /// refresh each carry over differently. The record is not checked.
    fn from_new(new: NewClient, carried: Carried) -> Client {
        Client {
            id: new.id,
            name: new.name,
            client_type: new.client_type,
            auth_method: new.auth_method,
            secret_hash: carried.secret_hash,
            redirect_uris: new.redirect_uris,
            grant_types: new.grant_types,
            allowed_scopes: new.allowed_scopes,
            default_scopes: new.default_scopes,
            skip_consent: new.skip_consent,
            keys: new.keys,
            allowed_origins: new.allowed_origins,
            frame_ancestors: new.frame_ancestors,
            access_token_format: new.access_token_format,
            access_token_audiences: new.access_token_audiences,
            authorization_details_types: dedup_types(new.authorization_details_types),
            access_token_signing_alg: new.access_token_signing_alg,
            introspection_allowed: new.introspection_allowed,
            introspection_signed_response_alg: new.introspection_signed_response_alg,
            introspection_encryption: new.introspection_encryption,
            introspection_resources: new.introspection_resources,
            dpop_bound_access_tokens: new.dpop_bound_access_tokens,
            tls_client_certificate_bound_access_tokens: new
                .tls_client_certificate_bound_access_tokens,
            require_pushed_authorization_requests: new.require_pushed_authorization_requests,
            security_profile: new.security_profile,
            require_signed_request_object: new.require_signed_request_object,
            response_modes: new.response_modes,
            authorization_signed_response_alg: new.authorization_signed_response_alg,
            tls_client_auth_subject: new.tls_client_auth_subject,
            status: carried.status,
            origin: carried.origin,
            registration_metadata: carried.registration_metadata,
            registration_token_hash: carried.registration_token_hash,
            metadata_document: carried.metadata_document,
            first_used_at: carried.first_used_at,
            deleted_at: None,
            created_at: carried.created_at,
            updated_at: carried.updated_at,
            events: Vec::new(),
        }
    }

    /// A FAPI client keeps its profile through a registration replace or a metadata refresh.
    fn ensure_security_profile_kept(
        &self,
        next: Option<SecurityProfile>,
    ) -> Result<(), DomainError> {
        if self.security_profile == Some(SecurityProfile::Fapi2)
            && next != Some(SecurityProfile::Fapi2)
        {
            return Err(DomainError::invalid(
                "security_profile",
                "cannot be removed",
            ));
        }
        Ok(())
    }

    pub(super) fn ensure_metadata_document_immutable(&self) -> Result<(), DomainError> {
        if self.origin == ClientOrigin::MetadataDocument {
            return Err(DomainError::InvalidState(
                "client is a metadata document client",
            ));
        }
        Ok(())
    }

    pub(super) fn ensure_not_deleted(&self) -> Result<(), DomainError> {
        if self.status == ClientStatus::Deleted {
            return Err(DomainError::ClientInvariant("client is deleted"));
        }
        Ok(())
    }

    pub fn rotate_secret(
        &mut self,
        new_hash: TokenHash,
        now: OffsetDateTime,
    ) -> Result<(), DomainError> {
        self.ensure_not_deleted()?;
        self.ensure_metadata_document_immutable()?;
        if self.client_type == ClientType::Public
            || matches!(
                self.auth_method,
                TokenEndpointAuthMethod::PrivateKeyJwt
                    | TokenEndpointAuthMethod::TlsClientAuth
                    | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
                    | TokenEndpointAuthMethod::Extension(_)
            )
        {
            return Err(DomainError::InvalidState("client has no secret"));
        }
        self.secret_hash = Some(new_hash);
        self.updated_at = now;
        let client_id = self.id.clone();
        self.record_event(ClientEvent::SecretRotated {
            client_id,
            occurred_at: now,
        });
        Ok(())
    }

    pub fn disable(&mut self, now: OffsetDateTime) -> Result<(), DomainError> {
        self.ensure_not_deleted()?;
        if self.status == ClientStatus::Disabled {
            return Ok(());
        }
        self.status = ClientStatus::Disabled;
        self.updated_at = now;
        let client_id = self.id.clone();
        self.record_event(ClientEvent::Disabled {
            client_id,
            occurred_at: now,
        });
        Ok(())
    }

    pub fn enable(&mut self, now: OffsetDateTime) -> Result<(), DomainError> {
        self.ensure_not_deleted()?;
        if self.status == ClientStatus::Active {
            return Ok(());
        }
        self.status = ClientStatus::Active;
        self.updated_at = now;
        let client_id = self.id.clone();
        self.record_event(ClientEvent::Enabled {
            client_id,
            occurred_at: now,
        });
        Ok(())
    }

    /// Logical deletion. Irreversible; an error when already deleted.
    pub fn delete(&mut self, now: OffsetDateTime) -> Result<(), DomainError> {
        self.ensure_not_deleted()?;
        self.status = ClientStatus::Deleted;
        self.deleted_at = Some(now);
        self.updated_at = now;
        let client_id = self.id.clone();
        self.record_event(ClientEvent::Deleted {
            client_id,
            occurred_at: now,
        });
        Ok(())
    }

    pub fn to_record(&self) -> ClientRecord {
        ClientRecord {
            id: self.id.clone(),
            name: self.name.clone(),
            client_type: self.client_type,
            auth_method: self.auth_method.clone(),
            secret_hash: self.secret_hash,
            redirect_uris: self.redirect_uris.clone(),
            grant_types: self.grant_types.clone(),
            allowed_scopes: self.allowed_scopes.clone(),
            default_scopes: self.default_scopes.clone(),
            skip_consent: self.skip_consent,
            keys: self.keys.clone(),
            allowed_origins: self.allowed_origins.clone(),
            frame_ancestors: self.frame_ancestors.clone(),
            access_token_format: self.access_token_format,
            access_token_audiences: self.access_token_audiences.clone(),
            authorization_details_types: self.authorization_details_types.clone(),
            access_token_signing_alg: self.access_token_signing_alg,
            introspection_allowed: self.introspection_allowed,
            introspection_signed_response_alg: self.introspection_signed_response_alg,
            introspection_encryption: self.introspection_encryption,
            introspection_resources: self.introspection_resources.clone(),
            dpop_bound_access_tokens: self.dpop_bound_access_tokens,
            tls_client_certificate_bound_access_tokens: self
                .tls_client_certificate_bound_access_tokens,
            require_pushed_authorization_requests: self.require_pushed_authorization_requests,
            security_profile: self.security_profile,
            require_signed_request_object: self.require_signed_request_object,
            response_modes: self.response_modes.clone(),
            authorization_signed_response_alg: self.authorization_signed_response_alg,
            tls_client_auth_subject: self.tls_client_auth_subject.clone(),
            status: self.status,
            origin: self.origin,
            registration_metadata: self.registration_metadata.clone(),
            registration_token_hash: self.registration_token_hash,
            metadata_document: self.metadata_document.clone(),
            first_used_at: self.first_used_at,
            deleted_at: self.deleted_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        }
    }

    /// Restores a client from storage. Queues no events and does not validate.
    pub fn from_record(record: ClientRecord) -> Self {
        Client {
            id: record.id,
            name: record.name,
            client_type: record.client_type,
            auth_method: record.auth_method,
            secret_hash: record.secret_hash,
            redirect_uris: record.redirect_uris,
            grant_types: record.grant_types,
            allowed_scopes: record.allowed_scopes,
            default_scopes: record.default_scopes,
            skip_consent: record.skip_consent,
            keys: record.keys,
            allowed_origins: record.allowed_origins,
            frame_ancestors: record.frame_ancestors,
            access_token_format: record.access_token_format,
            access_token_audiences: record.access_token_audiences,
            authorization_details_types: record.authorization_details_types,
            access_token_signing_alg: record.access_token_signing_alg,
            introspection_allowed: record.introspection_allowed,
            introspection_signed_response_alg: record.introspection_signed_response_alg,
            introspection_encryption: record.introspection_encryption,
            introspection_resources: record.introspection_resources,
            dpop_bound_access_tokens: record.dpop_bound_access_tokens,
            tls_client_certificate_bound_access_tokens: record
                .tls_client_certificate_bound_access_tokens,
            require_pushed_authorization_requests: record.require_pushed_authorization_requests,
            security_profile: record.security_profile,
            require_signed_request_object: record.require_signed_request_object,
            response_modes: record.response_modes,
            authorization_signed_response_alg: record.authorization_signed_response_alg,
            tls_client_auth_subject: record.tls_client_auth_subject,
            status: record.status,
            origin: record.origin,
            registration_metadata: record.registration_metadata,
            registration_token_hash: record.registration_token_hash,
            metadata_document: record.metadata_document,
            first_used_at: record.first_used_at,
            deleted_at: record.deleted_at,
            created_at: record.created_at,
            updated_at: record.updated_at,
            events: Vec::new(),
        }
    }
}
