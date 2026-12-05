use std::sync::Arc;

use crate::assertion::JwksResolver;
use crate::client_metadata::ClientMetadataDocumentResolver;
use crate::config::ApplicationConfig;
use crate::port::{
    AssertionSubjectResolver, AuthorizationDetailsPolicy, Clock, PasswordHasher,
    ResourceOwnerAuthenticator, SecureRandom, UnitOfWorkFactory,
};
use crate::signing::SigningKeyService;
use crate::token::{ExtensionClientAuth, ExtensionGrant};

/// Everything a use-case service needs, wired by the caller.
#[derive(Clone)]
pub struct Dependencies {
    pub store: Arc<dyn UnitOfWorkFactory>,
    pub clock: Arc<dyn Clock>,
    pub random: Arc<dyn SecureRandom>,
    pub password_hasher: Arc<dyn PasswordHasher>,
    pub authenticator: Arc<dyn ResourceOwnerAuthenticator>,
    pub config: Arc<ApplicationConfig>,
    /// Shared by every clone of `Dependencies`, so the `jwks_uri` cache is one.
    pub jwks: Arc<JwksResolver>,
    /// Shared by every clone of `Dependencies`, so single-flight and the failure throttle are one.
    pub client_metadata_documents: Arc<ClientMetadataDocumentResolver>,
    pub subject_resolver: Arc<dyn AssertionSubjectResolver>,
    /// Validates and describes `authorization_details` elements per `type`.
    pub authorization_details: Arc<dyn AuthorizationDetailsPolicy>,
    /// `None` when signing keys are not configured.
    pub signing_keys: Option<Arc<SigningKeyService>>,
    /// Grant types the library user registered, in registration order.
    pub extension_grants: Vec<Arc<dyn ExtensionGrant>>,
    /// Client authentication methods the library user registered, in registration order.
    pub extension_client_auths: Vec<Arc<dyn ExtensionClientAuth>>,
}
