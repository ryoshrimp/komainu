use std::sync::Arc;

use crate::assertion::JwksResolver;
use crate::client_metadata::ClientMetadataDocumentResolver;
use crate::config::ApplicationConfig;
use crate::encryption::EncryptionKeyResolver;
use crate::port::{
    AssertionSubjectResolver, AuthorizationDetailsPolicy, Clock, CredentialDatasets,
    PasswordHasher, ResourceOwnerAuthenticator, SecureRandom, UnitOfWorkFactory, UserClaims,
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
    /// Encryption keys of resource servers and clients. Shared by every clone, so the `jwks_uri`
    /// cache is one.
    pub encryption_keys: Arc<EncryptionKeyResolver>,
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
    /// The datasets behind `openid_credential` (OID4VCI). `None` turns off `issuer_state`.
    pub credential_datasets: Option<Arc<dyn CredentialDatasets>>,
    /// The claims about resource owners.
    pub user_claims: Arc<dyn UserClaims>,
}

impl Dependencies {
    /// Sets `ApplicationConfig::credential_datasets_present` from `credential_datasets`. Each
    /// service's `new` calls it before it reads the configuration.
    pub(crate) fn mark_credential_datasets(&mut self) {
        let present = self.credential_datasets.is_some();
        if self.config.credential_datasets_present != present {
            let mut config = (*self.config).clone();
            config.credential_datasets_present = present;
            self.config = Arc::new(config);
        }
    }
}
