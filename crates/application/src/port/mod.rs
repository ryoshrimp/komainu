//! Port traits implemented by adapters.

use std::future::Future;
use std::pin::Pin;

mod attestation_status;
mod authenticator;
mod authorization_details;
mod clock;
mod credential_datasets;
mod jwks;
mod metadata_document;
mod password;
mod random;
mod repository;
mod sealer;
mod store;
mod subject;
mod user_claims;

pub use attestation_status::{
    AttestationStatusCheck, AttestationStatusError, AttestationStatusOutcome, StatusListReference,
};
pub use authenticator::{
    AuthenticatedUser, AuthenticationOutcome, LoginCredentials, ResourceOwnerAuthenticator,
};
pub use authorization_details::{
    AuthorizationDetailContext, AuthorizationDetailEnrichContext, AuthorizationDetailEnrichError,
    AuthorizationDetailRejection, AuthorizationDetailStage, AuthorizationDetailTypeDefinition,
    AuthorizationDetailsPolicy, ConfiguredAuthorizationDetailsPolicy,
};
pub use clock::Clock;
pub use credential_datasets::{
    CredentialDatasetError, CredentialDatasetRequest, CredentialDatasets, CredentialDetailsPolicy,
    IssuerStateRequest,
};
pub use jwks::{JwksFetchError, JwksFetcher};
pub use metadata_document::{
    FetchedMetadataDocument, MetadataDocumentFetchError, MetadataDocumentFetcher,
};
pub use password::{PasswordHashError, PasswordHasher};
pub use random::SecureRandom;
pub use repository::*;
pub use sealer::{KeySealer, SealError};
pub use store::{ListPage, PurgeCounts, StoreError, UnitOfWork, UnitOfWorkFactory};
pub use subject::{AssertionSubjectResolver, MappingTableSubjectResolver};
pub use user_claims::{StoredUserClaims, UserClaims, UserClaimsError, UserClaimsRequest};

/// Boxed future returned by port methods so that ports can be trait objects.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
