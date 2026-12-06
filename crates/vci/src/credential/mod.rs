//! The Credential endpoint (OID4VCI 1.0 section 8).

mod data;
mod deferred;
mod endpoint;
mod issuance_time;
#[cfg(feature = "mso-mdoc")]
mod mdoc;
mod notification;
#[cfg(feature = "postgres")]
mod postgres;
mod request;
mod signer;
mod store;

pub use data::{
    CredentialData, CredentialDataError, CredentialDataRequest, CredentialDataSource,
    CredentialIssuance, Pending,
};
pub use endpoint::{CredentialEndpoint, CredentialEndpointBuilder};
pub use issuance_time::IssuanceTime;
pub use notification::{Notification, NotificationError, NotificationEvent, NotificationHandler};
#[cfg(feature = "postgres")]
pub use postgres::PostgresIssuanceStore;
pub(crate) use request::{ErrorCode, ResponseEncryptionParams};
pub use signer::{CredentialSigner, KeySigner, SignerError};
#[cfg(feature = "mso-mdoc")]
pub use signer::{MdocSigner, MdocSigning};
pub use store::{
    IdHash, InMemoryIssuanceStore, IssuanceStore, IssuanceStoreError, IssuedCredentials,
    PendingIssuance,
};
