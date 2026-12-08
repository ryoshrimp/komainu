#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod claims;
mod clock;
mod configuration;
#[cfg(feature = "test-util")]
#[cfg_attr(docsrs, doc(cfg(feature = "test-util")))]
pub mod conformance;
mod credential;
mod display;
mod encryption;
mod error;
mod future;
mod jwt_vc_issuer;
mod key_attestation;
mod metadata;
mod nonce;
mod offer;
mod proof;
mod response;
mod token;

pub use claims::{ClaimDescription, ClaimPathElement};
pub use clock::{Clock, SystemClock};
pub use configuration::{
    CredentialConfiguration, CredentialSigningAlg, KeyAttestationRequirement,
    KeyAttestationsRequired,
};
pub use credential::{
    CredentialData, CredentialDataError, CredentialDataRequest, CredentialDataSource,
    CredentialEndpoint, CredentialEndpointBuilder, CredentialIssuance, CredentialSigner,
    EndpointPaths, IdHash, InMemoryIssuanceStore, IssuanceStore, IssuanceStoreError, IssuanceTime,
    IssuedCredentials, KeySigner, Notification, NotificationError, NotificationEvent,
    NotificationHandler, Pending, PendingIssuance, SignerError,
};
#[cfg(feature = "mdoc")]
#[cfg_attr(docsrs, doc(cfg(feature = "mdoc")))]
pub use credential::{MdocSigner, MdocSigning};
pub use display::{ClaimDisplay, CredentialDisplay, IssuerDisplay, Logo};
pub use encryption::{
    DecryptionKeyError, DecryptionKeySource, RequestEncryption, ResponseEncryption,
    StaticDecryptionKeys,
};
pub use error::CredentialEndpointError;
pub use error::{
    ConfigurationError, DisplayError, IssuerMetadataError, MetadataError, NonceError, ProofError,
};
pub use future::BoxFuture;
pub use jwt_vc_issuer::JwtVcIssuerMetadata;
pub use key_attestation::{AttestationStatus, KeyAttestation};
pub use komainu_jose::VerifyingKey;
pub use komainu_jose::{CertificateChain, SigningKey};
#[cfg(feature = "mdoc")]
#[cfg_attr(docsrs, doc(cfg(feature = "mdoc")))]
pub use komainu_mdoc as mdoc;
#[cfg(feature = "status-list")]
#[cfg_attr(docsrs, doc(cfg(feature = "status-list")))]
pub use komainu_status_list as status_list;
pub use metadata::{CredentialIssuerMetadata, CredentialIssuerMetadataBuilder};
pub use nonce::{NonceIssuer, NonceKey};
pub use offer::{
    AuthorizationCodeGrant, CredentialOffer, CredentialOfferBuilder, CredentialOfferError,
    OfferUri, PreAuthorizedCodeGrant, TxCode, TxCodeInputMode,
};
pub use offer::{
    CredentialOfferEndpoint, CredentialOfferStore, CredentialOfferStoreError,
    InMemoryCredentialOfferStore, PublishError, StoredOffer,
};
#[cfg(feature = "qr")]
#[cfg_attr(docsrs, doc(cfg(feature = "qr")))]
pub use offer::{QrError, qr_svg};
pub use proof::{ProofContext, ProofVerifier, VerifiedProof};
pub use response::{EndpointRequest, EndpointResponse, MAX_REQUEST_BYTES, ResponseBody};
pub use token::AccessToken;
pub use url::Url;
