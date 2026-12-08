#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod claims;
#[cfg(feature = "credential-endpoint")]
mod clock;
mod configuration;
#[cfg(feature = "test-util")]
#[cfg_attr(docsrs, doc(cfg(feature = "test-util")))]
pub mod conformance;
#[cfg(feature = "credential-endpoint")]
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
#[cfg(feature = "credential-endpoint")]
mod response;
#[cfg(feature = "credential-endpoint")]
mod token;

pub use claims::{ClaimDescription, ClaimPathElement};
#[cfg(feature = "credential-endpoint")]
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub use clock::{Clock, SystemClock};
pub use configuration::{
    CredentialConfiguration, CredentialSigningAlg, KeyAttestationRequirement,
    KeyAttestationsRequired,
};
#[cfg(feature = "credential-endpoint")]
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub use credential::{
    CredentialData, CredentialDataError, CredentialDataRequest, CredentialDataSource,
    CredentialEndpoint, CredentialEndpointBuilder, CredentialIssuance, CredentialSigner,
    EndpointPaths, IdHash, InMemoryIssuanceStore, IssuanceStore, IssuanceStoreError, IssuanceTime,
    IssuedCredentials, KeySigner, Notification, NotificationError, NotificationEvent,
    NotificationHandler, Pending, PendingIssuance, SignerError,
};
#[cfg(feature = "mso-mdoc")]
#[cfg_attr(docsrs, doc(cfg(feature = "mso-mdoc")))]
pub use credential::{MdocSigner, MdocSigning};
pub use display::{ClaimDisplay, CredentialDisplay, IssuerDisplay, Logo};
pub use encryption::{
    DecryptionKeyError, DecryptionKeySource, RequestEncryption, ResponseEncryption,
    StaticDecryptionKeys,
};
#[cfg(feature = "credential-endpoint")]
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub use error::CredentialEndpointError;
pub use error::{
    ConfigurationError, DisplayError, IssuerMetadataError, MetadataError, NonceError, ProofError,
};
pub use future::BoxFuture;
pub use jwt_vc_issuer::JwtVcIssuerMetadata;
pub use key_attestation::{AttestationStatus, KeyAttestation};
pub use komainu_jose::VerifyingKey;
#[cfg(feature = "credential-endpoint")]
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub use komainu_jose::{CertificateChain, SigningKey};
#[cfg(feature = "mso-mdoc")]
#[cfg_attr(docsrs, doc(cfg(feature = "mso-mdoc")))]
pub use komainu_mdoc as mdoc;
#[cfg(feature = "credential-endpoint")]
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub use komainu_resource_server::{BearerLayer, VerifiedToken};
#[cfg(feature = "status-list")]
#[cfg_attr(docsrs, doc(cfg(feature = "status-list")))]
pub use komainu_status_list as status_list;
pub use metadata::{CredentialIssuerMetadata, CredentialIssuerMetadataBuilder};
pub use nonce::{NonceIssuer, NonceKey};
pub use offer::{
    AuthorizationCodeGrant, CredentialOffer, CredentialOfferBuilder, CredentialOfferError,
    OfferUri, PreAuthorizedCodeGrant, TxCode, TxCodeInputMode,
};
#[cfg(feature = "credential-offer")]
#[cfg_attr(docsrs, doc(cfg(feature = "credential-offer")))]
pub use offer::{
    CredentialOfferEndpoint, CredentialOfferStore, CredentialOfferStoreError,
    InMemoryCredentialOfferStore, PublishError, StoredOffer,
};
#[cfg(feature = "qr")]
#[cfg_attr(docsrs, doc(cfg(feature = "qr")))]
pub use offer::{QrError, qr_svg};
pub use proof::{ProofContext, ProofVerifier, VerifiedProof};
#[cfg(feature = "credential-endpoint")]
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub use response::{EndpointRequest, EndpointResponse, MAX_REQUEST_BYTES, ResponseBody};
#[cfg(feature = "credential-endpoint")]
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub use token::AccessToken;
pub use url::Url;
