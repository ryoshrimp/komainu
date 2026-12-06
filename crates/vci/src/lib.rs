#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod claims;
mod configuration;
#[cfg(feature = "credential-endpoint")]
mod credential;
mod display;
mod encryption;
mod error;
mod future;
mod jwt_vc_issuer;
mod key_attestation;
mod metadata;
#[cfg(feature = "postgres")]
mod migrations;
mod nonce;
mod offer;
mod proof;

pub use claims::{ClaimDescription, ClaimPathElement};
pub use configuration::{
    CredentialConfiguration, CredentialSigningAlg, KeyAttestationRequirement,
    KeyAttestationsRequired,
};
#[cfg(feature = "postgres")]
#[cfg_attr(docsrs, doc(cfg(feature = "postgres")))]
pub use credential::PostgresIssuanceStore;
#[cfg(feature = "credential-endpoint")]
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub use credential::{
    CredentialData, CredentialDataError, CredentialDataRequest, CredentialDataSource,
    CredentialEndpoint, CredentialEndpointBuilder, CredentialIssuance, CredentialSigner, IdHash,
    InMemoryIssuanceStore, IssuanceStore, IssuanceStoreError, IssuanceTime, IssuedCredentials,
    KeySigner, Notification, NotificationError, NotificationEvent, NotificationHandler, Pending,
    PendingIssuance, SignerError,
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
pub use komainu_resource_server::{BearerLayer, Clock, SystemClock, VerifiedToken};
#[cfg(feature = "status-list")]
#[cfg_attr(docsrs, doc(cfg(feature = "status-list")))]
pub use komainu_status_list as status_list;
pub use metadata::{CredentialIssuerMetadata, CredentialIssuerMetadataBuilder};
pub use nonce::{NonceIssuer, NonceKey};
#[cfg(all(feature = "postgres", feature = "credential-offer"))]
#[cfg_attr(
    docsrs,
    doc(cfg(all(feature = "postgres", feature = "credential-offer")))
)]
pub use offer::PostgresCredentialOfferStore;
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
pub use url::Url;
