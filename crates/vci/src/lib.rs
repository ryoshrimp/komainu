#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod claims;
mod configuration;
#[cfg(feature = "credential-endpoint")]
mod credential;
mod display;
mod error;
mod jwt_vc_issuer;
mod metadata;
mod nonce;
mod proof;

pub use claims::{ClaimDescription, ClaimPathElement};
pub use configuration::{CredentialConfiguration, CredentialSigningAlg};
#[cfg(feature = "credential-endpoint")]
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub use credential::{
    CredentialData, CredentialDataError, CredentialDataRequest, CredentialDataSource,
    CredentialEndpoint, CredentialEndpointBuilder, CredentialSigner, KeySigner, SignerError,
};
pub use display::{ClaimDisplay, CredentialDisplay, IssuerDisplay, Logo};
#[cfg(feature = "credential-endpoint")]
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub use error::CredentialEndpointError;
pub use error::{
    ConfigurationError, DisplayError, IssuerMetadataError, MetadataError, NonceError, ProofError,
};
pub use jwt_vc_issuer::JwtVcIssuerMetadata;
pub use komainu_jose::VerifyingKey;
#[cfg(feature = "credential-endpoint")]
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub use komainu_jose::{CertificateChain, SigningKey};
#[cfg(feature = "credential-endpoint")]
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
pub use komainu_resource_server::{BearerLayer, BoxFuture, Clock, SystemClock, VerifiedToken};
#[cfg(feature = "status-list")]
#[cfg_attr(docsrs, doc(cfg(feature = "status-list")))]
pub use komainu_status_list as status_list;
pub use metadata::{CredentialIssuerMetadata, CredentialIssuerMetadataBuilder};
pub use nonce::{NonceIssuer, NonceKey};
pub use proof::{ProofContext, ProofVerifier, VerifiedProof};
pub use url::Url;
