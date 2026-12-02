#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod claims;
mod configuration;
mod display;
mod error;
mod jwt_vc_issuer;
mod metadata;
mod nonce;
mod proof;

pub use claims::{ClaimDescription, ClaimPathElement};
pub use configuration::{CredentialConfiguration, CredentialSigningAlg};
pub use display::{ClaimDisplay, CredentialDisplay, IssuerDisplay, Logo};
pub use error::{
    ConfigurationError, DisplayError, IssuerMetadataError, MetadataError, NonceError, ProofError,
};
pub use jwt_vc_issuer::JwtVcIssuerMetadata;
pub use komainu_jose::VerifyingKey;
pub use metadata::{CredentialIssuerMetadata, CredentialIssuerMetadataBuilder};
pub use nonce::{NonceIssuer, NonceKey};
pub use proof::{ProofContext, ProofVerifier, VerifiedProof};
pub use url::Url;
