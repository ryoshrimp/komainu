#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod claims;
mod configuration;
mod display;
mod error;
mod jwt_vc_issuer;
mod metadata;

pub use claims::{ClaimDescription, ClaimPathElement};
pub use configuration::{CredentialConfiguration, CredentialSigningAlg};
pub use display::{ClaimDisplay, CredentialDisplay, IssuerDisplay, Logo};
pub use error::{ConfigurationError, DisplayError, IssuerMetadataError, MetadataError};
pub use jwt_vc_issuer::JwtVcIssuerMetadata;
pub use metadata::{CredentialIssuerMetadata, CredentialIssuerMetadataBuilder};
pub use url::Url;
