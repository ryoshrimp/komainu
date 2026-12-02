#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod claims;
mod configuration;
mod display;
mod error;
mod metadata;
mod nonce;

pub use claims::{ClaimDescription, ClaimPathElement};
pub use configuration::{CredentialConfiguration, CredentialSigningAlg};
pub use display::{ClaimDisplay, CredentialDisplay, IssuerDisplay, Logo};
pub use error::{ConfigurationError, DisplayError, MetadataError, NonceError};
pub use metadata::{CredentialIssuerMetadata, CredentialIssuerMetadataBuilder};
pub use nonce::{NonceIssuer, NonceKey};
pub use url::Url;
