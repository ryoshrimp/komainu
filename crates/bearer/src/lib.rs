#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

mod authenticated;
mod challenge;
mod config;
mod error;
mod extract;
mod layer;
mod metadata;
mod verifier;

pub use authenticated::{Authenticated, BearerRejection};
pub use challenge::{Challenge, ChallengeError};
pub use config::{BearerConfig, BearerConfigError};
pub use error::{BearerError, InvalidRequestReason};
pub use extract::{BearerToken, bearer_from_form, bearer_from_headers};
pub use layer::{BearerLayer, BearerService};
pub use metadata::{ProtectedResourceMetadata, ProtectedResourceMetadataError};
pub use verifier::{BoxFuture, TokenVerifier, VerifiedToken, VerifyError};
