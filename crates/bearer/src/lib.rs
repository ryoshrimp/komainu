#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

mod authenticated;
mod challenge;
mod clock;
mod config;
mod error;
mod extract;
mod layer;
mod metadata;
mod scope;
mod server_url;
mod verifier;

pub use authenticated::{Authenticated, BearerRejection};
pub use challenge::{Challenge, ChallengeError};
pub use clock::{Clock, SystemClock};
pub use config::{BearerConfig, BearerConfigError};
pub use error::{BearerError, InvalidRequestReason};
pub use extract::{BearerToken, bearer_from_form, bearer_from_headers};
pub use layer::{BearerLayer, BearerService};
pub use metadata::{ProtectedResourceMetadata, ProtectedResourceMetadataError};
pub use scope::parse_scope;
pub use server_url::{ServerUrlKind, authorization_server_metadata_url, check_server_url};
pub use verifier::{BoxFuture, TokenVerifier, VerifiedToken, VerifyError};
