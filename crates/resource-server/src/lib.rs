#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod authenticated;
mod challenge;
mod clock;
mod config;
mod confirmation;
#[cfg(feature = "dpop")]
mod dpop;
mod error;
mod extract;
#[cfg(any(feature = "jwt", feature = "introspection-jwt"))]
mod keys;
mod layer;
mod metadata;
#[cfg(feature = "mtls")]
mod mtls;
#[cfg(any(
    feature = "jwt",
    feature = "introspection",
    feature = "http-signatures"
))]
mod remote;
#[cfg(any(feature = "dpop", feature = "http-signatures"))]
mod replay;
#[cfg(any(feature = "jwt", feature = "introspection"))]
mod scope;
#[cfg(any(feature = "jwt", feature = "introspection"))]
mod server_url;
mod verifier;

#[cfg(feature = "http-signatures")]
pub mod http_signatures;
#[cfg(feature = "introspection")]
pub mod introspection;
#[cfg(feature = "jwt")]
pub mod jwt;
#[cfg(feature = "mtls")]
pub mod proxy;

/// The default longest access token that `JwtVerifier` and `IntrospectionVerifier` accept, in bytes.
pub const DEFAULT_MAX_ACCESS_TOKEN_LEN: usize = 16384;

#[cfg(feature = "jwt")]
pub use komainu_jose::jwe::{ContentEncryptionAlgorithm, DecryptionKey, KeyManagementAlgorithm};

pub use authenticated::{AuthScheme, Authenticated, BearerRejection};
pub use challenge::{Challenge, ChallengeError};
pub use clock::{Clock, SystemClock};
pub use config::{BearerConfig, BearerConfigError};
pub use confirmation::Confirmation;
#[cfg(feature = "dpop")]
pub use dpop::{
    DpopConfig, DpopConfigError, DpopMode, DpopNonces, DpopReplayCache, InMemoryDpopReplayCache,
};
pub use error::{BearerError, InvalidRequestReason};
pub use extract::{BearerToken, bearer_from_form, bearer_from_headers};
pub use layer::{BearerLayer, BearerService};
pub use metadata::{ProtectedResourceMetadata, ProtectedResourceMetadataError};
#[cfg(feature = "mtls")]
pub use mtls::{MtlsConfig, MtlsConfigError, MtlsMode};
pub use verifier::{BoxFuture, TokenVerifier, VerifiedToken, VerifyError};

#[cfg(doctest)]
mod compile_fail;
