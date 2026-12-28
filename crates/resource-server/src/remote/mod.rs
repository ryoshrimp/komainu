//! What the verification methods share: the HTTP client, bounded body reading and the RFC 8414
//! metadata discovery.

#[cfg(any(feature = "jwt", feature = "introspection"))]
mod discovery;
mod http;

#[cfg(any(feature = "jwt", feature = "introspection"))]
pub(crate) use discovery::{Discovery, DiscoveryConfig, DiscoveryError, InvalidMetadata};
pub(crate) use http::{FetchError, client, read_body};
