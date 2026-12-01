//! What the verification methods share: the HTTP client, bounded body reading and the RFC 8414
//! metadata discovery.

mod discovery;
mod http;

pub(crate) use discovery::{Discovery, DiscoveryConfig, DiscoveryError, InvalidMetadata};
pub(crate) use http::{FetchError, client, read_body};
