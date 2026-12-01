//! Where the introspection endpoint is.

use super::error::{IntrospectionError, from_discovery};
use crate::remote::Discovery;

/// Finds the endpoint URL: the setting itself, or the one in the issuer's metadata.
pub(crate) enum EndpointResolver {
    Fixed(String),
    Discover(Box<Discovery>),
}

impl EndpointResolver {
    /// The endpoint URL.
    pub(crate) async fn endpoint(&self) -> Result<String, IntrospectionError> {
        match self {
            Self::Fixed(url) => Ok(url.clone()),
            Self::Discover(d) => d
                .get()
                .await
                .map_err(|e| from_discovery(d.metadata_url(), e)),
        }
    }
}
