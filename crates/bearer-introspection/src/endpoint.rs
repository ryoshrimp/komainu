//! Where the introspection endpoint is.

use crate::error::IntrospectionError;

/// Finds the endpoint URL. Only [`Fixed`](Self::Fixed) works for now.
pub(crate) enum EndpointResolver {
    Fixed(String),
    Discover(Box<Discovery>),
}

pub(crate) struct Discovery {
    pub(crate) metadata_url: String,
}

impl EndpointResolver {
    /// The endpoint URL.
    pub(crate) async fn endpoint(&self) -> Result<String, IntrospectionError> {
        match self {
            Self::Fixed(url) => Ok(url.clone()),
            Self::Discover(d) => Err(IntrospectionError::Unavailable {
                url: d.metadata_url.clone(),
            }),
        }
    }
}
