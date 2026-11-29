use crate::Challenge;

const DEFAULT_MAX_FORM_BYTES: usize = 16 * 1024;

/// Settings of [`BearerLayer`](crate::BearerLayer).
#[derive(Debug, Clone)]
pub struct BearerConfig {
    resource: String,
    challenge: Challenge,
    allow_form_body: bool,
    max_form_bytes: usize,
}

/// An invalid [`BearerConfig`] value.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum BearerConfigError {
    /// The Resource URI is empty.
    #[error("resource must not be empty")]
    EmptyResource,
    /// The form body limit is 0.
    #[error("max_form_bytes must be at least 1")]
    ZeroMaxFormBytes,
}

impl BearerConfig {
    /// `resource` is this resource server's Resource URI, compared byte for byte with the
    /// token's audiences. Errors when it is empty.
    ///
    /// The form body is off and its limit is 16 KiB by default.
    pub fn new(resource: impl Into<String>) -> Result<Self, BearerConfigError> {
        let resource = resource.into();
        if resource.is_empty() {
            return Err(BearerConfigError::EmptyResource);
        }
        Ok(Self {
            resource,
            challenge: Challenge::new(),
            allow_form_body: false,
            max_form_bytes: DEFAULT_MAX_FORM_BYTES,
        })
    }

    /// Sets the challenge (realm, `resource_metadata`) of the error responses.
    pub fn with_challenge(mut self, challenge: Challenge) -> Self {
        self.challenge = challenge;
        self
    }

    /// Allows the token in an `application/x-www-form-urlencoded` body (RFC 6750 §2.2).
    pub fn allow_form_body(mut self, allow: bool) -> Self {
        self.allow_form_body = allow;
        self
    }

    /// Sets the largest form body that is read. Errors when `bytes` is 0.
    pub fn with_max_form_bytes(mut self, bytes: usize) -> Result<Self, BearerConfigError> {
        if bytes == 0 {
            return Err(BearerConfigError::ZeroMaxFormBytes);
        }
        self.max_form_bytes = bytes;
        Ok(self)
    }

    /// The Resource URI of this resource server.
    pub fn resource(&self) -> &str {
        &self.resource
    }

    /// The challenge of the error responses.
    pub fn challenge(&self) -> &Challenge {
        &self.challenge
    }

    pub(crate) fn form_body_allowed(&self) -> bool {
        self.allow_form_body
    }

    pub(crate) fn max_form_bytes(&self) -> usize {
        self.max_form_bytes
    }
}
