//! What a request signature must satisfy.

use std::time::Duration;

use super::component::ComponentId;
use super::error::ConfigError;
use super::sign::{FAPI2_REQUEST_TAG, check_label, check_tag};

/// What a request signature must satisfy, in addition to RFC 9421.
#[derive(Debug, Clone)]
pub struct RequestPolicy {
    pub(super) label: Option<String>,
    pub(super) tag: Option<String>,
    pub(super) required: Vec<ComponentId>,
    pub(super) dpop_when_present: bool,
    pub(super) content_digest_with_body: bool,
    pub(super) created_leeway: Duration,
}

impl RequestPolicy {
    /// RFC 9421 alone: any label (one signature), no tag, no required component, a
    /// `created` within 60 seconds.
    pub fn new() -> Self {
        Self {
            label: None,
            tag: None,
            required: Vec::new(),
            dpop_when_present: false,
            content_digest_with_body: false,
            created_leeway: Duration::from_secs(60),
        }
    }

    /// FAPI 2.0 Http Signatures §5.3.1.2: tag `fapi-2-request`; `@method`, `@target-uri` and
    /// `authorization` required; `dpop` required when the request has a `DPoP` header;
    /// `content-digest` required when the request has a body; `created` within 60 seconds.
    pub fn fapi2() -> Self {
        let mut policy = Self::new();
        policy.tag = Some(FAPI2_REQUEST_TAG.to_owned());
        for name in ["@method", "@target-uri", "authorization"] {
            policy
                .required
                .push(ComponentId::new(name).expect("a fixed valid name"));
        }
        policy.dpop_when_present = true;
        policy.content_digest_with_body = true;
        policy
    }

    /// Uses only the signature with this label.
    ///
    /// # Errors
    /// `ConfigError::InvalidLabel` unless `label` is an sf-key.
    pub fn with_label(mut self, label: &str) -> Result<Self, ConfigError> {
        check_label(label)?;
        self.label = Some(label.to_owned());
        Ok(self)
    }

    /// Requires `tag` to be this value, and picks the signature by it.
    ///
    /// # Errors
    /// `ConfigError::InvalidTag` for an empty tag or one outside visible ASCII and space.
    pub fn with_tag(mut self, tag: &str) -> Result<Self, ConfigError> {
        check_tag(tag)?;
        self.tag = Some(tag.to_owned());
        Ok(self)
    }

    /// Requires the signature to cover `component`. Adding the same one twice keeps one.
    #[must_use]
    pub fn with_required_component(mut self, component: ComponentId) -> Self {
        if !self.required.contains(&component) {
            self.required.push(component);
        }
        self
    }

    /// Requires `dpop` to be covered when the request has a `DPoP` header.
    #[must_use]
    pub fn require_dpop_when_present(mut self, require: bool) -> Self {
        self.dpop_when_present = require;
        self
    }

    /// Requires `content-digest` to be covered when the request has a body.
    #[must_use]
    pub fn require_content_digest_with_body(mut self, require: bool) -> Self {
        self.content_digest_with_body = require;
        self
    }

    /// How far `created` may be from now, either way. Default 60 seconds.
    ///
    /// # Errors
    /// `ConfigError::OutOfRange("created leeway")` unless 1 to 600 seconds, both included.
    pub fn with_created_leeway(mut self, leeway: Duration) -> Result<Self, ConfigError> {
        if leeway < Duration::from_secs(1) || leeway > Duration::from_secs(600) {
            return Err(ConfigError::OutOfRange("created leeway"));
        }
        self.created_leeway = leeway;
        Ok(self)
    }
}

impl Default for RequestPolicy {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builders_validate() {
        assert!(matches!(
            RequestPolicy::new().with_label("Bad"),
            Err(ConfigError::InvalidLabel)
        ));
        assert!(matches!(
            RequestPolicy::new().with_tag(""),
            Err(ConfigError::InvalidTag)
        ));
        for secs in [0, 601] {
            assert_eq!(
                RequestPolicy::new()
                    .with_created_leeway(Duration::from_secs(secs))
                    .unwrap_err(),
                ConfigError::OutOfRange("created leeway")
            );
        }
        for secs in [1, 600] {
            assert!(
                RequestPolicy::new()
                    .with_created_leeway(Duration::from_secs(secs))
                    .is_ok()
            );
        }
    }

    #[test]
    fn required_components_are_deduplicated() {
        let id = ComponentId::new("@method").unwrap();
        let policy = RequestPolicy::new()
            .with_required_component(id.clone())
            .with_required_component(id);
        assert_eq!(policy.required.len(), 1);
        assert_eq!(RequestPolicy::fapi2().required.len(), 3);
    }
}
