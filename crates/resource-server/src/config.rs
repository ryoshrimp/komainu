use crate::{Challenge, ProtectedResourceMetadata};

const DEFAULT_MAX_FORM_BYTES: usize = 16 * 1024;

/// Settings of [`BearerLayer`](crate::BearerLayer).
#[derive(Debug, Clone)]
pub struct BearerConfig {
    resource: String,
    challenge: Challenge,
    allow_form_body: bool,
    max_form_bytes: usize,
    metadata: Option<ProtectedResourceMetadata>,
    #[cfg(feature = "dpop")]
    dpop: Option<crate::DpopConfig>,
    #[cfg(feature = "mtls")]
    mtls: Option<crate::MtlsConfig>,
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
    /// The metadata's `resource` differs from this config's Resource URI.
    #[error("metadata resource does not match the configured resource")]
    MetadataResourceMismatch,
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
            metadata: None,
            #[cfg(feature = "dpop")]
            dpop: None,
            #[cfg(feature = "mtls")]
            mtls: None,
        })
    }

    /// Sets the challenge (realm, scope, `resource_metadata`) of the error responses.
    ///
    /// When metadata was set with [`with_metadata`](Self::with_metadata), its `resource_metadata`
    /// URL replaces the one of `challenge`.
    pub fn with_challenge(mut self, challenge: Challenge) -> Self {
        self.challenge = challenge;
        self.sync_challenge();
        self
    }

    /// Allows the token in an `application/x-www-form-urlencoded` body (RFC 6750 §2.2).
    pub fn allow_form_body(mut self, allow: bool) -> Self {
        self.allow_form_body = allow;
        if let Some(m) = &mut self.metadata {
            m.set_form_body_method(allow);
        }
        self
    }

    /// Sets the protected resource metadata (RFC 9728) of this resource server.
    ///
    /// The challenge's `resource_metadata` becomes `metadata.well_known_url()` (the realm and the
    /// scope are kept), also after a later [`with_challenge`](Self::with_challenge), and
    /// `bearer_methods_supported` follows [`allow_form_body`](Self::allow_form_body). A second
    /// call replaces the first.
    ///
    /// # Errors
    ///
    /// Returns [`BearerConfigError::MetadataResourceMismatch`] when `metadata.resource()` differs
    /// byte for byte from [`resource`](Self::resource).
    pub fn with_metadata(
        mut self,
        mut metadata: ProtectedResourceMetadata,
    ) -> Result<Self, BearerConfigError> {
        if metadata.resource() != self.resource {
            return Err(BearerConfigError::MetadataResourceMismatch);
        }
        metadata.set_form_body_method(self.allow_form_body);
        self.metadata = Some(metadata);
        self.sync_challenge();
        Ok(self)
    }

    /// Enables DPoP (RFC 9449) as `dpop` says.
    ///
    /// The challenge gets the `DPoP` scheme and the metadata gets
    /// `dpop_signing_alg_values_supported` (and `dpop_bound_access_tokens_required` for
    /// [`DpopMode::Required`](crate::DpopMode::Required)), whether
    /// [`with_challenge`](Self::with_challenge) and [`with_metadata`](Self::with_metadata) are
    /// called before or after. A second call replaces the first.
    #[cfg(feature = "dpop")]
    #[cfg_attr(docsrs, doc(cfg(feature = "dpop")))]
    pub fn with_dpop(mut self, dpop: crate::DpopConfig) -> Self {
        self.dpop = Some(dpop);
        self.sync_challenge();
        self
    }

    /// The settings set with [`with_dpop`](Self::with_dpop), if any.
    #[cfg(feature = "dpop")]
    #[cfg_attr(docsrs, doc(cfg(feature = "dpop")))]
    pub fn dpop(&self) -> Option<&crate::DpopConfig> {
        self.dpop.as_ref()
    }

    /// Accepts access tokens that are bound to a client certificate (RFC 8705 §3), as `mtls`
    /// says.
    ///
    /// A Bearer token with `cnf.x5t#S256` passes only when the `Client-Cert` header of a trusted
    /// proxy (RFC 9440) holds the certificate with that thumbprint. A different, missing or
    /// malformed certificate, a repeated header, and a request that does not come from a trusted
    /// proxy are all `401 invalid_token`. The layer removes `Client-Cert` and
    /// `Client-Cert-Chain` from requests that do not come from a trusted proxy, so the inner
    /// service never sees a forged header. See [`MtlsConfig`](crate::MtlsConfig) for what the
    /// proxy and the service must do.
    ///
    /// The metadata gets `tls_client_certificate_bound_access_tokens`, whether
    /// [`with_metadata`](Self::with_metadata) is called before or after. A second call replaces
    /// the first. Without this call a token with `cnf` is rejected as a Bearer token.
    ///
    /// `DpopMode::Required` rejects every Bearer credential, a certificate-bound token too. To
    /// accept both kinds of tokens, use `DpopMode::Allowed` and `MtlsMode::Required`: a
    /// DPoP-bound token passes with a proof, a certificate-bound token passes as Bearer, and a
    /// Bearer token without `cnf` is refused.
    #[cfg(feature = "mtls")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mtls")))]
    pub fn with_mtls(mut self, mtls: crate::MtlsConfig) -> Self {
        self.mtls = Some(mtls);
        self.sync_challenge();
        self
    }

    /// The settings set with [`with_mtls`](Self::with_mtls), if any.
    #[cfg(feature = "mtls")]
    #[cfg_attr(docsrs, doc(cfg(feature = "mtls")))]
    pub fn mtls(&self) -> Option<&crate::MtlsConfig> {
        self.mtls.as_ref()
    }

    /// The metadata set with [`with_metadata`](Self::with_metadata), if any.
    pub fn metadata(&self) -> Option<&ProtectedResourceMetadata> {
        self.metadata.as_ref()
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

    fn sync_challenge(&mut self) {
        if let Some(m) = &self.metadata {
            // The URL was derived from a validated resource, so it passes the challenge's check.
            self.challenge = std::mem::take(&mut self.challenge)
                .with_resource_metadata(m.well_known_url())
                .expect("well-known URL of a validated resource is a valid resource_metadata");
        }
        #[cfg(feature = "dpop")]
        {
            let mode = self
                .dpop
                .as_ref()
                .map_or(crate::DpopMode::Disabled, |d| d.mode());
            self.challenge.dpop = mode;
            if let Some(m) = &mut self.metadata {
                m.set_dpop(mode);
            }
        }
        #[cfg(feature = "mtls")]
        {
            let on = self.mtls.is_some();
            if let Some(m) = &mut self.metadata {
                m.set_mtls(on);
            }
        }
    }

    pub(crate) fn form_body_allowed(&self) -> bool {
        self.allow_form_body
    }

    pub(crate) fn max_form_bytes(&self) -> usize {
        self.max_form_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BearerError;
    use url::Url;

    const WK: &str = "https://api.example/.well-known/oauth-protected-resource/mcp";

    fn meta() -> ProtectedResourceMetadata {
        ProtectedResourceMetadata::new("https://api.example/mcp").unwrap()
    }

    fn config() -> BearerConfig {
        BearerConfig::new("https://api.example/mcp").unwrap()
    }

    fn header(c: &BearerConfig) -> String {
        c.challenge()
            .header_value(&BearerError::Missing)
            .to_str()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn mismatch() {
        let m = ProtectedResourceMetadata::new("https://api.example/mcp/").unwrap();
        assert_eq!(
            config().with_metadata(m).unwrap_err(),
            BearerConfigError::MetadataResourceMismatch
        );
    }

    #[test]
    fn challenge_gets_metadata_url() {
        let c = config().with_metadata(meta()).unwrap();
        assert_eq!(header(&c), format!("Bearer resource_metadata=\"{WK}\""));
        assert!(config().metadata().is_none());
    }

    #[test]
    fn realm_is_kept_in_either_order() {
        let ch = Challenge::new().with_realm("api").unwrap();
        let want = format!("Bearer realm=\"api\", resource_metadata=\"{WK}\"");
        let a = config()
            .with_challenge(ch.clone())
            .with_metadata(meta())
            .unwrap();
        let b = config().with_metadata(meta()).unwrap().with_challenge(ch);
        assert_eq!(header(&a), want);
        assert_eq!(header(&b), want);
    }

    #[test]
    fn scope_is_kept_in_either_order() {
        let ch = Challenge::new().with_scope(["mcp"]).unwrap();
        let want = format!("Bearer scope=\"mcp\", resource_metadata=\"{WK}\"");
        let a = config()
            .with_challenge(ch.clone())
            .with_metadata(meta())
            .unwrap();
        let b = config().with_metadata(meta()).unwrap().with_challenge(ch);
        assert_eq!(header(&a), want);
        assert_eq!(header(&b), want);
    }

    #[test]
    fn metadata_url_wins_over_later_challenge() {
        let other = Challenge::new()
            .with_resource_metadata(Url::parse("https://other.example/m").unwrap())
            .unwrap();
        let c = config()
            .with_metadata(meta())
            .unwrap()
            .with_challenge(other);
        assert_eq!(header(&c), format!("Bearer resource_metadata=\"{WK}\""));
    }

    #[test]
    fn form_body_method_in_either_order() {
        let a = config()
            .allow_form_body(true)
            .with_metadata(meta())
            .unwrap();
        let b = config()
            .with_metadata(meta())
            .unwrap()
            .allow_form_body(true);
        for c in [a, b] {
            assert_eq!(
                c.metadata().unwrap().bearer_methods_supported(),
                ["header", "body"]
            );
        }
        let c = config()
            .with_metadata(meta())
            .unwrap()
            .allow_form_body(true)
            .allow_form_body(false);
        assert_eq!(c.metadata().unwrap().bearer_methods_supported(), ["header"]);
    }

    #[test]
    fn second_metadata_replaces_first() {
        let first = meta().with_resource_name("one").unwrap();
        let second = meta().with_resource_name("two").unwrap();
        let c = config()
            .with_metadata(first)
            .unwrap()
            .with_metadata(second)
            .unwrap();
        assert_eq!(c.metadata().unwrap().resource_name(), Some("two"));
        assert_eq!(header(&c), format!("Bearer resource_metadata=\"{WK}\""));
    }
}
