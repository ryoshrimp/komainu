/// An invalid [`JwtVerifierBuilder`](super::JwtVerifierBuilder) setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    /// The issuer is empty.
    #[error("issuer must not be empty")]
    EmptyIssuer,
    /// The resource is empty.
    #[error("resource must not be empty")]
    EmptyResource,
    /// No algorithm was given.
    #[error("at least one algorithm must be allowed")]
    NoAlgorithms,
    /// The static key set has no key of an allowed algorithm.
    #[error("the static key set has no key of an allowed algorithm")]
    NoUsableStaticKey,
    /// A URL breaks the rules. `field` is "issuer" or "jwks_uri".
    #[error("invalid {field}: {reason}")]
    InvalidUrl {
        /// Which setting.
        field: &'static str,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// A number or duration is out of range. `name` is the setter's name.
    #[error("invalid setting: {name}")]
    InvalidSetting {
        /// The setter's name, e.g. "leeway".
        name: &'static str,
    },
    /// The HTTP client could not be built.
    #[error("failed to build HTTP client: {0}")]
    HttpClient(String),
}
