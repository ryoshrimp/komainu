//! Errors of the Credential Issuer metadata.

/// Why `CredentialIssuerMetadata` could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MetadataError {
    /// The `credential_issuer` is not acceptable.
    #[error(
        "credential_issuer must be an https URL (http only for loopback) in canonical form, without query, fragment, userinfo or path segments starting with ':' or '*'"
    )]
    InvalidCredentialIssuer,
    /// An authorization server identifier is not acceptable.
    #[error(
        "authorization server must be an https URL (http only for loopback) in canonical form, without query, fragment, userinfo or path segments starting with ':' or '*'"
    )]
    InvalidAuthorizationServer,
    /// The same authorization server was added twice.
    #[error("authorization server is listed twice")]
    DuplicateAuthorizationServer,
    /// A display object of the issuer is not acceptable.
    #[error("issuer display: {0}")]
    InvalidDisplay(#[source] DisplayError),
    /// No credential configuration was added.
    #[error("at least one credential configuration is required")]
    NoCredentialConfiguration,
    /// A credential configuration id is empty or has a control character.
    #[error("credential configuration id must be non-empty and have no control characters")]
    InvalidConfigurationId,
    /// The same credential configuration id was used twice.
    #[error("credential configuration id {0:?} is used twice")]
    DuplicateConfigurationId(String),
    /// A credential configuration is not acceptable.
    #[error("credential configuration {id:?}: {source}")]
    InvalidConfiguration {
        /// The id of the configuration.
        id: String,
        /// What is wrong with it.
        #[source]
        source: ConfigurationError,
    },
}

/// Why a `CredentialConfiguration` is not acceptable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigurationError {
    /// The `vct` is empty or has a control character.
    #[error("vct must be non-empty and have no control characters")]
    InvalidVct,
    /// The `doctype` is empty or has a control character.
    #[error("doctype must be non-empty and have no control characters")]
    InvalidDoctype,
    /// The `scope` is not an RFC 6749 scope-token.
    #[error("scope must be a non-empty scope-token")]
    InvalidScope,
    /// The signing algorithm list is empty, or has a value that is not valid for the format.
    #[error(
        "credential signing algorithms must be a non-empty list of JOSE names (dc+sd-jwt) or COSE identifiers (mso_mdoc)"
    )]
    InvalidSigningAlgorithm,
    /// A signing algorithm is listed twice.
    #[error("credential signing algorithm is listed twice")]
    DuplicateSigningAlgorithm,
    /// The proof signing algorithm list is empty, or has an invalid JOSE name.
    #[error("proof signing algorithms must be a non-empty list of asymmetric JOSE algorithm names")]
    InvalidProofSigningAlgorithm,
    /// A proof signing algorithm is listed twice.
    #[error("proof signing algorithm is listed twice")]
    DuplicateProofSigningAlgorithm,
    /// A claim path is empty, or for `mso_mdoc` does not start with a namespace and a name.
    #[error("claim path is empty, or does not start with two names for mso_mdoc")]
    InvalidClaimPath,
    /// The same claim path is described twice.
    #[error("claim path is described twice")]
    DuplicateClaimPath,
    /// A claim path contradicts an earlier one.
    #[error("claim path contradicts an earlier claim path")]
    ContradictoryClaimPath,
    /// A display of the configuration or of one of its claims.
    #[error("display: {0}")]
    InvalidDisplay(#[source] DisplayError),
}

/// Why a display object is not acceptable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DisplayError {
    /// A name, description or alternative text is empty or has a control character.
    #[error("text must be non-empty and have no control characters")]
    InvalidText,
    /// A locale is not a BCP 47 language tag of alphanumeric subtags of 1 to 8 characters.
    #[error("locale must be subtags of 1 to 8 ASCII alphanumerics joined by '-'")]
    InvalidLocale,
    /// Two display objects of the same list have the same locale.
    #[error("locale is used by two display objects of the same list")]
    DuplicateLocale,
    /// An image URI is neither an https URL nor a data URL.
    #[error("image URI must be an https URL or a data URL")]
    InvalidImageUri,
    /// A color is empty or has a control character.
    #[error("color must be non-empty and have no control characters")]
    InvalidColor,
}

/// Why `JwtVcIssuerMetadata` could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum IssuerMetadataError {
    /// The issuer identifier is not acceptable.
    #[error(
        "issuer must be an https URL in canonical form, without query, fragment, userinfo or path segments starting with ':' or '*'"
    )]
    InvalidIssuer,
    /// The `jwks_uri` is not acceptable.
    #[error("jwks_uri must be an https URL without fragment or userinfo")]
    InvalidJwksUri,
    /// The JWK Set has no key.
    #[error("jwks must have at least one key")]
    EmptyJwks,
}
