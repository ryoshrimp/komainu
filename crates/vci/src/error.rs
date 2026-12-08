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
    /// Two credential configurations have the same `scope` but different Credential Types (format
    /// and `vct` or `doctype`). HAIP 1.0 section 4.3: a scope value maps to one Credential Type.
    #[error(
        "scope {scope:?} is used by credential configurations {first:?} and {second:?}, which have different credential types"
    )]
    ScopeForSeveralCredentialTypes {
        /// The shared scope value.
        scope: String,
        /// The id of the configuration that was added first.
        first: String,
        /// The id of the configuration that was added later.
        second: String,
    },
    /// `batch_size` is less than 2.
    #[error("batch_size must be 2 or more")]
    InvalidBatchSize,
    /// `credential_response_encryption` is set but `credential_request_encryption` is not
    /// (OID4VCI 1.0 section 8.2: a response can be encrypted only if the request is too).
    #[error("credential_response_encryption needs credential_request_encryption")]
    ResponseEncryptionWithoutRequestEncryption,
    /// The `enc_values` or the `alg_values` of an encryption setting is empty.
    #[error("encryption {0} must not be empty")]
    EmptyEncryptionValues(&'static str),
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
    /// The proof signing algorithm list is empty, or has a name that komainu cannot verify.
    #[error(
        "proof signing algorithms must be a non-empty list of JOSE algorithms that komainu can verify (ES256, RS256)"
    )]
    InvalidProofSigningAlgorithm,
    /// A proof signing algorithm is listed twice.
    #[error("proof signing algorithm is listed twice")]
    DuplicateProofSigningAlgorithm,
    /// `key_attestations` was set without `key_binding`.
    #[error("key attestations need key binding")]
    KeyAttestationWithoutKeyBinding,
    /// A `key_storage` or `user_authentication` list is empty, or has an empty, control-character or duplicate value.
    #[error(
        "key attestation requirement values must be non-empty, unique and have no control characters"
    )]
    InvalidKeyAttestationRequirement,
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

/// Why a [`NonceKey`](crate::NonceKey) or a nonce could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NonceError {
    /// The secret of a `NonceKey` is shorter than 32 bytes.
    #[error("nonce key must be at least 32 bytes")]
    KeyTooShort,
    /// The random number generator of the OS failed.
    #[error("the OS random number generator failed")]
    Random,
}

/// Why a proof of possession was not accepted by [`ProofVerifier`](crate::ProofVerifier).
///
/// [`error_code`](Self::error_code) is the `error` of the Credential Error Response
/// (OID4VCI §8.3.1.2). The `reason` strings are for logs and are not part of the specification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProofError {
    /// The credential configuration id is not in the metadata.
    #[error("unknown credential configuration")]
    UnknownCredentialConfiguration,
    /// The configuration has no `key_binding`, so it takes no proof.
    #[error("the credential configuration does not bind a key")]
    KeyBindingNotSupported,
    /// The proof is not acceptable.
    #[error("invalid proof: {reason}")]
    InvalidProof {
        /// What was wrong, for logs.
        reason: &'static str,
    },
    /// The `nonce` of the proof is not a valid `c_nonce`. The wallet should fetch a new one.
    #[error("invalid nonce: {reason}")]
    InvalidNonce {
        /// What was wrong, for logs.
        reason: &'static str,
    },
}

impl ProofError {
    /// The `error` value of the Credential Error Response (OID4VCI §8.3.1.2).
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::UnknownCredentialConfiguration => "unknown_credential_configuration",
            Self::KeyBindingNotSupported => "invalid_credential_request",
            Self::InvalidProof { .. } => "invalid_proof",
            Self::InvalidNonce { .. } => "invalid_nonce",
        }
    }
}

/// Why a `CredentialEndpoint` could not be built.
#[cfg(feature = "credential-endpoint")]
#[cfg_attr(docsrs, doc(cfg(feature = "credential-endpoint")))]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialEndpointError {
    /// A configuration has a format this endpoint cannot issue: `mso_mdoc` without the feature
    /// `mso-mdoc`. Holds its id.
    #[error("credential configuration {0:?} has a format this endpoint cannot issue")]
    UnsupportedFormat(String),
    /// The signer's algorithm is not in a configuration's
    /// `credential_signing_alg_values_supported`. Holds the configuration id.
    #[error("the signer's algorithm is not supported by credential configuration {0:?}")]
    SigningAlgorithmNotSupported(String),
    /// The metadata declares the Deferred Credential or the Notification Endpoint, but the
    /// builder has no `issuance_store`.
    #[error(
        "the metadata declares the Deferred Credential or the Notification Endpoint, which need an issuance store"
    )]
    MissingIssuanceStore,
    /// The builder has an `issuance_store`, but the metadata declares neither the Deferred
    /// Credential nor the Notification Endpoint.
    #[error(
        "an issuance store was given but the metadata declares neither the Deferred Credential nor the Notification Endpoint"
    )]
    UnusedIssuanceStore,
    /// The metadata declares the Notification Endpoint, but the builder has no
    /// `notification_handler`.
    #[error("the metadata declares the Notification Endpoint, which needs a notification handler")]
    MissingNotificationHandler,
    /// The builder has a `notification_handler`, but the metadata does not declare the
    /// Notification Endpoint.
    #[error(
        "a notification handler was given but the metadata does not declare the Notification Endpoint"
    )]
    UnusedNotificationHandler,
    /// A configuration uses key attestations but `key_attestation_trust` was not called. Holds
    /// its id.
    #[error("credential configuration {0:?} uses key attestations but no trust anchors were given")]
    KeyAttestationTrustMissing(String),
    /// An `mso_mdoc` configuration needs an mdoc signer and the builder has none. Holds its id.
    #[cfg(feature = "mso-mdoc")]
    #[error("mso_mdoc configuration {0} needs an mdoc signer")]
    MdocSignerMissing(String),
    /// An `mso_mdoc` configuration has no key binding (the `deviceKey` needs the holder's key).
    /// Holds its id.
    #[cfg(feature = "mso-mdoc")]
    #[error("mso_mdoc configuration {0} must require key binding")]
    MdocKeyBindingRequired(String),
    /// An `mso_mdoc` configuration lists a proof algorithm other than `ES256`. Holds its id.
    #[cfg(feature = "mso-mdoc")]
    #[error("mso_mdoc configuration {0} may only accept ES256 proofs")]
    MdocProofAlgorithmNotSupported(String),
    /// The validity given to `CredentialEndpointBuilder::mdoc_validity` is not positive.
    #[cfg(feature = "mso-mdoc")]
    #[error("mdoc validity must be positive")]
    InvalidMdocValidity,
    /// The `window` or `unit` of `issuance_time` is not positive or is more than 7 days.
    #[error("issuance_time must be more than 0 and at most 7 days")]
    InvalidIssuanceTime,
}
