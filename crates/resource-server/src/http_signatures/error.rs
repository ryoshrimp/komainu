//! Error types of the HTTP message signature code.

/// Why a signature was not accepted. The `Display` never contains header values or
/// signature bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SignatureError {
    /// No `Signature-Input` or `Signature`, or no signature that the policy can use.
    #[error("no usable signature")]
    MissingSignature,
    /// More than one signature fits the policy.
    #[error("more than one signature fits the policy")]
    AmbiguousSignature,
    /// A header or a value is not in the form RFC 9421 or RFC 9530 requires. The text names it.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// The policy requires this component (its serialized form) and the signature lacks it.
    #[error("signature does not cover {0}")]
    MissingComponent(String),
    /// The signature covers a component that is not supported.
    #[error("unsupported component {0}")]
    UnsupportedComponent(String),
    /// The signature covers a component that the message does not have.
    #[error("component {0} is not in the message")]
    ComponentNotFound(String),
    /// The same component appears twice in the signature.
    #[error("component {0} is covered twice")]
    DuplicateComponent(String),
    /// `created` is missing, not an integer, or outside the window; or `expires` has passed.
    #[error("signature time is not acceptable")]
    InvalidTime,
    /// `tag` is not the one the policy requires.
    #[error("signature tag does not match")]
    TagMismatch,
    /// `alg` is not `ecdsa-p256-sha256`, or the key is not a P-256 key.
    #[error("unsupported algorithm")]
    UnsupportedAlgorithm,
    /// No key of the client matches.
    #[error("no matching key")]
    UnknownKey,
    /// The signature does not verify.
    #[error("invalid signature")]
    InvalidSignature,
    /// `Content-Digest` does not match the body.
    #[error("content digest does not match the body")]
    DigestMismatch,
    /// `Content-Digest` has no `sha-256` member.
    #[error("no supported content digest algorithm")]
    UnsupportedDigest,
    /// The `nonce` was already used.
    #[error("signature nonce was already used")]
    Replay,
    /// Resolving the key or recording the nonce failed. The text is the cause.
    #[error("signature check unavailable: {0}")]
    Unavailable(String),
}

/// Why a message could not be signed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SigningError {
    /// A component to cover is not in the message (its serialized form).
    #[error("component {0} is not in the message")]
    ComponentNotFound(String),
    /// The message already has a signature with this label.
    #[error("label {0} is already used")]
    LabelInUse(String),
    /// An existing `Signature-Input` or `Signature` header is not a Dictionary.
    #[error("malformed {0}")]
    Malformed(&'static str),
    /// The key failed to sign.
    #[error("signing failed")]
    Signing,
}

/// An invalid setting.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// A component identifier is not acceptable. The text says why.
    #[error("invalid component: {0}")]
    InvalidComponent(&'static str),
    /// A label is not an sf-key (RFC 9651 §3.2: `lcalpha` or `*`, then `lcalpha`, digits, `_`, `-`, `.`, `*`).
    #[error("invalid label")]
    InvalidLabel,
    /// A tag is empty or has characters outside visible ASCII and space.
    #[error("invalid tag")]
    InvalidTag,
    /// The signing key is not an ES256 key.
    #[error("the signing key must be an ES256 key")]
    UnsupportedKey,
    /// The signing key has no `kid` (it becomes `keyid`).
    #[error("the signing key must have a kid")]
    MissingKid,
    /// A duration or a size is out of range. The text names the setting.
    #[error("{0} is out of range")]
    OutOfRange(&'static str),
    /// An origin or a URL is not acceptable. The text says why.
    #[error("invalid url: {0}")]
    InvalidUrl(&'static str),
}
