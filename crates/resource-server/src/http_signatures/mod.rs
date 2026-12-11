//! HTTP Message Signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)) for resource
//! servers: the signature base, `Signature-Input` and `Signature` fields, and the
//! [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530) `Content-Digest` field.
//!
//! This module is enabled by the feature `http-signatures` of `komainu-resource-server`. The
//! only algorithm is `ecdsa-p256-sha256`.

#[allow(
    dead_code,
    reason = "used by the verifier and the signers (later tasks)"
)]
mod base;
#[allow(
    dead_code,
    reason = "used by the verifier and the signers (later tasks)"
)]
mod component;
mod digest;
mod error;
#[allow(
    dead_code,
    reason = "used by the verifier and the signers (later tasks)"
)]
mod fields;

pub use base::RequestView;
pub use component::{ComponentId, SignatureAlgorithm};
pub use digest::{content_digest, verify_content_digest};
pub use error::{ConfigError, SignatureError, SigningError};
pub use komainu_jose::{JwkSet, Kid, SigningKey, VerifyingKey};
