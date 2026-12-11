//! HTTP Message Signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)) for resource
//! servers: the signature base, `Signature-Input` and `Signature` fields, and the
//! [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530) `Content-Digest` field.
//!
//! This module is enabled by the feature `http-signatures` of `komainu-resource-server`. The
//! only algorithm is `ecdsa-p256-sha256`.

mod base;
mod component;
mod digest;
mod error;
mod fields;
mod jwks_router;
mod jwks_uri;
mod keys;
mod layer;
mod nonce;
mod policy;
mod sign;
mod verify;

pub use base::RequestView;
pub use component::{ComponentId, SignatureAlgorithm};
pub use digest::{content_digest, verify_content_digest};
pub use error::{ConfigError, SignatureError, SigningError};
pub use jwks_router::jwks_router;
pub use jwks_uri::{JwksUriClientKeys, JwksUriClientKeysBuilder};
pub use keys::{ClientKeyResolver, KeyLookup, StaticClientKeys};
pub use komainu_jose::{JwkSet, Kid, SigningKey, VerifyingKey};
pub use layer::{HttpSignatureConfig, HttpSignatureLayer, HttpSignatureService};
pub use nonce::{InMemorySignatureNonceCache, SignatureNonceCache};
pub use policy::RequestPolicy;
pub use sign::{
    DEFAULT_LABEL, FAPI2_REQUEST_TAG, FAPI2_RESPONSE_TAG, RequestSigner, ResponseSigner,
};
pub use verify::{RequestVerifier, VerifiedSignature};
