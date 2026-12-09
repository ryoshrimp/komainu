#![doc = include_str!("../README.md")]
#![deny(missing_docs)]

mod builder;
mod disclosure;
mod error;
mod pointer;
mod random;
mod sd_jwt;
pub mod vc;

pub use builder::{Decoys, SdJwtBuilder};
pub use disclosure::Disclosure;
pub use error::SdJwtError;
pub use sd_jwt::{SdJwt, UnsignedSdJwt};

/// The value of `_sd_alg` that this crate writes (RFC 9901 §4.1.1).
pub const SD_ALG: &str = "sha-256";

/// base64url without padding.
pub(crate) fn b64(input: impl AsRef<[u8]>) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(input)
}
