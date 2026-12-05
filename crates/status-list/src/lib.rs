#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod encoding;
mod signer;
mod status;
mod token;

pub use encoding::{Bits, EncodingError, MAX_LEN, StatusList};
pub use signer::{BoxFuture, KeySigner, SignerError, StatusListSigner};
pub use status::Status;
pub use token::{TokenClaims, TokenError, TokenFormat, build_cwt, build_jwt};
