#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod encoding;
mod status;

pub use encoding::{Bits, EncodingError, MAX_LEN, StatusList};
pub use status::Status;
