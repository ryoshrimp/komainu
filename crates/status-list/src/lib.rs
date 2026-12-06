#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod check;
mod encoding;
mod error;
mod manager;
mod memory;
#[cfg(feature = "postgres")]
mod postgres;
#[cfg(feature = "axum")]
mod router;
mod signer;
mod status;
mod store;
mod token;

pub use check::{
    CheckError, StatusListChecker, StatusListFetchError, StatusListFetcher, StatusListRef,
};
pub use encoding::{Bits, EncodingError, MAX_LEN, StatusList};
pub use error::{ConfigError, StatusListError};
pub use manager::{
    Clock, SignedToken, StatusListConfig, StatusListManager, StatusListManagerBuilder,
    StatusReference, SystemClock,
};
pub use memory::MemoryStore;
#[cfg(feature = "postgres")]
#[cfg_attr(docsrs, doc(cfg(feature = "postgres")))]
pub use postgres::PostgresStore;
pub use signer::{BoxFuture, KeySigner, SignerError, StatusListSigner};
pub use status::Status;
pub use store::{
    Allocation, Entry, EntryContext, EntryQuery, ListId, ListInfo, NewList, SetOutcome, Snapshot,
    StatusListStore, StoreError,
};
pub use token::{TokenClaims, TokenError, TokenFormat, build_cwt, build_jwt};
