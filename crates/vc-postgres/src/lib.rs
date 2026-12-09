#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(feature = "vci")]
mod issuance;
#[cfg(any(feature = "vci", feature = "status-list"))]
mod migrations;
#[cfg(feature = "vci")]
mod offer;
#[cfg(feature = "status-list")]
mod status_list;

#[cfg(feature = "vci")]
#[cfg_attr(docsrs, doc(cfg(feature = "vci")))]
pub use issuance::PostgresIssuanceStore;
#[cfg(feature = "vci")]
#[cfg_attr(docsrs, doc(cfg(feature = "vci")))]
pub use offer::PostgresCredentialOfferStore;
#[cfg(feature = "status-list")]
#[cfg_attr(docsrs, doc(cfg(feature = "status-list")))]
pub use status_list::PostgresStatusListStore;
