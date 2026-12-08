#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod credential;
mod jwt_vc_issuer;
mod metadata;
mod nonce;
mod offer;
#[cfg(feature = "status-list")]
mod status_list;

pub use credential::credential_router;
pub use jwt_vc_issuer::jwt_vc_issuer_router;
pub use komainu_resource_server::BearerLayer;
pub use metadata::metadata_router;
pub use nonce::nonce_router;
pub use offer::credential_offer_router;
#[cfg(feature = "status-list")]
#[cfg_attr(docsrs, doc(cfg(feature = "status-list")))]
pub use status_list::status_list_router;
