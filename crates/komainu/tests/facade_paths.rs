//! Every crate the facade's features pull in is reachable as `komainu::<name>`.

#![allow(unused_imports)]

use komainu::adapter_postgres::PgUnitOfWorkFactory;
use komainu::adapter_reqwest::ReqwestJwksFetcher;
use komainu::adapter_std::SystemClock;
use komainu::application::RequestContext;
use komainu::cose::CoseSign1;
use komainu::domain::Secret;
use komainu::http::HttpConfig;
use komainu::jose::SigningKey;
use komainu::mdoc::IssuerSigned;
use komainu::resource_server::BearerLayer;
use komainu::sd_jwt::SdJwt;
use komainu::status_list::StatusListManager;
use komainu::vc_http::credential_router;
use komainu::vc_postgres::{
    PostgresCredentialOfferStore, PostgresIssuanceStore, PostgresStatusListStore,
};
use komainu::vci::CredentialEndpoint;

#[test]
fn facade_paths_compile() {}
