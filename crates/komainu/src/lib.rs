//! An embeddable OAuth 2.0 authorization server.
//!
//! `komainu` re-exports the komainu crates behind features and provides
//! [`KomainuBuilder`], which wires a store, an authenticator and the browser screens into
//! a [`Komainu`]: the use case services and an axum `Router`.
//!
//! # Features
//!
//! | Feature | Enables |
//! |---|---|
//! | `std` (default) | [`adapter_std`]: system clock, OS randomness, Argon2id hasher; builder defaults |
//! | `postgres` (default) | [`adapter_postgres`]: the PostgreSQL store; with `vci`, also `vc_postgres` (`komainu-vc-postgres`: the PostgreSQL stores of the Credential Issuer, and with `status-list` the Status List store) |
//! | `http` (default) | [`http`]: the axum router and the screens; [`Komainu::router`]; [`resource_server`]: Bearer token helpers and protected resource metadata (without the `jwt` and `introspection` verifiers) |
//! | `reqwest` (default) | [`adapter_reqwest`]: SSRF-safe fetchers of `jwks_uri`, client ID metadata documents and Status List Tokens; the builder's default fetchers |
//! | `vci` | `vci` (`komainu-vci`: Credential Issuer metadata, Nonce Endpoint, Credential Endpoint for SD-JWT VC, the Deferred Credential and Notification Endpoints, and the Credential Offer with its QR code), `vc_http` (`komainu-vc-http`: their axum routers), `sd_jwt` (`komainu-sd-jwt`) and [`resource_server`] |
//! | `http-signatures` | [`resource_server`]`::http_signatures` (`komainu-resource-server`'s `http-signatures`): HTTP Message Signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)) for the API of the same process, with `HttpSignatureLayer`. It pulls in `reqwest` for `JwksUriClientKeys`, even without the feature `reqwest` |
//! | `status-list` | `status_list`: `komainu-status-list` (Token Status List, draft-ietf-oauth-status-list-21), and `CredentialEndpointBuilder::status_list` of `vci` |
//! | `mdoc` | `mso_mdoc` Credentials (ISO/IEC 18013-5 mdoc): `mdoc` (`komainu-mdoc`) and `cose` (`komainu-cose`), with `vci`; `StoreCredentialSigner::mdoc` |
//! | `test-util` | [`jose`]`::x509::test_util`: a throwaway CA for tests and examples |
//!
//! The router is built for axum 0.8; add `axum = "0.8"` to your own dependencies to merge or
//! nest it. komainu does not re-export axum.
//!
//! # Signing keys
//!
//! When `ApplicationConfig::signing` is set, give the builder a [`KeySealer`] with
//! [`KomainuBuilder::key_sealer`]. The router then serves `GET /jwks` and the metadata has a
//! `jwks_uri`. `build` creates no keys: call `rotate_due` at startup and periodically, for
//! example every hour.
//!
//! ```no_run
//! # async fn rotate(komainu: &komainu::Komainu) -> Result<(), Box<dyn std::error::Error>> {
//! use komainu::application::RequestContext;
//!
//! if let Some(signing_keys) = komainu.signing_keys() {
//!     let ctx = RequestContext { request_id: "rotation".to_owned(), client_ip: None, client_certificate: None };
//!     let report = signing_keys.rotate_due(&ctx).await?;
//! # let _ = report;
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Example
//!
//! ```no_run
//! # #[cfg(all(feature = "http", feature = "postgres", feature = "std"))]
//! # mod demo {
//! use komainu::adapter_postgres::{PgStoreConfig, PgUnitOfWorkFactory, connect, migrate};
//! use komainu::domain::Secret;
//! use komainu::http::HttpConfig;
//! use komainu::Komainu;
//!
//! # pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let config = PgStoreConfig::new(Secret::new(std::env::var("DATABASE_URL")?));
//! let pool = connect(&config).await?;
//! migrate(&pool).await?;
//! let komainu = Komainu::builder()
//!     .store(PgUnitOfWorkFactory::new(pool))
//!     .http_config(HttpConfig::new("https://auth.example.com")?)
//!     .build()?;
//! let router = komainu.router();
//! # let _ = router;
//! # Ok(())
//! # }
//! # }
//! ```

#![cfg_attr(docsrs, feature(doc_cfg))]

mod builder;
#[cfg(feature = "vci")]
mod credential_signer;
#[cfg(feature = "vci")]
mod request_decryption;

pub use komainu_application as application;
pub use komainu_domain as domain;
pub use komainu_jose as jose;

#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub use komainu_adapter_std as adapter_std;

#[cfg(feature = "postgres")]
#[cfg_attr(docsrs, doc(cfg(feature = "postgres")))]
pub use komainu_adapter_postgres as adapter_postgres;

// `postgres` enables `komainu-vc-postgres`, which has no types without `vci`; it is
// re-exported as `vc_postgres` only when both are on. This keeps the dependency used otherwise.
#[cfg(all(feature = "postgres", not(feature = "vci")))]
use komainu_vc_postgres as _;

#[cfg(feature = "reqwest")]
#[cfg_attr(docsrs, doc(cfg(feature = "reqwest")))]
pub use komainu_adapter_reqwest as adapter_reqwest;

#[cfg(feature = "http")]
#[cfg_attr(docsrs, doc(cfg(feature = "http")))]
pub use komainu_http as http;

#[cfg(any(feature = "http", feature = "vci", feature = "http-signatures"))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(feature = "http", feature = "vci", feature = "http-signatures")))
)]
pub use komainu_resource_server as resource_server;

#[cfg(feature = "vci")]
#[cfg_attr(docsrs, doc(cfg(feature = "vci")))]
pub use komainu_vci as vci;

#[cfg(feature = "vci")]
#[cfg_attr(docsrs, doc(cfg(feature = "vci")))]
pub use komainu_vc_http as vc_http;

#[cfg(feature = "vci")]
#[cfg_attr(docsrs, doc(cfg(feature = "vci")))]
pub use komainu_sd_jwt as sd_jwt;

#[cfg(all(feature = "postgres", feature = "vci"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "postgres", feature = "vci"))))]
pub use komainu_vc_postgres as vc_postgres;

#[cfg(feature = "mdoc")]
#[cfg_attr(docsrs, doc(cfg(feature = "mdoc")))]
pub use komainu_mdoc as mdoc;

#[cfg(feature = "mdoc")]
#[cfg_attr(docsrs, doc(cfg(feature = "mdoc")))]
pub use komainu_cose as cose;

#[cfg(feature = "status-list")]
#[cfg_attr(docsrs, doc(cfg(feature = "status-list")))]
pub use komainu_status_list as status_list;

pub use komainu_application::{
    ApplicationConfigError, AttestationChallengeConfig, AttestationStatusCheck,
    AttestationStatusError, AttestationStatusOutcome, ChallengeConfigError, ChallengeSecret,
    ClientAuthEndpoint, ClientAuthRejection, ClientAuthRequest, CreatedCredentialKey,
    CredentialKeyConfig, CredentialKeyError, CredentialKeyService, CredentialKeySummary,
    CredentialNames, DeviceAuthorizationConfig, DeviceAuthorizationRequest,
    DeviceAuthorizationResponse, DeviceAuthorizationService, DeviceNetwork, DevicePrompt,
    DeviceVerificationError, ExtensionClientAuth, ExtensionGrant, ExtensionGrantRequest,
    GrantDecision, GrantRejection, IssuerStateRequest, KeySealer, PreAuthorizationError,
    PreAuthorizationService, PreAuthorizedCodeIssued, PreAuthorizedCodeRequest,
    PresentedClientCredentials, RevokeOutcome, RotationReport, SealError, SigningConfig,
    SigningConfigError, SigningKeyError, SigningKeyService, SigningKeySummary, StatusListReference,
    TxCodeSpec, WalletAttestationAuth, WalletAttestationConfig, WalletAttestationConfigError,
};
pub use komainu_domain::{
    CredentialKeyStatus, CredentialKeyUsage, ExtensionName, SigningAlgorithm, SigningPolicy,
};

/// The characters of a `tx_code`.
///
/// This is a different type from `komainu::vci::TxCodeInputMode` of the Credential Offer
/// crate. The two are not linked by types; convert between them by string (`as_str` and
/// `FromStr`).
pub use komainu_domain::TxCodeInputMode;

#[cfg(feature = "std")]
pub use komainu_adapter_std::AesGcmKeySealer;

pub use builder::{BuildError, Komainu, KomainuBuilder};

#[cfg(feature = "vci")]
pub use credential_signer::StoreCredentialSigner;

#[cfg(feature = "status-list")]
pub use credential_signer::StoreStatusListSigner;

#[cfg(feature = "vci")]
pub use request_decryption::StoreRequestDecryptionKeys;

#[cfg(all(doctest, feature = "http"))]
mod compile_fail;
