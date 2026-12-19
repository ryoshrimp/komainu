//! Token introspection ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)) for resource servers that accept komainu access tokens. `IntrospectionVerifier` implements `komainu_resource_server::TokenVerifier`: it asks the authorization server's introspection endpoint about every token, so a revoked token is rejected on the next request. Answers are not cached.
//!
//! This module is part of [komainu](https://github.com/ryoshrimp/komainu), an embeddable OAuth 2.0 authorization server. It is enabled by the feature `introspection` of `komainu-resource-server`, and it does not depend on the rest of komainu. The facade crate `komainu` does not enable it: depend on `komainu-resource-server` directly.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::sync::Arc;
//!
//! use axum::{Router, routing::get};
//! use komainu_resource_server::introspection::{
//!     ClientCredentials, IntrospectionEndpoint, IntrospectionVerifier,
//! };
//! use komainu_resource_server::{Authenticated, BearerConfig, BearerLayer, BearerRejection};
//!
//! const RESOURCE: &str = "https://api.example";
//!
//! async fn list_items(auth: Authenticated) -> Result<String, BearerRejection> {
//!     auth.require_scopes(&["read"])?;
//!     Ok(format!("hello, {}", auth.token().client_id))
//! }
//!
//! # async fn app() -> Result<Router, Box<dyn std::error::Error>> {
//! let verifier = IntrospectionVerifier::builder(
//!     IntrospectionEndpoint::Discover { issuer: "https://auth.example".to_owned() },
//!     ClientCredentials::new("my-resource-server", "the-client-secret"),
//! )
//! .build()?;
//! // Optional: fail at start-up if the metadata cannot be fetched.
//! verifier.warm_up().await?;
//!
//! let layer = BearerLayer::new(BearerConfig::new(RESOURCE)?, Arc::new(verifier));
//! let app = Router::new().route("/items", get(list_items)).route_layer(layer);
//! # Ok(app)
//! # }
//! ```
//!
//! `IntrospectionVerifier::builder(endpoint, credentials)` takes:
//!
//! - `endpoint`: where the introspection endpoint is (below).
//! - `credentials`: the resource server's own client id and secret. `ClientCredentials::new` uses `client_secret_basic`; `.method(ClientAuthMethod::ClientSecretPost)` sends them in the form body instead. `Debug` hides the secret.
//!
//! # Where the endpoint is
//!
//! | `IntrospectionEndpoint` | Behavior |
//! |---|---|
//! | `Discover { issuer }` | Fetches the authorization server metadata ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)) of the issuer, checks that its `issuer` matches byte for byte, and uses its `introspection_endpoint`. The metadata is cached for `cache_ttl` (1 hour by default) and not fetched again for `min_refetch_interval` (60 seconds by default). For komainu the issuer is `[server] public_base_url` without a trailing slash. |
//! | `Url(url)` | The endpoint itself, for example `https://auth.example/introspect`. Nothing is fetched. |
//!
//! # Client authentication
//!
//! | `ClientAuthMethod` | Behavior |
//! |---|---|
//! | `ClientSecretBasic` (default) | `Authorization: Basic` ([RFC 6749 §2.3.1](https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1)). |
//! | `ClientSecretPost` | `client_id` and `client_secret` in the form body. |
//!
//! # Registering the resource server
//!
//! Register the resource server as a confidential client that may introspect, and name the Resource URI it serves:
//!
//! ```sh
//! komainu client create ... --introspection-allowed --introspection-resource https://api.example
//! ```
//!
//! If you use `ClientSecretPost`, also register the client with `--auth-method client_secret_post`. komainu checks the method the client registered, so a mismatch is answered with `401`, which this module reports as `IntrospectionError::Status`. A `401` also means a wrong secret or a client that may not introspect. The `--introspection-resource` value should be the same as the one you give `BearerConfig::new`: komainu answers `active: true` only for a token whose audience has one of the client's resources.
//!
//! # Signed responses
//!
//! By default the verifier asks for a JSON answer (`Accept: application/json`). With the feature `introspection-jwt`, `IntrospectionVerifierBuilder::signed_response` asks for a signed JWT answer ([RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)) instead and verifies it with the keys of the authorization server; FAPI 2.0 Message Signing §5.5.2 asks a resource server to do this. The setting is opt-in and there is no fallback to JSON: an answer that is not a valid signed JWT is an error. The feature adds the dependency `komainu-jose`; the feature `introspection` alone does not. `SignedResponse` has the details and an example. It also says that TLS is still needed, and that requests can get a 500 for a short time while the keys are being fetched after a key change.
//!
//! # No cache
//!
//! Every request with a token costs one round trip to the authorization server, and the answer is used once. The upside is that a revocation (`POST /revoke`, a reused authorization code, a disabled client or user) reaches the resource server on the next request. If you can live with a token that stays valid until `exp`, and want to avoid the round trip, use the `jwt` feature (`jwt::JwtVerifier`), which checks JWT access tokens locally.
//!
//! # What is checked
//!
//! A token is accepted when the answer has `"active": true` and the following hold. An answer with `"active": false`, or an `active: true` answer that breaks one of them, is `Ok(None)` from `verify`, which `BearerLayer` answers with `401 invalid_token`. A body that is not a JSON object, or an `active` that is not a boolean, is an `InvalidResponse` error instead (see Errors). The same holds for a signed answer (see Signed responses) that fails a check. The token is never written to a log or an error.
//!
//! - `token_type`, when present, is `Bearer` or `DPoP` (compared without regard to case). A `DPoP` answer must also have `cnf.jkt`.
//! - `client_id` is a non-empty string.
//! - `aud` is a non-empty string or a non-empty array of non-empty strings.
//! - `exp` is an integer, and now is before `exp` plus `leeway` (60 s by default, at most 3600 s).
//! - `scope`, when present, is a space-separated string. `sub`, when present, is a non-empty string.
//! - `cnf`, when present, is a JSON object with at most one of `jwk`, `jkt`, `x5t#S256`, `jwe` and `jku` (two or more make the token invalid; other members are ignored), and a `jkt` or `x5t#S256` is a SHA-256 thumbprint (43 characters of base64url).
//! - A token longer than `max_token_len` (16384 bytes by default) is rejected without asking the authorization server.
//!
//! The verified token is mapped as follows: `client_id` and `scopes` (empty when `scope` is absent) are copied, `audiences` keeps the order of `aud`, and `expires_at` is `exp`. `subject` is `None` when `sub` is absent or equals `client_id` (the token was issued to the client itself by the client credentials grant), and `Some(sub)` otherwise. `confirmation` is `None` without `cnf`, `Some(Confirmation::Jkt(_))` for `jkt`, `Some(Confirmation::X5tS256(_))` for `x5t#S256`, and `Some(Confirmation::Unsupported)` for `jwk` (this verifier does not read keys), `jwe`, `jku` or a `cnf` with none of the five. A token with a `confirmation` is sender-constrained, so `BearerLayer` answers it with `401 invalid_token` instead of accepting it as a Bearer token (a `X5tS256` token is checked against the client certificate when `BearerConfig::with_mtls` is set). With the `dpop` feature and `BearerConfig::with_dpop`, it accepts the token when the request has `Authorization: DPoP` and a proof of the key `cnf.jkt` names.
//!
//! # Errors
//!
//! If the authorization server cannot be asked or its answer cannot be used, `verify` returns an error and `BearerLayer` answers **500**, not 401, because the token itself was not judged. `IntrospectionError` is the source of that error: a timeout, a transport failure, a status other than 200 (redirects are not followed), a body over `max_body_bytes`, metadata or an answer that is not valid, metadata that cannot be fetched now (`Unavailable`), or, with a `SignedResponse`, keys that cannot be fetched (`KeyFetch`). It never holds the token or the client secret. `BuildError` reports a setting that is not valid when you call `build`, before anything is fetched.
//!
//! # URLs
//!
//! The issuer (for `Discover`), the `introspection_endpoint` and every `Url` must be `https`, or `http` to a loopback host (`localhost`, `127.0.0.0/8`, `[::1]`), and must not have userinfo or a fragment, and the issuer must not have a query. Redirects are not followed: a 3xx status is a failure. HTTP requests use the proxy settings of the environment (reqwest's default), time out after `http_timeout` (5 s) and read at most `max_body_bytes` (64 KiB).
//!
//! The addresses are **not** restricted to public ones (there is no SSRF protection). The issuer and the URL are values that the operator of the resource server configures, not input from a client, so they are not an entry point for SSRF, and an authorization server on a private network must stay usable. Do not build the issuer or the URL from request data.
//!
//! See the [repository](https://github.com/ryoshrimp/komainu) for documentation, and [docs/security/rfc7662.md](https://github.com/ryoshrimp/komainu/blob/main/docs/security/rfc7662.md) for the checklist.
//!
//! # MCP server example
//!
//! `examples/mcp_server.rs` is an MCP server built with `rmcp` that checks komainu's tokens with this module and publishes its protected resource metadata. [docs/mcp.md](https://github.com/ryoshrimp/komainu/blob/main/docs/mcp.md) explains how to set up komainu and the server.

mod endpoint;
mod error;
mod response;
#[cfg(feature = "introspection-jwt")]
mod signed;
mod verifier;

pub use error::{BuildError, IntrospectionError};
pub use verifier::{
    ClientAuthMethod, ClientCredentials, IntrospectionEndpoint, IntrospectionVerifier,
    IntrospectionVerifierBuilder,
};

#[cfg(feature = "introspection-jwt")]
pub use crate::keys::{KeyFetchError, KeySource};
#[cfg(feature = "introspection-jwt")]
pub use komainu_jose::{Algorithm, JwkSet};
#[cfg(feature = "introspection-jwt")]
pub use signed::SignedResponse;
