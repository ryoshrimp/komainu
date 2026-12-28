//! Local validation of [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) JWT access tokens for resource servers that accept komainu access tokens. `JwtVerifier` implements `komainu_resource_server::TokenVerifier`, so a resource server in a separate process can protect its API with `BearerLayer` and check the tokens with the authorization server's public keys, without calling the authorization server for every request.
//!
//! This module is part of [komainu](https://github.com/ryoshrimp/komainu), an embeddable OAuth 2.0 authorization server. It is enabled by the feature `jwt` of `komainu-resource-server`, and it depends on `komainu-jose`, not on the rest of komainu. The facade crate `komainu` does not enable it: depend on `komainu-resource-server` directly.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::sync::Arc;
//!
//! use axum::{Router, routing::get};
//! use komainu_resource_server::jwt::{Algorithm, JwtVerifier, KeySource};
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
//! let verifier = JwtVerifier::builder("https://auth.example", RESOURCE, KeySource::Discover)
//!     .algorithms([Algorithm::Rs256])
//!     .build()?;
//! // Optional: fail at start-up if the keys cannot be fetched.
//! verifier.warm_up().await?;
//!
//! let layer = BearerLayer::new(BearerConfig::new(RESOURCE)?, Arc::new(verifier));
//! let app = Router::new().route("/items", get(list_items)).route_layer(layer);
//! # Ok(app)
//! # }
//! ```
//!
//! `JwtVerifier::builder(issuer, resource, source)` takes:
//!
//! - `issuer`: the identifier of the authorization server. It is compared byte for byte with the `iss` claim (and, for `KeySource::Discover`, with the `issuer` of the metadata). For komainu it is `[server] public_base_url` without a trailing slash.
//! - `resource`: this resource server's Resource URI. The token's `aud` must contain it. Give it **the same value as `BearerConfig::new`**, and register it as an `--access-token-audience` of the client.
//! - `source`: where the keys come from.
//!
//! `algorithms` is required and has no default: list the algorithms your authorization server signs with (`Algorithm::Rs256`, `Algorithm::Es256`). Any other `alg`, including `none` and `HS256`, is rejected.
//!
//! # Where the keys come from
//!
//! | `KeySource` | Behavior |
//! |---|---|
//! | `Discover` | Fetches the authorization server metadata ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)) of the issuer, checks that its `issuer` matches, and uses its `jwks_uri`. Follows a change of `jwks_uri` when the metadata is fetched again (after `cache_ttl`). |
//! | `JwksUri(url)` | Fetches the JWKS at this URL. Use it when the metadata is not published. |
//! | `Static(JwkSet)` | Uses the keys you pass and never fetches anything. An unknown `kid` is rejected. Use it offline and in tests. |
//!
//! # What is checked
//!
//! A token is accepted when its header `typ` is `at+jwt` (compared without regard to case; `application/at+jwt` is also fine), its `alg` is allowed, the signature is valid for the key that `kid` selects (or, without `kid`, for one of the keys of its `alg`), `iss` is the issuer, `aud` contains the resource, `exp` is in the future (`nbf` and `iat` are checked too when present), and it has `client_id` and `sub`. When the token has a `cnf` claim ([RFC 7800](https://www.rfc-editor.org/rfc/rfc7800)), it must be a JSON object with at most one of `jwk`, `jkt`, `x5t#S256`, `jwe` and `jku` (two or more make the token invalid; other members are ignored); a `jkt` or `x5t#S256` must be a SHA-256 thumbprint (43 characters of base64url), and a `jwk` must be a public key that `komainu-jose` supports. Otherwise the token is not accepted. `leeway` (60 s by default) is the allowed clock skew. Anything else is `Ok(None)` from `verify`, which `BearerLayer` answers with `401 invalid_token`. The token is never written to a log or an error.
//!
//! The builder takes the `Clock` and `SystemClock` of the crate root, `komainu_resource_server::Clock` and `SystemClock`, so one implementation serves this verifier and the `introspection` verifier.
//!
//! The verified token is mapped as follows: `client_id` and `scopes` (from the space-separated `scope`, empty when absent) are copied, `audiences` keeps the order of `aud`, and `expires_at` is `exp`. `subject` is `None` when `sub` equals `client_id` (the token was issued to the client itself by the client credentials grant, as with `komainu_http::TokenServiceVerifier`), and `Some(sub)` otherwise. `confirmation` is `None` without `cnf`, `Some(Confirmation::Jkt(_))` for `jkt` and for `jwk` (the thumbprint of the key), `Some(Confirmation::X5tS256(_))` for `x5t#S256`, and `Some(Confirmation::Unsupported)` for `jwe`, `jku` or a `cnf` with none of the five. A token with a `confirmation` is sender-constrained, so `BearerLayer` answers it with `401 invalid_token` instead of accepting it as a Bearer token (a `X5tS256` token is checked against the client certificate when `BearerConfig::with_mtls` is set).
//!
//! # Key cache
//!
//! - Fetched keys (and the metadata) are used for `cache_ttl` (1 hour by default). Keys that are older are never used, even if a fetch fails, so a retired key is not trusted for long.
//! - After a fetch, the same document is not fetched again for `min_refetch_interval` (60 seconds by default). When a token names an unknown `kid`, the JWKS is fetched again and the token is checked once more, unless that was done less than `min_refetch_interval` ago or another fetch is running; then the token is rejected without fetching. A flood of tokens with random `kid` values therefore does not become a flood of requests to the authorization server.
//! - Keys are fetched when a request needs them, not in the background. Call `warm_up` at start-up to fetch early and fail fast.
//! - If the keys cannot be fetched (connection failure, timeout, a status other than 200, a body over `max_body_bytes`, a malformed JWKS or metadata, or no key of an allowed algorithm, or a fetch that failed less than `min_refetch_interval` ago while there are no valid keys), `verify` returns an error and `BearerLayer` answers **500**, not 401, because the token itself was not judged. `KeyFetchError` is the source of that error.
//!
//! # Revocation is not detected
//!
//! This module verifies the token with public keys on the resource server. It cannot know that the token was revoked (`POST /revoke`, a reused authorization code, a disabled client or user). It accepts the token until `exp`, which is `access_token_ttl_secs` (1 hour by default) after issue. Keep the lifetime of access tokens short, or use token introspection ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)) when a revocation must take effect at once: the `introspection` feature provides `IntrospectionVerifier`, a `TokenVerifier` that asks the authorization server about every token.
//!
//! # URLs
//!
//! The issuer (for `Discover`) and every `jwks_uri` (given, or found in the metadata) must be `https`, or `http` to a loopback host (`localhost`, `127.0.0.0/8`, `[::1]`), and must not have userinfo or a fragment, and the issuer must not have a query. Redirects are not followed: a 3xx status is a failure. HTTP requests use the proxy settings of the environment (reqwest's default), time out after `http_timeout` (5 s) and read at most `max_body_bytes` (64 KiB).
//!
//! The addresses are **not** restricted to public ones (there is no SSRF protection). The issuer and `jwks_uri` are values that the operator of the resource server configures, not input from a client, so they are not an entry point for SSRF, and an authorization server on a private network must stay usable. Do not build the issuer or the URL from request data.
//!
//! See the [repository](https://github.com/ryoshrimp/komainu) for documentation, and [docs/security/rfc9068.md](https://github.com/ryoshrimp/komainu/blob/main/docs/security/rfc9068.md) for the checklist.

mod claims;
mod error;
mod verifier;

pub use komainu_jose::{Algorithm, JwkSet};

pub use crate::keys::{KeyFetchError, KeySource};
pub use error::BuildError;
pub use verifier::{JwtVerifier, JwtVerifierBuilder};
