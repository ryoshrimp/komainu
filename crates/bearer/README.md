# komainu-bearer

Bearer token (RFC 6750) helpers for resource servers that accept komainu access tokens: extracting the token from a request and building the `WWW-Authenticate` challenge responses, and publishing the RFC 9728 protected resource metadata of the resource server.

This crate is part of [komainu](https://github.com/ryoshrimp/komainu), an embeddable OAuth 2.0 authorization server. Most applications should depend on the facade crate [`komainu`](https://crates.io/crates/komainu) instead of using this crate directly.

See the [repository](https://github.com/ryoshrimp/komainu) for documentation.
