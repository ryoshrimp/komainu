# komainu-resource-server

Support for resource servers that accept komainu access tokens: Bearer token (RFC 6750) helpers (extracting the token from a request and building the `WWW-Authenticate` challenge responses), the RFC 9728 protected resource metadata of the resource server, and verification of the tokens by RFC 9068 JWT validation or RFC 7662 token introspection.

The verification method is chosen with a Cargo feature. Neither is enabled by default, so the dependencies of a method (`reqwest`, and `komainu-jose` for `jwt`) are only built when you ask for it.

| Feature | What it enables |
|---|---|
| `jwt` | The module `jwt` with `jwt::JwtVerifier`, the local validation of RFC 9068 JWT access tokens with the public keys of the authorization server |
| `introspection` | The module `introspection` with `introspection::IntrospectionVerifier`, which asks the introspection endpoint ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)) about every token |

Both verifiers read the `cnf` claim ([RFC 7800](https://www.rfc-editor.org/rfc/rfc7800)) into `VerifiedToken::confirmation`. `BearerLayer` does not accept a token that has one as a Bearer token and answers `401 invalid_token`, because such a token is bound to a key or a certificate (sender-constrained).

A resource server in the same process as komainu uses `komainu::resource_server` of the facade crate [`komainu`](https://crates.io/crates/komainu) with `komainu_http::TokenServiceVerifier`. A resource server in a separate process depends on this crate directly and picks a feature.

This crate is part of [komainu](https://github.com/ryoshrimp/komainu), an embeddable OAuth 2.0 authorization server.

See the [repository](https://github.com/ryoshrimp/komainu) for documentation.
