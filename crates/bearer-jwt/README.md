# komainu-bearer-jwt

A `komainu_bearer::TokenVerifier` that validates RFC 9068 JWT access tokens locally, with the public keys of the authorization server. It is meant for resource servers that run in a different process than the komainu authorization server.

A token that was revoked is still accepted until it expires, because nothing is asked of the authorization server per request. Keep the token lifetime short, or use introspection instead.

This crate is part of [komainu](https://github.com/ryoshrimp/komainu), an embeddable OAuth 2.0 authorization server.
