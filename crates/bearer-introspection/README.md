# komainu-bearer-introspection

Token introspection ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)) for resource servers that accept komainu access tokens. `IntrospectionVerifier` implements `komainu_bearer::TokenVerifier`: it asks the authorization server's introspection endpoint about every token, so a revoked token is rejected on the next request. Answers are not cached.

This crate is part of [komainu](https://github.com/ryoshrimp/komainu), an embeddable OAuth 2.0 authorization server. It depends only on `komainu-bearer`, not on the rest of komainu.
