# komainu-resource-server

Support for resource servers that accept komainu access tokens: Bearer token (RFC 6750) helpers (extracting the token from a request and building the `WWW-Authenticate` challenge responses), the RFC 9728 protected resource metadata of the resource server, and verification of the tokens by RFC 9068 JWT validation or RFC 7662 token introspection.

The verification method is chosen with a Cargo feature. Neither is enabled by default, so the dependencies of a method (`reqwest`, and `komainu-jose` for `jwt`) are only built when you ask for it.

| Feature | What it enables |
|---|---|
| `jwt` | The module `jwt` with `jwt::JwtVerifier`, the local validation of RFC 9068 JWT access tokens with the public keys of the authorization server |
| `introspection` | The module `introspection` with `introspection::IntrospectionVerifier`, which asks the introspection endpoint ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)) about every token |
| `http-signatures` | The module `http_signatures`: HTTP Message Signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)) with `ecdsa-p256-sha256` and the `Content-Digest` field ([RFC 9530](https://www.rfc-editor.org/rfc/rfc9530)). `HttpSignatureLayer` verifies the signature of a request and signs the response, and `RequestPolicy::fapi2()` and `ResponseSigner::fapi2` follow the FAPI 2.0 Http Signatures draft |

Both verifiers read the `cnf` claim ([RFC 7800](https://www.rfc-editor.org/rfc/rfc7800)) into `VerifiedToken::confirmation`. `BearerLayer` does not accept a token that has one as a Bearer token and answers `401 invalid_token`, because such a token is bound to a key or a certificate (sender-constrained).

A resource server in the same process as komainu uses `komainu::resource_server` of the facade crate [`komainu`](https://crates.io/crates/komainu) with `komainu_http::TokenServiceVerifier`. A resource server in a separate process depends on this crate directly and picks a feature.

`HttpSignatureLayer` goes inside `BearerLayer`, because it needs the client of the verified token to find the key of the signature. With axum, add it first:

```rust,ignore
let verifier = RequestVerifier::new(RequestPolicy::fapi2(), Arc::new(client_keys));
let signatures = HttpSignatureConfig::new("https://api.example".parse()?)?
    .with_request_verifier(verifier)
    .with_response_signer(ResponseSigner::fapi2(signing_key)?);
let app = Router::new()
    .route("/orders", post(create_order))
    .layer(HttpSignatureLayer::new(signatures))
    .layer(BearerLayer::new(bearer_config, Arc::new(token_verifier)));
```

The layer reads the whole body to check and make `Content-Digest`, so do not use it on a route that streams its response.

This crate is part of [komainu](https://github.com/ryoshrimp/komainu), an embeddable OAuth 2.0 authorization server.

See the [repository](https://github.com/ryoshrimp/komainu) for documentation.
