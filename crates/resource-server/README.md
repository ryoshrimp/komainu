# komainu-resource-server

Support for resource servers that accept komainu access tokens: Bearer token (RFC 6750) helpers (extracting the token from a request and building the `WWW-Authenticate` challenge responses), the RFC 9728 protected resource metadata of the resource server, and verification of the tokens by RFC 9068 JWT validation or RFC 7662 token introspection.

The verification method is chosen with a Cargo feature. Neither is enabled by default, so the dependencies of a method (`reqwest`, and `komainu-jose` for `jwt`, `introspection-jwt`, `dpop` and `http-signatures`) are only built when you ask for it.

| Feature | What it enables |
|---|---|
| `jwt` | The module `jwt` with `jwt::JwtVerifier`, the local validation of RFC 9068 JWT access tokens with the public keys of the authorization server |
| `introspection` | The module `introspection` with `introspection::IntrospectionVerifier`, which asks the introspection endpoint ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)) about every token |
| `introspection-jwt` | Everything in `introspection`, plus `introspection::SignedResponse`: `IntrospectionVerifierBuilder::signed_response` asks the introspection endpoint for a signed JWT answer ([RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)) and verifies it, as FAPI 2.0 Message Signing §5.5.2 asks. It adds the dependency `komainu-jose`, so `introspection` alone stays without it. TLS is still needed, and a request may get a 500 for a short time while the keys are being fetched after a key change |
| `dpop` | `BearerConfig::with_dpop` with `DpopConfig`: access tokens that are bound to a DPoP proof ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)). The layer checks the `DPoP` header against the `cnf.jkt` of the token. It adds `komainu-jose`, but no `reqwest`, and works with every verifier |
| `mtls` | `BearerConfig::with_mtls` with `MtlsConfig` and `MtlsMode`: access tokens that are bound to a client certificate ([RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) §3). The layer compares the certificate that a trusted proxy forwards in `Client-Cert` ([RFC 9440](https://www.rfc-editor.org/rfc/rfc9440)) with the `cnf.x5t#S256` of the token. It adds no heavy dependency (no `komainu-jose`, no `reqwest`) and works with every verifier. The module `proxy` holds the parsing of trusted ranges and of `Client-Cert` and `Client-Cert-Chain` |
| `http-signatures` | The module `http_signatures`: HTTP Message Signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)) with `ecdsa-p256-sha256` and the `Content-Digest` field ([RFC 9530](https://www.rfc-editor.org/rfc/rfc9530)). `HttpSignatureLayer` verifies the signature of a request and signs the response, and `RequestPolicy::fapi2()` and `ResponseSigner::fapi2` follow the FAPI 2.0 Http Signatures draft |

Both verifiers read the `cnf` claim ([RFC 7800](https://www.rfc-editor.org/rfc/rfc7800)) into `VerifiedToken::confirmation`. `BearerLayer` does not accept a token that has one as a Bearer token and answers `401 invalid_token`, because such a token is bound to a key or a certificate (sender-constrained). Two settings change that: `with_dpop` (feature `dpop`) accepts a `cnf.jkt` token with `Authorization: DPoP` and a proof, and `with_mtls` (feature `mtls`) accepts a `cnf.x5t#S256` token as a Bearer token when the certificate matches.

### Certificate-bound tokens

With the feature `mtls`, `BearerConfig::with_mtls(MtlsConfig::new(MtlsMode::Allowed, ["10.0.0.0/8"])?)` checks a token with `cnf.x5t#S256` against the `Client-Cert` header of a trusted proxy. The check is the same for `JwtVerifier`, `IntrospectionVerifier` and `TokenServiceVerifier`. `MtlsMode::Required` also refuses a Bearer token without `cnf`. Anything that does not match (a different certificate, no header, a broken or repeated header, a request from a peer that is not trusted) is `401 invalid_token`. Without `with_mtls`, nothing changes.

A certificate is public information, so three things must hold, or a stolen token works with a forged header:

1. The proxy that ends TLS always removes or overwrites `Client-Cert` and `Client-Cert-Chain` from outside (RFC 9440 §4).
2. The trusted CIDRs hold only such proxies, which check in the TLS handshake that the client holds the private key of the certificate.
3. The service runs with `ConnectInfo<SocketAddr>` (`app.into_make_service_with_connect_info::<SocketAddr>()`). Without it, every request counts as coming from an untrusted peer.

The layer removes `Client-Cert` and `Client-Cert-Chain` from a request of an untrusted peer, so the inner service never sees a forged header. It does not parse the certificate or check its chain or validity (RFC 8705 §6.2). To accept DPoP-bound and certificate-bound tokens together, use `DpopMode::Allowed` with `MtlsMode::Required`.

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
