<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/komainu-logo-cream.svg">
    <img src="docs/assets/komainu-logo.svg" alt="komainu logo: a pair of guardian lion-dogs facing a keyhole" width="200">
  </picture>
</p>

# komainu

komainu is an OAuth 2.0 authorization server written in Rust. It implements the core of
[RFC 6749](https://www.rfc-editor.org/rfc/rfc6749) and ships both as a standalone binary and as a
set of library crates you can embed in your own axum application.

Status: early development. The goal is to learn OAuth by building it, and to publish it as open source.

> [!NOTE]
> Development happens on the default branch, `develop`, which may contain changes that are not
> released yet. The latest release is on the
> [`main` branch](https://github.com/ryoshrimp/komainu/tree/main),
> [crates.io](https://crates.io/crates/komainu) and <https://komainu.id>.

## What is supported

Grants and endpoints:

- Authorization endpoint (`GET`/`POST /authorize`, `response_type=code` only) with a login page,
  a consent page and logout
- Token endpoint (`POST /token`) with the `authorization_code`, `client_credentials`,
  `refresh_token` and `urn:ietf:params:oauth:grant-type:jwt-bearer` grants
- Device Authorization Grant ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)): `POST
  /device_authorization`, the `/device` screens and the grant
  `urn:ietf:params:oauth:grant-type:device_code` at `/token`. Off by default
  (`[device_authorization] enabled`), and only a client registered by an administrator can use it.
  Behind a reverse proxy set `[proxy] trusted`, or the confirmation screen shows the proxy's address
  and cannot warn about a different network. This flow is open to phishing
  ([RFC 10027](https://www.rfc-editor.org/rfc/rfc10027)): **you assess which resources may be
  protected with it**, and you should not use it for a use that fits on one device or for
  high-value resources. See [Getting started](docs/getting-started.md#device-authorization-grant-optional),
  [docs/security/rfc8628.md](docs/security/rfc8628.md) and
  [docs/security/rfc10027.md](docs/security/rfc10027.md)
- Token revocation endpoint (`POST /revoke`, RFC 7009). Revoking either token revokes the whole
  grant
- Token introspection endpoint (`POST /introspect`,
  [RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)). Only a confidential client registered
  with `--introspection-allowed` and at least one `--introspection-resource` (a resource server)
  may call it. It can get `active: true` only for an access token, opaque or JWT, whose audience
  has one of its resources; any other token is `active: false`. A revoked JWT is `active: false`
  at once. A refresh token is always `active: false`. A resource server that sends `Accept: application/token-introspection+jwt`
  gets the answer as a signed JWT
  ([RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)), verifiable with `GET /jwks`. The
  algorithm is the client's `introspection_signed_response_alg` (default `ES256`). Signing must
  be on and `[signing].algorithms` must contain it; `komainu client create` and `client update`
  refuse an introspection client whose algorithm is not enabled. The answer is
  encrypted (JWE) only for a client with `--introspection-encrypted-response-alg` and
  `--introspection-encrypted-response-enc`; see
  [An encrypted JWT answer](docs/getting-started.md#an-encrypted-jwt-answer). A resource server can
  call it with the `IntrospectionVerifier` of the `introspection` feature of the
  `komainu-resource-server` crate (see its
  [documentation](crates/resource-server/src/introspection/mod.rs)). With the feature
  `introspection-jwt` and `signed_response` it asks for the signed JWT answer and verifies it
  (FAPI 2.0 Message Signing §5.5.2); it does not decrypt an encrypted answer
- Resource indicators ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)): `resource` on
  `/authorize` and `/token`, which can be repeated. Each value must be in the client's
  `--access-token-audience` list, else `invalid_target`; the requested values are the audience
  (`aud`) of the access token, opaque or JWT, and the consent screen lists them. A client with two
  or more allowed resources must send `resource` on `POST /token`
- Pushed Authorization Requests ([RFC 9126](https://www.rfc-editor.org/rfc/rfc9126)):
  `POST /par` takes the authorization request over an authenticated back channel and returns a
  single-use `request_uri` (60 seconds by default, `oauth.pushed_authorization_request_ttl_secs`).
  `/authorize` accepts it. PAR can be required for all clients
  (`oauth.require_pushed_authorization_requests`) or for one client
  (`--require-pushed-authorization-requests`). See the checklist
  [docs/security/rfc9126.md](docs/security/rfc9126.md).
- Signed request objects ([RFC 9101](https://www.rfc-editor.org/rfc/rfc9101), JAR):
  `POST /par` takes a Request Object in `request`, signed with `RS256` or `ES256` (`ES256` only
  for a FAPI client) by a key of the client (`jwks` or `jwks_uri`). Only its claims are used. It
  follows FAPI 2.0 Message Signing §5.3.1: `aud` is the issuer, and `nbf` and `exp` are required
  (`nbf` at most 60 minutes in the past, `exp` at most 60 minutes after `nbf`). A bad one is
  `400 invalid_request_object`. Requiring one for all clients (`oauth.require_signed_request_object`)
  or for one client (`--require-signed-request-object`) makes `/par` and `/authorize` refuse a
  request without it. `request` at `/authorize`, encrypted Request Objects and a fetched
  `request_uri` are not supported. See the checklist
  [docs/security/rfc9101.md](docs/security/rfc9101.md).
- Signed authorization responses ([JARM](https://openid.net/specs/oauth-v2-jarm-final.html)):
  `response_mode=jwt` or `query.jwt` returns the answer of `/authorize` as one `response`
  parameter, a JWT with `iss`, `aud` (the `client_id`) and `exp` (5 minutes) and the parameters of
  the response (`code` and `state`, or `error`, `error_description` and `state`) as claims. There
  is no `iss` query parameter then (FAPI 2.0 Message Signing §5.4.1). It signs every redirect error
  too. The algorithm is the client's `authorization_signed_response_alg`, set with
  `--authorization-signed-response-alg` (`ES256` by default for `komainu client create`, and
  `ES256` only for a FAPI client).
  `--response-mode jwt` makes a client use it. It needs signing (`[signing]`), and registering a
  client whose `response_modes` has `jwt` is refused when signing cannot use the algorithm. With
  DCR and CIMD, an omitted `authorization_signed_response_alg` is `RS256` (`ES256` for `fapi2`), so
  with the default `[signing]` (`["ES256"]`) a registration with `response_modes: ["jwt"]` must set
  `ES256`. The metadata has `query.jwt` and `jwt` in `response_modes_supported` and
  `authorization_signing_alg_values_supported`. Responses are not encrypted, and `fragment` and
  `form_post` modes are not supported. See the checklist [docs/security/jarm.md](docs/security/jarm.md).
- Rich Authorization Requests ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)):
  `authorization_details` on `/authorize` and `/token`. The server defines the types it supports
  (`[[authorization_details_types]]`), and each client may use only the types in its
  `--authorization-details-types` list, else `invalid_authorization_details`. The consent screen
  shows every element, and the granted elements are in the token response, the JWT access token
  and the introspection answer. A library user checks the content of a `type` with the
  `AuthorizationDetailsPolicy` port. See [Rich Authorization Requests](#rich-authorization-requests-rfc-9396)
- Bearer token helper for a resource server in the same process ([RFC 6750](https://www.rfc-editor.org/rfc/rfc6750),
  the `komainu-resource-server` crate, `komainu::resource_server` without the `jwt` and
  `introspection` verifiers): an axum layer that reads the `Authorization`
  header (the form body when enabled), checks the token and its audience, answers `400`, `401`
  and `403` with `WWW-Authenticate: Bearer` (and `resource_metadata`), and gives the handler the
  token with `require_scopes`. A token in the URI query is never read
- Protected resource metadata ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)) for a resource
  server: `ProtectedResourceMetadata` in `komainu-resource-server` builds the JSON document and an axum
  `Router` that serves it at `/.well-known/oauth-protected-resource` plus the resource's path,
  `BearerConfig::with_metadata` puts its URL in the `resource_metadata` of the challenge, and
  `Komainu::protected_resource_metadata` fills `authorization_servers` with komainu's issuer
- Sender-constrained token parts ([RFC 7800](https://www.rfc-editor.org/rfc/rfc7800), checklist
  [docs/security/rfc7800.md](docs/security/rfc7800.md), and
  [RFC 9278](https://www.rfc-editor.org/rfc/rfc9278), checklist
  [docs/security/rfc9278.md](docs/security/rfc9278.md)): `komainu-jose` has the `cnf` claim
  (`Confirmation`), the JWK Thumbprint types and the JWK Thumbprint URI, and
  `komainu-resource-server` reads `cnf` into `VerifiedToken::confirmation`. `BearerLayer` answers
  `401 invalid_token` to a token that has `cnf`, because it does not accept a sender-constrained
  token as a Bearer token. The authorization server issues DPoP-bound tokens and certificate-bound
  tokens (`x5t#S256`). `BearerLayer` accepts DPoP-bound tokens in its DPoP mode
  (`BearerConfig::with_dpop`, feature `dpop`), and certificate-bound tokens when the `Client-Cert`
  header of a trusted proxy holds the certificate (`BearerConfig::with_mtls`, feature `mtls`)
- HTTP Message Signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421), with the
  `Content-Digest` field of [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530), checklist
  [docs/security/rfc9421.md](docs/security/rfc9421.md)) for a resource server, in the feature
  `http-signatures` of `komainu-resource-server` (and of `komainu`, as `komainu::resource_server::http_signatures`): `HttpSignatureLayer` (inside `BearerLayer`)
  verifies the signature of a request and signs the response, with `ecdsa-p256-sha256` only. The
  profile of the FAPI 2.0 Http Signatures draft is `RequestPolicy::fapi2()` and
  `ResponseSigner::fapi2`. A client's key comes from `StaticClientKeys` or from its `jwks_uri`
  (`JwksUriClientKeys`), and the response key is published with the `jwks_uri` of the protected
  resource metadata and `jwks_router`
- Credential Issuer metadata and the Credential Endpoint ([OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) §8, §12.2): the
  `komainu-vci` crate builds and checks the metadata (Credential configurations for `dc+sd-jwt`
  and `mso_mdoc`, their claims and display, `batch_size`); `komainu-vc-http` serves it with an axum `Router`.
  `CredentialEndpoint` (no feature of `komainu-vci`; the `vci` feature of `komainu`)
  issues SD-JWT VCs, immediately or later: access token check with `BearerLayer`, `jwt` key
  proof, one Credential or a batch, claims from your `CredentialDataSource` (which can answer
  "not yet"), signing with a `CredentialSigner`; the Deferred Credential Endpoint and the
  Notification Endpoint, with an `IssuanceStore` (in memory, or Postgres with
  `komainu-vc-postgres`); the Credential Request and the Credential Response can be encrypted (JWE), see
  [Encrypt Credential Requests and Responses](docs/credential-issuance.md#10-encrypt-credential-requests-and-responses).
  The authorization server accepts `authorization_details` of type
  `openid_credential` and returns `credential_identifiers` when you give
  `KomainuBuilder::credential_datasets`. `komainu-server` serves a Credential Issuer when the
  configuration has a `[credential_issuer]` section
  ([config/komainu.example.toml](config/komainu.example.toml)).
- mdoc issuance (ISO/IEC 18013-5, issuer side; checklist
  [docs/security/iso18013-5.md](docs/security/iso18013-5.md)): the `komainu-mdoc` crate builds
  `IssuerSigned` (items, MSO, `issuerAuth`), and with the feature `mdoc` the Credential Endpoint
  issues `mso_mdoc` Credentials, immediately or deferred, with a Token Status List reference in
  the MSO. The signing key (Document Signer) lives in the store: `komainu credential-key create` makes it and prints a CSR,
  and `attach-cert` attaches the certificate your IACA issued after checking the chain and the
  Annex B.1.4 profile (see [Issuer keys and certificates](docs/credential-issuance.md#3-issuer-keys-and-certificates)). The same keys can sign
  SD-JWT VCs with `x5c`. `komainu-server` issues mdoc Credentials too, when a Credential configuration has the format `mso_mdoc`
  ([Add an mDL](docs/credential-issuance.md#9-add-an-mdl-mdoc)). No device
  authentication or presentation, no certificate revocation checks
- The Pre-Authorized Code grant and the Credential Offer (OpenID4VCI 1.0 §3.5, §4, §6.1, checklist
  [docs/security/oid4vci.md](docs/security/oid4vci.md)): `Komainu::pre_authorization()` issues a
  code (with an optional `tx_code`), the authorization server redeems it at the token endpoint, and
  the authorization request takes `issuer_state` (checked by `CredentialDatasets`). `komainu-vci`
  builds the Credential Offer and its `openid-credential-offer://` URI, serves it by reference
  and draws a QR code (feature `qr`); the `vci` feature of `komainu` turns them on. `komainu-server` does not turn the grant on, but it makes Credential Offers for
  the authorization code grant with `komainu credential-offer create`. The OpenID Foundation
  OID4VCI HAIP test plan can be run against `komainu-server`
  ([docs/conformance/oid4vci.md](docs/conformance/oid4vci.md)). Anonymous access
  (no `client_id`) is not supported
- Extension points: `ExtensionGrant` and `ExtensionClientAuth` add a grant type or a client
  authentication method to the token endpoint, registered with `KomainuBuilder::grant_handler` and
  `client_auth_method` ([#151](https://github.com/ryoshrimp/komainu/issues/151))
- Authorization server metadata (`GET /.well-known/oauth-authorization-server`, RFC 8414), which
  also advertises `introspection_endpoint`, `introspection_signing_alg_values_supported`,
  `private_key_jwt`, the jwt-bearer grant and the signing algorithms, and `registration_endpoint`
  when dynamic client registration is on, and `client_id_metadata_document_supported` when client ID
  metadata documents are on. The `[metadata]` section adds `service_documentation`, `op_policy_uri`,
  `op_tos_uri` and `ui_locales_supported`, can hide `scopes_supported`, and can add a signed
  `signed_metadata` (RFC 8414 §2.1)
- Dynamic client registration ([RFC 7591](https://www.rfc-editor.org/rfc/rfc7591) and
  [RFC 7592](https://www.rfc-editor.org/rfc/rfc7592)): `POST /register` and
  `GET`, `PUT` and `DELETE /register/{client_id}`. Off by default; see
  [Dynamic client registration](#dynamic-client-registration)
- OAuth Client ID Metadata Document
  ([draft-ietf-oauth-client-id-metadata-document-03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03)):
  a client uses an `https` URL as its `client_id`, and komainu fetches its metadata from that URL.
  Off by default; see [Client ID metadata documents](#client-id-metadata-documents)
- The `iss` parameter in authorization responses
  ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)), advertised as
  `authorization_response_iss_parameter_supported`
- Client authentication with `client_secret_basic` (always) and `client_secret_post`
  (per client); public clients are off by default (`clients.allow_public`)
- Client authentication with `private_key_jwt`
  ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) §2.2): the client signs a JWT assertion
  (RS256 or ES256) with its private key, and komainu verifies it with the public keys registered
  for the client, either as an inline JWK Set (`--jwks-file`) or as a `jwks_uri` that komainu
  fetches and caches (`--jwks-uri`). Used on `/token`, `/revoke` and `/introspect`
- Client authentication with a TLS client certificate
  ([RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) §2): `tls_client_auth` (the certificate chain
  is checked against the CAs in `oauth.tls_client_auth_trust_anchors`, and its subject DN or SAN
  must match the one registered) and `self_signed_tls_client_auth` (the certificate must be one of
  the `x5c` certificates in the client's `jwks` or `jwks_uri`). A reverse proxy that terminates TLS
  forwards the certificate in the RFC 9440 `Client-Cert` header (`[proxy] client_cert`). See
  [docs/security/rfc8705.md](docs/security/rfc8705.md)
- Certificate-bound access tokens ([RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) §3): a client
  that uses mutual TLS, or has `tls_client_certificate_bound_access_tokens`
  (`--tls-client-certificate-bound-access-tokens`), gets access tokens with `cnf` `x5t#S256`,
  also in introspection responses. The refresh token of a public client is bound to the
  certificate too. The metadata has `tls_client_certificate_bound_access_tokens`, and
  `mtls_endpoint_aliases` when `[proxy] mtls_base_url` is set. `komainu-resource-server` (feature
  `mtls`) checks the certificate at the resource server. See
  [docs/security/rfc8705.md](docs/security/rfc8705.md)
- Wallet Attestation client authentication
  ([draft-ietf-oauth-attestation-based-client-auth-12](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12),
  HAIP 1.0 §4.4.1): a wallet authenticates with an attestation signed by its wallet provider and a
  proof of possession (`attest_jwt_client_auth`, and `attest_jwt_client_auth_dpop` with a DPoP proof
  at `/token`). Optional `POST /challenge`, a Token Status List check, and refresh tokens bound to the
  instance key. Off until `[wallet_attestation]` has a client; see
  [docs/security/wallet-attestation.md](docs/security/wallet-attestation.md)
- [OpenID4VC High Assurance Interoperability Profile 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)
  (HAIP, issuer side): a checklist of the requirements that concern a Credential Issuer and its
  authorization server, with the status of each. Issuing SD-JWT VC and mdoc from one authorization
  is met. Signed Credential Issuer Metadata is a gap (#203); the FAPI 2.0 Security Profile provisions
  that HAIP takes are met. See
  [docs/security/haip.md](docs/security/haip.md) and
  [docs/security/fapi2-security-profile.md](docs/security/fapi2-security-profile.md)
- [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html)
  (authorization server): a checklist of the requirements of §5.3.2 and §5.4, with the status of each.
  Most are met as shipped; the others are met by registering the client (DPoP-bound or
  certificate-bound tokens, PAR, `private_key_jwt`, `tls_client_auth` or
  `self_signed_tls_client_auth`) and by server settings (lifetimes, TLS). A client with
  `security_profile = "fapi2"` (FAPI mode) gets the client-side constraints and the lifetimes at
  once. See
  [docs/security/fapi2-security-profile.md](docs/security/fapi2-security-profile.md), and
  [docs/fapi2.md](docs/fapi2.md) for a guide that you can run
- [FAPI 2.0 Message Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html)
  (authorization server): a checklist of the requirements for signed authorization requests (JAR,
  §5.3.1), signed authorization responses (JARM, §5.4.1) and signed introspection responses
  (RFC 9701, §5.5.1), with the status of each. It also covers §5.5.2, which a resource server
  meets with `IntrospectionVerifier` and `signed_response`. Signed Request Objects and JARM responses are met by
  registering the client (`--require-signed-request-object`, `--response-mode jwt`), not by
  `security_profile = "fapi2"` alone. See
  [docs/security/fapi2-message-signing.md](docs/security/fapi2-message-signing.md), and
  [docs/fapi2.md](docs/fapi2.md) for a guide that you can run
- JWT bearer authorization grant ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) §2.1,
  [RFC 7521](https://www.rfc-editor.org/rfc/rfc7521)): a client exchanges an assertion signed by a
  trusted external issuer (`komainu issuer`) for an access token. The assertion's `sub` is mapped
  to a komainu user. No refresh token is issued, and only confidential clients can use it
- An assertion is accepted once (`jti` replay protection), may be valid for at most 300 seconds
  (60 seconds of clock skew is tolerated), and must name the issuer URL or the token endpoint
  as `aud`. This limit is about the assertion only; access token lifetimes follow `[oauth]`
- Refresh token rotation for public clients without a sender-constrained token (FAPI 2.0: sender-constrained tokens are not rotated). Reusing a rotated refresh token revokes the whole token series
- Optional maximum lifetime of refresh tokens, counted from the creation of the grant
  (`[oauth] refresh_token_max_lifetime_secs`, no limit by default), as
  [RFC 10017](https://www.rfc-editor.org/rfc/rfc10017) §6.3.2.3 asks for browser-based apps
- CORS on `/token`, `/revoke` and `/par` for browser-based apps (RFC 10017 §6.3.3.4): a public
  client registers the origins of its pages (`--allowed-origin`), and only a `POST` from one of them
  gets `Access-Control-Allow-Origin`. Preflight requests (`OPTIONS`) are answered for any valid
  origin, since they carry no `client_id`; the `POST` response decides
- PKCE ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)), required for every client; only the
  `S256` method is supported
- Reusing an authorization code revokes the tokens issued from it
- Loopback redirect URIs (`http://127.0.0.1`, `http://[::1]`, `http://localhost`), for public
  clients only (a confidential client must use `https`, RFC 9700 §2.6), match without
  the port ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252) §7.3), so a native app can listen
  on any free port. `localhost` works but IP literals are recommended. The app must always send
  `redirect_uri` in the authorization request, because omitting it redirects to the registered
  URI, which does not carry the app's current port
- Private-use URI schemes for public clients (RFC 8252 §7.1) are rejected by default; with
  `allow_private_use_redirect_schemes = true` they are accepted and must contain a period (reverse
  domain name), for example `com.example.app:/cb`
- Remembered consent, which is not used for public clients (RFC 8252 §8.6), and a per-client
  `skip_consent` option
- JWT access tokens ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)), chosen per client: a
  client registered with `--access-token-format jwt` gets an access token that is a signed JWT
  (`typ: at+jwt`), with the audience (`--access-token-audience`) and signing algorithm
  (`--access-token-signing-alg`, RS256 by default) set on the client. The default is still the
  opaque token. A token for a resource server registered with `komainu resource-server register`
  is encrypted (JWE) to that resource server's key; see
  [Encrypted access tokens](docs/getting-started.md#encrypted-access-tokens). A DCR or CIMD client
  gets a JWT when `[registration]` or `[client_metadata_document]` sets `access_token_format = "jwt"`. See
  [JWT access tokens](#jwt-access-tokens)
- A library API to verify access tokens (`TokenService::verify_access_token`)
- CBOR ([RFC 8949](https://www.rfc-editor.org/rfc/rfc8949)) and COSE ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052), [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053)) in the `komainu-cose` crate.
  It is a library to use on its own, and the building block of `komainu-mdoc`
  ([#38](https://github.com/ryoshrimp/komainu/issues/38))
- SD-JWT issuance ([RFC 9901](https://www.rfc-editor.org/rfc/rfc9901)) in the `komainu-sd-jwt` crate.
  `komainu-vci` issues SD-JWT VCs with it, and `komainu-server` does so when the configuration has a
  `[credential_issuer]` section ([docs/credential-issuance.md](docs/credential-issuance.md)). It has no
  Holder or Verifier side
- SD-JWT VC issuance ([draft-ietf-oauth-sd-jwt-vc-28](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28)) in `komainu_sd_jwt::vc`: `vct` and the
  SD-JWT VC claims through typed setters, claims that must not be selectively disclosable
  refused, `typ: dc+sd-jwt`, and an `x5c` certificate chain in the header (`komainu-jose`). JWT VC
  Issuer Metadata (`/.well-known/jwt-vc-issuer`) is in `komainu-vci`, whose Credential Endpoint
  issues SD-JWT VCs with it. Type Metadata is not made
- Token Status List ([draft-ietf-oauth-status-list-21](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21))
  in the `komainu-status-list` crate: the Status Issuer and the Status Provider. It encodes the
  Status List, makes and signs Status List Tokens (JWT and CWT), allocates random entries without
  reuse, changes statuses, keeps them in memory or Postgres (`komainu-vc-postgres`), and
  `komainu-vc-http` serves the tokens and the Aggregation with an axum `Router`. With the feature `status-list` of `komainu-vci` (and of
  `komainu`), the Credential Endpoint gives every Credential a Status List entry and writes its
  `status` claim. `komainu-server` serves the lists with `[credential_issuer.status_list]` and
  changes a status with `komainu credential-status set`; there is no HTTP API to change a status,
  and the Verifier side (fetching and checking a token) is not included

Operations:

- Admin CLI for clients and users, plus database migrations
- Structured logs (`tracing`), audit events stored in the database, Prometheus metrics,
  `/healthz` and `/readyz`, periodic deletion of expired data, graceful shutdown
- PostgreSQL 16 or later is the only supported database

Secrets (tokens, codes, client secrets, session IDs) are stored only as SHA-256 hashes, passwords
are stored with Argon2id, and none of these values is written to the logs.

An authorization request that reuses the `code_challenge` of a code already issued to the same
client is rejected and audited (`authorization.pkce_challenge_reused`). An administrator can let
chosen origins embed the login and consent screens of a client in a frame (`--frame-ancestor`);
every other screen refuses framing.

See [docs/security/](docs/security/README.md) for one checklist per supported specification:
which requirements komainu meets, and an issue for each one it does not. Start with
[docs/security/rfc9700.md](docs/security/rfc9700.md) for how komainu measures up against
RFC 9700 (OAuth 2.0 Security Best Current Practice).

To protect an MCP server with komainu as its authorization server, see [docs/mcp.md](docs/mcp.md).
To issue Credentials with `komainu-server`, see [docs/credential-issuance.md](docs/credential-issuance.md).
To try FAPI 2.0 from client registration to a protected API, see [docs/fapi2.md](docs/fapi2.md).
To run the FAPI 2.0 conformance tests, see [docs/conformance/fapi2.md](docs/conformance/fapi2.md).

Not supported (yet): OpenID Connect, the implicit
and password grants, external identity providers, rate limiting of logins and of `POST /register` (do both in the reverse proxy), TLS termination (use a reverse proxy),
translations of the built-in screens (they are English only; see
[Embedding](#embedding-as-a-library) to replace them), and a REST/UI for administration.

## Quick start

You need Rust 1.100 and a PostgreSQL 16+ database (for example
`docker run -d -e POSTGRES_USER=komainu -e POSTGRES_PASSWORD=komainu -e POSTGRES_DB=komainu -p 5432:5432 postgres:16-alpine`).

```sh
cargo build --release
export PATH="$PWD/target/release:$PATH"

cat > komainu.toml <<'TOML'
[server]
listen = "127.0.0.1:8080"
public_base_url = "http://localhost:8080"
allow_insecure_http = true   # local development only

[database]
url = "postgres://komainu:komainu@localhost:5432/komainu"

[session]
cookie_secure = false        # local development only

[[scopes]]
name = "read"
description = "Read your data"
TOML

komainu migrate
komainu client create --name demo --grant-type client_credentials --scope read
komainu serve
```

`client create` prints `client_id` and `client_secret`. The secret is shown only once. In another
terminal, put the two values in `CLIENT_ID` and `CLIENT_SECRET`:

```sh
curl -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials -d scope=read \
  http://localhost:8080/token
```

[docs/getting-started.md](docs/getting-started.md) walks through the whole flow, including the
authorization code grant and refresh tokens.

## Configuration

komainu reads a TOML file given by `--config <PATH>`, or `./komainu.toml` when it exists.
Environment variables override the file: `KOMAINU_<SECTION>__<KEY>`, for example
`KOMAINU_DATABASE__URL`. `[[scopes]]` can only be set in the file.
[config/komainu.example.toml](config/komainu.example.toml) lists every item with its default.

| Section | Items |
|---|---|
| `[server]` | `listen`, `public_base_url` (required), `allow_insecure_http`, `content_security_policy`, `shutdown_timeout_secs` |
| `[ops]` | `listen` for `/healthz`, `/readyz` and `/metrics` |
| `[database]` | `url` (required), `max_connections`, `acquire_timeout_secs` |
| `[session]` | `cookie_secure`, `ttl_secs` |
| `[device_authorization]` | `enabled`, `ttl_secs`, `verification_uri_complete` |
| `[oauth]` | lifetimes of codes, access tokens, refresh tokens and authorization requests, `require_state` |
| `[clients]` | `allow_public`, `allow_private_use_redirect_schemes` |
| `[registration]` | `mode` (`disabled`, `initial_access_token` or `open`), `allowed_scopes`, `access_token_audiences`, `access_token_format`, `access_token_signing_alg`, `unused_client_ttl_secs`, `require_software_statement` |
| `[client_metadata_document]` | `enabled`, `allowed_hosts`, `allowed_scopes`, `access_token_audiences`, `access_token_format`, `access_token_signing_alg`, `max_document_bytes`, `unused_client_ttl_secs` |
| `[metadata]` | `service_documentation`, `op_policy_uri`, `op_tos_uri`, `ui_locales_supported`, `publish_scopes`, `signed_metadata` |
| `[[scopes]]` | `name` and `description` of every scope clients may use |
| `[cleanup]` | `enabled`, `interval_secs`, `grace_secs`, `audit_retention_days` |
| `[log]` | `format` (`json` or `pretty`), `filter` (`RUST_LOG` takes precedence) |

`public_base_url` must be `https` unless `server.allow_insecure_http = true`. Run komainu behind a
reverse proxy that terminates TLS. The ops listener has no authentication; keep it on a private
address.

`server.content_security_policy` sets the `Content-Security-Policy` of the HTML screens (the
default allows only inline styles). `frame-ancestors 'none'` is always added, so a value that
contains `frame-ancestors` is rejected.

## Command line

```
komainu [--config PATH] <COMMAND>

komainu serve [--migrate]
komainu migrate
komainu client create --name NAME [--type confidential|public] [--auth-method M]
                      [--redirect-uri URI]... [--grant-type G]... [--scope "a b"]
                      [--default-scope "a"] [--skip-consent] [--introspection-allowed]
                      [--introspection-resource URI]...
                      [--introspection-signed-response-alg ES256|RS256]
                      [--response-mode query|query.jwt|jwt]...
                      [--authorization-signed-response-alg ES256|RS256]
                      [--output text|json]
                      [--access-token-format opaque|jwt] [--access-token-audience URI]...
                      [--access-token-signing-alg RS256|ES256]
                      [--authorization-details-types "type1 type2"]
                      [--dpop-bound-access-tokens true|false] [--security-profile fapi2]
                      [--tls-client-certificate-bound-access-tokens true|false]
komainu client create --name NAME --auth-method private_key_jwt --grant-type client_credentials
                      (--jwks-file PATH | --jwks-uri URL) [--scope "a b"]
komainu client create --name NAME --auth-method tls_client_auth --grant-type client_credentials
                      (--tls-client-auth-subject-dn DN | --tls-client-auth-san-dns NAME |
                       --tls-client-auth-san-uri URI | --tls-client-auth-san-ip IP |
                       --tls-client-auth-san-email EMAIL)
komainu client create --name NAME --auth-method client_secret_basic --grant-type client_credentials
                      --introspection-allowed --introspection-resource URI (--jwks-file PATH | --jwks-uri URL)
                      --introspection-encrypted-response-alg ALG --introspection-encrypted-response-enc ENC
komainu client list | show | update | rotate-secret | disable | enable | delete
komainu resource-server register --uri URI (--jwks-file PATH | --jwks-uri URL) --alg ALG --enc ENC
komainu resource-server list | show URI | update URI | remove URI
komainu credential-key create --usage USAGE [--subject DN] [--format text|json]
komainu credential-key attach-cert KID --chain FILE
komainu credential-key list [--format text|json] | revoke KID
komainu credential-data set --user NAME --configuration ID [--pending]   # the claims are JSON on standard input
komainu credential-data show | ready | delete --user NAME --configuration ID
komainu credential-data list [--user NAME]
komainu credential-offer create --configuration ID... [--by-reference] [--output uri|json]
komainu credential-status list --user NAME [--configuration ID]
komainu credential-status set --list ID --index N --status valid|invalid|suspended
komainu access-token create --label L [--expires-in-secs N] [--max-uses N] [--output text|json]
komainu access-token list | revoke
komainu issuer create --issuer ID (--jwks-file PATH | --jwks-uri URL) [--client CLIENT_ID]... [--software-statements allow|deny]
komainu issuer list | show | update | disable | enable
komainu issuer map-subject ID --subject SUB --username NAME
komainu issuer unmap-subject ID --subject SUB
komainu issuer list-subjects ID
komainu user create USERNAME     # the password is the first line of standard input
komainu user set-password | list | show | disable | enable
komainu user claims set (--user NAME | --subject SUB)    # the claims are JSON on standard input
komainu user claims show | delete (--user NAME | --subject SUB)
```

`user claims` stores the claims about a resource owner, such as `name` and `email`. `set` replaces
them as a whole. No endpoint returns them yet: there is no UserInfo endpoint.

`private_key_jwt` clients have no secret, so `client create` prints none and `rotate-secret` refuses
them. A trusted issuer has its public keys either as an inline JWK Set (`--jwks-file`) or as a
`jwks_uri` (`--jwks-uri`, https); `issuer update` can switch between the two. The `jwks_uri` of an
issuer is fetched for the jwt-bearer grant and for software statements, with the same rules and
cache as the `jwks_uri` of a client: the keys are kept for at most an hour, and an unknown `kid`
fetches them again at most once a minute. An issuer that sets no `kid` and replaces its key is
refused until the cache expires (up to an hour), and a withdrawn key stays valid that long.

A trusted issuer can be used only by the clients listed with `--client`, and such a client needs
`--grant-type urn:ietf:params:oauth:grant-type:jwt-bearer`. `--client` may be omitted when the issuer
is created with `--software-statements allow` (an issuer that only signs software statements for
dynamic client registration); with `deny` (the default) it is still required, and leaving it out is
a usage error (exit 2). `client delete` deletes a client of any origin logically and revokes its
grants; the cleanup job removes it for good after `cleanup.grace_secs`.

Run `komainu --help` or `komainu client create --help` for all options. Exit codes: 0 success,
1 runtime error, 2 usage or configuration error, 3 not found, 4 already exists. Disabling a client
makes every access token it received invalid.

## Dynamic client registration

Off by default (`[registration] mode = "disabled"`; `POST /register` is `404`). Set the mode to
turn it on:

- `initial_access_token`: `POST /register` needs `Authorization: Bearer <initial access token>`.
  An administrator issues one with the CLI; the token is shown once.
- `open`: anyone can register a client. komainu has no rate limit for `POST /register`; limit it
  in the reverse proxy in front of komainu.

```toml
[registration]
mode = "initial_access_token"
allowed_scopes = ["read"]           # omitted: every scope of [[scopes]]
access_token_format = "opaque"      # "opaque" | "jwt"; jwt needs access_token_audiences and [signing]
access_token_signing_alg = "ES256"  # "ES256" | "RS256"; used only for jwt
unused_client_ttl_secs = 86400      # delete a dynamic client that was never used; 0 turns it off
```

```sh
komainu access-token create --label partner --max-uses 1 --expires-in-secs 86400
curl -s https://auth.example/register -H "Authorization: Bearer $INITIAL_ACCESS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"client_name":"Demo","redirect_uris":["https://app.example/cb"],"grant_types":["authorization_code"]}'
komainu access-token list
komainu access-token revoke ID
```

The `201` response has `client_id`, the `client_secret` (for a secret method; shown only then),
`registration_access_token` and `registration_client_uri`. The client reads, replaces and deletes
its registration with `GET`, `PUT` and `DELETE` on `registration_client_uri`, using the
registration access token. A dynamic client gets no consent skipping and no introspection rights,
and opaque access tokens unless `access_token_format = "jwt"`; the consent and login screens call
it an unverified application and show the host of its redirect URI. Software statements signed by
an issuer created with `--software-statements allow` are accepted (`require_software_statement`
makes them mandatory).
`komainu client delete CLIENT_ID` deletes any client. The metadata advertises
`registration_endpoint` when registration is on. See
[docs/security/rfc7591.md](docs/security/rfc7591.md) and
[docs/security/rfc7592.md](docs/security/rfc7592.md).

## Client ID metadata documents

A client may use an `https` URL as its `client_id` instead of registering. komainu implements
[draft-ietf-oauth-client-id-metadata-document-03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03)
(2026-11-02); the draft is not final, and the checklist is for that version only. The first
`/authorize` for the URL fetches the JSON document, validates it and creates a client with the
origin `metadata_document`. Later requests use the stored client until the cache time of the
response (`Cache-Control: max-age`, clamped to 5 minutes to 24 hours, 1 hour by default) ends.

To turn it on:

1. Set `[client_metadata_document] enabled = true`.
2. Set `allowed_hosts` to the hosts you trust (`app.example.com` or `*.example.com`). Empty
   accepts every host, so any site on the Internet can make a client; use a list in production.
3. The server binary fetches documents by itself. A program that embeds the `komainu` crate needs
   its `reqwest` feature (on by default), or its own fetcher passed with
   `KomainuBuilder::with_metadata_document_fetcher`. Without either, `KomainuBuilder::build`
   returns `BuildError::MissingMetadataDocumentFetcher`.

```toml
[client_metadata_document]
enabled = true
allowed_hosts = ["*.example.com"]
allowed_scopes = ["read"]           # empty: every scope of [[scopes]] (unlike [registration])
access_token_format = "opaque"      # "opaque" | "jwt"; jwt needs access_token_audiences and [signing]
access_token_signing_alg = "ES256"  # "ES256" | "RS256"; used only for jwt
max_document_bytes = 5120           # 1 to 65536
unused_client_ttl_secs = 86400      # delete a client never used; 0 turns it off, else at least 3600
```

The document is fetched with SSRF protection (`https` only, no redirects, no proxy, global
addresses only). The consent and login screens call these clients unverified applications and show
the host of the `client_id` and of the redirect URI. `skip_consent` is always false (a recorded consent still skips the screen for `private_key_jwt` clients, never for public ones), and they get no
introspection rights. A document must not contain a client secret; a client uses `none` or
`private_key_jwt`.

Admins: `komainu client disable CLIENT_ID` stops a client, revokes its grants and keeps the
row, so it stays disabled after a new fetch; use it to block a URL. `komainu client delete
CLIENT_ID` is a soft delete that frees the URL only after the cleanup job purges the row; until
then the URL cannot be used. A client that was never used is deleted by the cleanup job after
`unused_client_ttl_secs`, only while `[client_metadata_document] enabled = true`.

Limits to know: the `client_id` host on the screens has no port, and turning the feature off makes
the stored clients unknown (tokens already issued stay valid until they expire). See the notes in
[docs/security/client-id-metadata-document.md](docs/security/client-id-metadata-document.md).

## JWT access tokens

By default the access token is a random opaque string. A client registered with
`--access-token-format jwt` gets an [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) JWT instead,
so a resource server can check it with the public keys at `GET /jwks`, without calling komainu.
An access token encrypted to a registered resource server is decrypted first, with
`JwtVerifier::decryption_keys`; see
[Encrypted access tokens](docs/getting-started.md#encrypted-access-tokens).
Signing must be on (`[signing]`, see [docs/getting-started.md](docs/getting-started.md)), and
`algorithms` must contain the client's `--access-token-signing-alg` (RS256 by default). Clients
that register through DCR or CIMD get JWTs with `access_token_format = "jwt"` in `[registration]`
or `[client_metadata_document]` (`access_token_signing_alg` is `ES256` by default there).

```sh
komainu client create --name api-client --grant-type client_credentials --scope read \
  --access-token-format jwt --access-token-audience https://api.example
```

`--access-token-audience` (1 to 10 times) is the list of resource servers (`https` URIs, `http` for
loopback) the client may ask for with `resource` ([RFC 8707](docs/security/rfc8707.md)). `aud` is
the values the client asked for, as given: a string for one value, an array for several. A client
with two or more must send `resource` on `POST /token`; with one, it is the default `aud`.
`komainu client update` can change the format later; tokens issued before the change work until
they expire. The token holds `iss`, `sub` (the user, or the `client_id` for the client credentials
grant), `aud`, `exp`, `iat`, `jti`, `client_id` and `scope`, and is stored by hash, so `/revoke` and
`verify_access_token` accept it as before.

A resource server checks, as RFC 9068 §4 says:

1. the header `typ` is `at+jwt` (compare without regard to case; `application/at+jwt` is also fine)
2. `alg` is the one you expect (`RS256` or `ES256`), never `none`
3. the signature, with the key of `GET /jwks` that matches `kid` (fetch the JWKS again for an
   unknown `kid`)
4. `iss` is exactly the `issuer` of the authorization server metadata
5. `aud` contains the resource server's own identifier
6. `exp` is in the future (allow a clock skew of tens of seconds at most)
7. decide with `scope`; a `sub` equal to `client_id` is the client, not a user

The `JwtVerifier` of the `komainu-resource-server` crate (feature `jwt`) does steps 1 to 6 for you and maps the claims
for step 7 (see its [documentation](crates/resource-server/src/jwt/mod.rs)): give it to `BearerLayer` as the
`TokenVerifier`. It gets and caches the keys, and fetches them again for an unknown `kid`.

To do the steps by hand with `komainu-jose`: `jwt::decode` does 1 to 6, with two caveats. It takes the algorithm from the
key that `kid` selects and does not compare it with the one you expect, so pass only keys of the
expected algorithm (that is step 2). It does not fetch the JWKS again for an unknown `kid`; it
fails with `KeyNotFound`, and refetching is up to you.

```rust
use komainu_jose::{JwkSet, jwt::{self, Validation}};

let jwks = JwkSet::from_json(&jwks_json)?; // the body of GET /jwks
let validation = Validation::new("https://auth.example", "https://api.example")
    .require_typ("at+jwt");
let decoded = jwt::decode::<MyClaims>(token, jwks.keys(), &validation, now)?;
// MyClaims: #[derive(Deserialize)] struct { client_id: String, scope: Option<String> }
```

**Revocation does not reach a resource server that checks the JWT itself.** `/revoke`, a reused
authorization code and disabling a client revoke the grant in komainu, but a resource server that
only verifies the signature accepts the token until `exp` (`oauth.access_token_ttl_secs`). Use a
short TTL, or let the resource server ask komainu with `POST /introspect` (RFC 7662): register it
with `komainu client create ... --introspection-allowed --introspection-resource URI` and send the token with `curl -u
<id>:<secret> -d token=... http://localhost:8080/introspect`. The answer is `active: false` as soon
as the grant is revoked. Details: [docs/security/rfc9068.md](docs/security/rfc9068.md) and
[docs/security/rfc7662.md](docs/security/rfc7662.md).

### Upgrading to Resource Indicators (RFC 8707)

Run `komainu migrate` (migration `0010`; existing grants get the audience of their client). Then:

- Every existing introspection client has no `introspection_resources` and sees every token as
  `active: false` until you run
  `komainu client update CLIENT_ID --introspection-resource https://api.example`. `komainu serve` logs a
  warning for each one. Until then any other `client update` of it fails too, and
  `--introspection-allowed false` needs `--clear-introspection-resources` in the same command.
- A client with two or more `--access-token-audience` values must send `resource` on
  `POST /token`; without it the answer is `400 invalid_target`.
- Tokens issued before the upgrade, and tokens with no audience (a client with no
  `--access-token-audience`), are `active: false` at `/introspect`.
- A remembered consent of a client with an allow list does not cover the new request, so the
  consent screen shows once more.

The full list is in [docs/security/rfc8707.md](docs/security/rfc8707.md#upgrading).

## Rich Authorization Requests (RFC 9396)

Declare the types the server supports, then give each client the ones it may use:

```toml
[[authorization_details_types]]
type = "payment_initiation"
description = "Initiate a payment from your account"
```

```sh
komainu client create --name bank-app --redirect-uri https://app.example/cb --scope read \
  --access-token-audience https://bank.example \
  --authorization-details-types "payment_initiation"
```

See [docs/getting-started.md](docs/getting-started.md#rich-authorization-requests-optional) and
the checklist [docs/security/rfc9396.md](docs/security/rfc9396.md).

## Embedding as a library

The `komainu` crate re-exports the library crates behind features and assembles them with
`Komainu::builder()`: you give it a store, optionally your own authenticator
(`ResourceOwnerAuthenticator`) and your own screens (`ScreenRenderer`), and get the use case
services and an axum `Router` to merge into your app. A screen renderer only returns the HTML;
komainu keeps the status codes, headers, cookies and CSRF checks. Examples:

```sh
cargo run -p komainu --example minimal          # PostgreSQL (DATABASE_URL) and the default screens
cargo run -p komainu --example custom_screens   # in-memory store and a Japanese login screen
cargo run -p komainu --example resource_server  # a protected /api/items in the same process (komainu::resource_server)
```

The `komainu-testkit` crate has in-memory adapters and a conformance suite
(`komainu_testkit::conformance`) to check your own store implementation.

## Crates

| Crate | Role |
|---|---|
| `komainu` | facade: re-exports and `Komainu::builder()` |
| `komainu-testkit` | in-memory adapters and store conformance tests |
| `komainu-domain` | aggregates, value objects, domain events |
| `komainu-application` | use cases and the ports (traits) they need |
| `komainu-adapter-postgres` | PostgreSQL implementation of the ports, with migrations |
| `komainu-adapter-std` | clock, CSPRNG and Argon2 password hasher |
| `komainu-adapter-reqwest` | `ReqwestJwksFetcher`, `ReqwestMetadataDocumentFetcher` and `ReqwestStatusListFetcher`, which fetch client `jwks_uri`, client ID metadata documents and Status List Tokens, and `StatusListAttestationCheck`, the `AttestationStatusCheck` that checks the `status` of an attestation against a Status List Token |
| `komainu-resource-server` | RFC 6750 helper for resource servers: token extraction, `WWW-Authenticate` challenges, an axum layer that does not accept a token with a `cnf` claim as a Bearer token (`mtls` feature: it accepts a certificate-bound token when the `Client-Cert` header of a trusted proxy matches); `jwt` feature: `JwtVerifier`, a `TokenVerifier` that checks RFC 9068 JWT access tokens locally, for a resource server in another process; `introspection` feature: `IntrospectionVerifier`, a `TokenVerifier` that asks the authorization server's RFC 7662 introspection endpoint about every token, for a resource server in another process (`introspection-jwt` feature: it can ask for a signed RFC 9701 JWT answer and verify it) |
| `komainu-vci` | Credential Issuer metadata (OpenID4VCI 1.0 §12.2): configurations for `dc+sd-jwt` and `mso_mdoc`, a checking builder for the metadata served at `/.well-known/openid-credential-issuer`; JWT VC Issuer Metadata (`/.well-known/jwt-vc-issuer`); the Credential Endpoint (immediate issuance of `dc+sd-jwt`, and `mso_mdoc` with the feature `mdoc`), the Credential Offer endpoint and store; with `qr`, `qr_svg`; with the feature `status-list`, a Status List entry and `status` claim for every Credential; depends only on `komainu-jose` and `komainu-sd-jwt` (plus `komainu-mdoc` and `komainu-cose` with the feature `mdoc`, and `komainu-status-list` with the feature `status-list`); no HTTP framework |
| `komainu-vc-postgres` | PostgreSQL stores (sqlx) with migrations for `komainu-vci` (`PostgresIssuanceStore`, `PostgresCredentialOfferStore`, feature `vci`) and `komainu-status-list` (`PostgresStatusListStore`, feature `status-list`) |
| `komainu-vc-http` | axum `Router`s for `komainu-vci` (Credential Issuer metadata, JWT VC Issuer Metadata, Nonce Endpoint, Credential, Deferred Credential and Notification Endpoints behind a `BearerLayer`, Credential Offer) and, with the feature `status-list`, for `komainu-status-list` (Status List Tokens and the Aggregation) |
| `komainu-http` | axum router and screens |
| `komainu-server` | the `komainu` binary |
| `komainu-jose` | JWS, JWK and JWT with RS256 and ES256; `jwe`: JWE Compact Serialization (`ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A256KW` on P-256 and `RSA-OAEP-256`, with `A128GCM` and `A256GCM`); JWK Thumbprint types, JWK Thumbprint URI (RFC 9278) and the `cnf` claim (RFC 7800); `x509`: CSRs and certificate chain validation, including the mdoc Document Signer profile of ISO/IEC 18013-5 Annex B.1.4 |
| `komainu-cose` | CBOR ([RFC 8949](https://www.rfc-editor.org/rfc/rfc8949)) with deterministic encoding, COSE_Sign1 with ES256 and COSE_Key for P-256 ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052), [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053)); the building block of `komainu-mdoc` |
| `komainu-mdoc` | mdoc (ISO/IEC 18013-5) issuer side: `IssuerSignedItem`s, the Mobile Security Object, `issuerAuth` and `IssuerSigned`, signed in the process or by an external signer, and read back with checks; depends on `komainu-cose` and `komainu-jose` |
| `komainu-sd-jwt` | SD-JWT ([RFC 9901](https://www.rfc-editor.org/rfc/rfc9901)) issuance: Disclosures, decoy digests, `cnf`, signing with `komainu-jose` or an external signer; SD-JWT VC (draft-ietf-oauth-sd-jwt-vc-28) in the `vc` module |
| `komainu-status-list` | Token Status List (draft-ietf-oauth-status-list-21) for the Status Issuer and the Status Provider: Status List encoding, Status List Tokens (JWT and CWT), index allocation, status updates and `MemoryStore`; depends only on `komainu-jose` and `komainu-cose` |

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features pg-tests -- -D warnings
cargo test --workspace
cargo test --workspace --features pg-tests   # needs Docker (a shared PostgreSQL container)
```

The database tests share one PostgreSQL container (`komainu-test-postgres-16-v1`, started by the private `komainu-test-support` crate) and create an empty database per test. The container is left running after the tests so that later runs reuse it. Remove it when you no longer need it:

```sh
docker rm -f -v komainu-test-postgres-16-v1
```

If you have [cargo-nextest](https://nexte.st) installed, `cargo nextest run --workspace` runs the same tests faster; nextest skips doctests, so also run `cargo test --doc --workspace`.

Branches, the pull request flow and releases are described in [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
