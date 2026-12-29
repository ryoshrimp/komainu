# Changelog

All notable changes to komainu are documented in this file. All crates in the workspace share
one version number.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the version is `0.x`,
a breaking change bumps the minor version.

## [Unreleased]

### Added

- Claims about a resource owner, such as the name and the email address (#34). No endpoint returns
  them yet: there is no UserInfo endpoint.
  - The port `UserClaims` with `UserClaimsRequest` and `UserClaimsError`, and its default
    implementation `StoredUserClaims`. `KomainuBuilder::user_claims` replaces it, and
    `Komainu::user_claims` returns the one in use. `find_user_claims`, `claim_names_for_scope` and
    `validate_user_claims` (`komainu_application`).
  - `AdminService::set_user_claims`, `get_user_claims` and `delete_user_claims`, for a user or for
    any subject (`UserClaimsOwner`). A change is audited as `user.claims_updated` or
    `user.claims_deleted`, without claim names or values.
  - `komainu user claims set`, `show` and `delete`.
  - `komainu-testkit` has `StaticUserClaims` and `TestEnv::with_user_claims`.
  - The PostgreSQL schema needs migration 0036 (run `komainu migrate`).
- The OAuth 2.0 Device Authorization Grant ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628); #33):
  `POST /device_authorization`, the `/device` screens and the `device_code` grant at `/token`. Off
  by default; `komainu-server` turns it on with `[device_authorization]` and `komainu client create`
  takes the grant type. The metadata has `device_authorization_endpoint` while it is on. A library
  user turns it on with `ApplicationConfig::with_device_authorization`, and gets
  `Komainu::device_authorization`, `DeviceAuthorizationService` and four new `ScreenRenderer` methods
  with default implementations. Only clients registered by an administrator can use the grant.
  See [Getting started](docs/getting-started.md#device-authorization-grant-optional) and the
  checklists for [RFC 8628](docs/security/rfc8628.md) and [RFC 10027](docs/security/rfc10027.md).
- The PostgreSQL schema needs migration 0035 (run `komainu migrate`).
- Your own login page (#34): with `ApplicationConfig::with_login(LoginMode::External { login_url })`,
  `GET /login` redirects (`303`) to `login_url` with `request_id`, and after you have identified the
  user, `Komainu::complete_login` (`AppState::complete_login`, or
  `AuthorizationService::complete_login`) signs them in and the authorization continues.
  `Komainu::login_form` reads what the page needs. Your route must always report
  `AuthenticatedUser::auth_time`, the time the user really authenticated: without it the login
  fails. `ResourceOwnerAuthenticator` must be given
  (only `is_active` is called). `POST /login` answers `400`. The audit event `login.succeeded` has
  the `method` `external`. `AuthorizationService::login_mode` returns the setting. With the
  Device Authorization Grant, a `GET /device` without a session redirects to `login_url` with
  `device_login` (and `user_code` when the code from `verification_uri_complete` is carried
  over), and `Komainu::complete_device_login` (`AppState::complete_device_login`, or
  `DeviceAuthorizationService::complete_login` after your own CSRF check) signs the user in.
  `POST /device/login` answers `400`. A `login_url` with `request_id`, `device_login` or
  `user_code` in its query is rejected.
- The built-in login screen pre-fills the username with `login_hint` (#34). `LoginFormView` has
  `reauthenticate`, `max_age`, `acr_values` and `login_hint`, and `Debug` of `LoginScreen` does not
  show `username`.
- The authentication context of a login (`auth_time`, `acr`, `amr`) is recorded on the login
  session and carried to the authorization request, the authorization code, the device
  authorization that the user allows, and the grant
  (#34). The built-in login reports `amr` `["pwd"]`. New types in `komainu_domain`: `Acr`, `Amr`,
  `AuthenticationContext`, `MaxAge`, `Prompt`, `LoginHint` and `AuthenticationRequirements`, and
  `komainu_application::AuthenticatedUser`. The audit event `login.succeeded` has the detail
  `method` (`password`). The PostgreSQL migration 0037 adds the columns; existing login sessions
  get `auth_time` = `created_at`.
- `/authorize` and `/par` (also in a request object) read `nonce`, `max_age`, `acr_values`,
  `prompt` and `login_hint` (#34). A malformed `max_age`, `acr_values` or `prompt` is
  `invalid_request`, a repeated parameter of the five too, and a malformed `login_hint` is
  ignored. The values are saved with the authorization request (`nonce` only with the pushed
  request). `max_age`, `acr_values` and `prompt` are enforced as described under Changed.

### Changed

- Breaking (new method): `UnitOfWork::user_claims`. A custom store must implement
  `UserClaimsRepository`; the conformance suite of `komainu-testkit` has the new case
  `user_claims_roundtrip`.
- Breaking (new member): `Dependencies::user_claims`. Code that builds `Dependencies` with a struct
  literal no longer compiles.
- Breaking (new variants), for code that matches these enums exhaustively:
  `AdminError::InvalidUserClaims`, and `AuditKind::UserClaimsUpdated` and `UserClaimsDeleted`
  (`komainu_application`).
- Breaking (new methods): `UnitOfWork::device_authorizations` and `user_code_attempts`. A custom
  store must implement `DeviceAuthorizationRepository` and `UserCodeAttemptRepository`; the
  conformance suite of `komainu-testkit` has cases for both.
- Breaking (new members): `PurgeCounts::device_authorizations` and `user_code_attempts`.
- Breaking (new variants), for code that matches these enums exhaustively: `GrantType::DeviceCode`,
  `GrantOrigin::DeviceCode`, the `AuditKind` variants of the grant and
  `ApplicationConfigError::DeviceAuthorizationTtlOutOfRange`.
- Breaking (new member): `TokenRequest::device_code`. Code that builds `TokenRequest` with a struct
  literal no longer compiles.
- Breaking: the URN `urn:ietf:params:oauth:grant-type:device_code` is now a built-in grant type. If
  you register your own `ExtensionGrant` with it (`KomainuBuilder::grant_handler`),
  `KomainuBuilder::build` returns `BuildError::InvalidExtension` ("clashes with a built-in grant
  type"), even when the Device Authorization Grant is off.
- The message of the client rule about `refresh_token` is now
  `refresh_token requires the authorization_code or device_code grant`.
- Breaking (arguments): `AuthorizationService::login_form` takes `Option<&OpaqueToken>`, the CSRF
  token of the browser; `login_hint` is returned only when it matches the request (#34).
- Breaking (new fields and variants). A struct literal of `LoginFormView` must set
  `reauthenticate`, `max_age`, `acr_values` and `login_hint`. `ApplicationConfigError`, matched
  exhaustively, has `LoginUrlInvalid`, `LoginUrlInsecure`, `LoginUrlHostMismatch` and
  `PasswordLoginDisabledWithoutIdentityProvider`.
- The message of `BuildError::MissingComponent` is now "{name} is required and has no default in
  this configuration". `AuthorizationService::login` returns `RequestNotFound` unless the login
  mode is `Screen { password: true }`, which is the default.
- `/authorize`, `/authorize/resume` and an approval at `/authorize/decision` check the login
  session against `max_age`, `prompt` and `acr_values` (#34): the user is asked to sign in again,
  or the request ends with `login_required` or `unmet_authentication_requirements`.
  `prompt=none` shows no screen and ends with `login_required` or `consent_required`; a client
  registered by an administrator is redirected even without a login session, and a dynamic or
  metadata document client gets a `403` error page instead. A request without these parameters
  behaves as before. `ApplicationConfig::with_acr_values_supported` lists the `acr` values that
  signing in again can reach.
- Breaking (return type): `AuthorizationService::decide` returns an `AuthorizeOutcome`
  (`Redirect` or `ErrorRedirectConfirmation`) instead of the `Location` string.
- Breaking (new variants), for code that matches these enums exhaustively:
  `AuthorizeError::LoginRejected` and `AuthorizeErrorCode::{LoginRequired, ConsentRequired,
  UnmetAuthenticationRequirements}`. `komainu_http::ErrorKind` has `LoginRejected` (`403`).
- Breaking (return type of a port): `AuthenticationOutcome::Authenticated` holds an
  `AuthenticatedUser` instead of a `Subject`. A `ResourceOwnerAuthenticator` returns
  `AuthenticatedUser::new(subject)`.
- Breaking (arguments): `LoginSession::start` takes an `AuthenticationContext`,
  `AuthorizationRequest::approve` takes one too, and `AuthorizationRequest::deny` takes
  `Option<Subject>`.
- Breaking (new fields). A struct literal must set them: `LoginSessionRecord::authentication`,
  `NewAuthorizationRequest::authentication_requirements`,
  `AuthorizationRequestRecord::{authentication_requirements, login_completed_at, authentication}`,
  `AuthorizationCodeRecord::authentication`, `GrantRecord::authentication` and
  `AuthorizeParams::{nonce, max_age, acr_values, prompt, login_hint}`. A custom store
  persists them (`run_store_conformance` checks it).
- Breaking (new variants), for code that matches these enums exhaustively:
  `LoginError::Inactive` and `LoginError::InvalidAuthentication`. The `subject` of
  `AuthorizationRequestEvent::Denied` is now an `Option<Subject>`.

## [0.1.0-alpha.6] - 2026-12-28

### Added

- A guide for FAPI 2.0, [docs/fapi2.md](docs/fapi2.md), that you can run from top to bottom: register a FAPI
  client, get a DPoP-bound token, set up a proxy for mutual TLS (`tls_client_auth` and
  `self_signed_tls_client_auth`, certificate-bound tokens), sign requests (JAR), authorization responses (JARM) and
  introspection responses (RFC 9701), protect an API with `fapi_resource_server` and `BearerLayer`, sign HTTP
  messages (RFC 9421), and find the conformance tests (#290).
- The example `fapi_client` of `komainu` (features `std` and `http-signatures`), which makes what a
  FAPI 2.0 client needs by hand: a P-256 key and its JWK Set (with an `x5c` certificate if given), a
  `private_key_jwt` assertion, DPoP proofs, a Request Object, and the HTTP message signature
  (RFC 9421) of a request; it also checks a JWT that the server returned (#290).
- `komainu` has a feature `http-signatures` (off by default). It enables
  `komainu::resource_server::http_signatures` (RFC 9421 HTTP Message Signatures,
  `HttpSignatureLayer`) without the features `http` or `vci`. It pulls in `reqwest` for
  `JwksUriClientKeys`, even if the feature `reqwest` is off.
- `komainu_resource_server::proxy` (feature `mtls`): `TrustedNetworks` (the trusted address
  ranges), and `client_certificate`, `client_certificate_chain` and `remove_client_certificate`
  (RFC 9440 `Client-Cert` and `Client-Cert-Chain`). `komainu-http` and `MtlsConfig` use them.
- Signed introspection responses for `IntrospectionVerifier` ([RFC 9701](https://www.rfc-editor.org/rfc/rfc9701);
  FAPI 2.0 Message Signing §5.5.2; #152). `komainu-resource-server` has a feature
  `introspection-jwt` (it adds the dependency `komainu-jose`; `introspection` alone does not) and
  `introspection::SignedResponse`. `IntrospectionVerifierBuilder::signed_response` makes the
  verifier send `Accept: application/token-introspection+jwt`, accept only a JWT answer (a JSON
  answer is an error), and check the signature, `typ`, `iss`, `aud` (its own `client_id`) and `iat`
  before it reads `token_introspection`. The keys come from a JWKS (`KeySource`, shared with
  `JwtVerifier`), and an unknown `kid` fetches it once. The algorithms have no default; allow
  `Algorithm::Es256` only for FAPI 2.0. A JWE answer is not decrypted. Without `signed_response`
  nothing changes: the verifier asks for JSON. The checklist rows are
  [§5.5.2 of FAPI 2.0 Message Signing](docs/security/fapi2-message-signing.md) and
  [RFC 9701](docs/security/rfc9701.md).
- FAPI 2.0 Message Signing checklist ([docs/security/fapi2-message-signing.md](docs/security/fapi2-message-signing.md);
  #41). It lists the requirements for signed authorization requests (JAR), signed authorization
  responses (JARM) and signed introspection responses (RFC 9701), with the status of each. The
  FAPI sections of the RFC 9101, JARM and RFC 9701 checklists refer to it.
- HTTP Message Signatures ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421), with the
  `Content-Digest` field of [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530); #41).
  `komainu-resource-server` has a feature `http-signatures` with the module `http_signatures`:
  `HttpSignatureLayer` and `HttpSignatureConfig` (inside `BearerLayer`) verify the signature of a
  request and sign the response; `RequestVerifier` and `RequestPolicy`, `ResponseSigner` and
  `RequestSigner`; `ClientKeyResolver` with `StaticClientKeys` and `JwksUriClientKeys` (the keys
  of a client from its `jwks_uri`); `SignatureNonceCache` and `InMemorySignatureNonceCache`; and
  `jwks_router`. Only `ecdsa-p256-sha256` is supported. A response to a signed request covers
  every component of the request signature; `ResponseSigner::with_request_signature(true)` also
  covers its `Signature` and `Signature-Input` (off by default, on in `ResponseSigner::fapi2`).
  `RequestPolicy::fapi2()`,
  `ResponseSigner::fapi2` and `RequestSigner::fapi2` follow the FAPI 2.0 Http Signatures draft.
  `ProtectedResourceMetadata::with_jwks_uri` sets `jwks_uri` (RFC 9728 §2), the URL of the keys
  that responses are signed with. The checklist is
  [docs/security/rfc9421.md](docs/security/rfc9421.md).
- Mutual TLS client authentication ([RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) §2; #40):
  `tls_client_auth` (the certificate chain is checked against the CA certificates in
  `oauth.tls_client_auth_trust_anchors`, a PEM file, and the certificate must have the registered
  subject DN or SAN) and `self_signed_tls_client_auth` (the certificate must equal an `x5c`
  certificate of the client's `jwks` or `jwks_uri`). They work at `/token`, `/par`, `/revoke` and
  `/introspect`, and are listed in the metadata when they can be used. A trusted proxy forwards the
  certificate in the RFC 9440 headers `Client-Cert` and `Client-Cert-Chain`; set `[proxy]
  client_cert = true` (needs `proxy.trusted`, and a `/0` range is refused). A client registers with
  `komainu client create --auth-method tls_client_auth` and one of `--tls-client-auth-subject-dn`,
  `--tls-client-auth-san-dns`, `--tls-client-auth-san-uri`, `--tls-client-auth-san-ip` and
  `--tls-client-auth-san-email`, or with the members of the same names in Dynamic Client
  Registration. A FAPI client (`security_profile = "fapi2"`) may use either method. The PostgreSQL
  schema needs migration 0033 (run `komainu migrate`). The checklist is
  [docs/security/rfc8705.md](docs/security/rfc8705.md).
- Certificate-bound access tokens ([RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) §3; #40). A
  client that uses `tls_client_auth` or `self_signed_tls_client_auth`, or has the new attribute
  `tls_client_certificate_bound_access_tokens`, gets access tokens with `cnf` `x5t#S256` when it
  sends a client certificate; `token_type` stays `Bearer`. Set the attribute with
  `komainu client create` or `client update --tls-client-certificate-bound-access-tokens`, with
  the member of the same name in Dynamic Client Registration, or in a Client ID Metadata Document;
  it needs `[proxy] client_cert = true` (a Client ID Metadata Document is read as if it did not
  have the member while `client_cert` is off). A client with the attribute must send a certificate
  or a DPoP proof, and a DPoP proof wins when a request has both. Introspection returns `cnf`
  and `token_type`. The refresh token of a public client is bound to the certificate too. The
  metadata has `tls_client_certificate_bound_access_tokens` while `client_cert` is on, and
  `mtls_endpoint_aliases` when `[proxy] mtls_base_url` is set; a DPoP proof and a client assertion
  (not of a FAPI client) may name the alias URL. A FAPI client needs `dpop_bound_access_tokens` or
  the new attribute. The PostgreSQL schema needs migration 0034 (run `komainu migrate`). The
  checklist is [docs/security/rfc8705.md](docs/security/rfc8705.md).
- `komainu-resource-server` has a feature `mtls`. `BearerConfig::with_mtls(MtlsConfig)` makes
  `BearerLayer` accept a certificate-bound token when the `Client-Cert` header (RFC 9440) that a
  trusted proxy sends holds the certificate of the token. `MtlsConfig::new(MtlsMode,
  trusted_proxies)` takes the addresses of the proxies; `MtlsMode::Required` refuses a Bearer
  token without `cnf`. The layer removes `Client-Cert` and `Client-Cert-Chain` from a request of any
  other peer, so the service must run with `into_make_service_with_connect_info`.
  `ProtectedResourceMetadata` publishes `tls_client_certificate_bound_access_tokens`. Without
  `with_mtls`, a token with `x5t#S256` is still refused.
- `conformance/fapi2/`: a script that runs the OpenID Foundation
  `fapi2-security-profile-final-test-plan` (`plain_oauth`) with four combinations of client
  authentication and sender constraint (`private_key_jwt` with DPoP, `mtls` with mTLS,
  `private_key_jwt` with mTLS, and `mtls` with DPoP) and `fapi2-message-signing-final-test-plan`
  (`private_key_jwt`, DPoP, with JAR and JARM) against `komainu-server` and the
  `fapi_resource_server` example in Docker, the manual and weekly workflow `conformance-fapi2.yml`
  (one job per plan), and the guide [docs/conformance/fapi2.md](docs/conformance/fapi2.md). The
  proxy serves a second host, `mtls.komainu.test`, that asks for a client certificate. `run.sh`
  takes `security-profile`, `security-profile-mtls`, `security-profile-private-key-jwt-mtls`,
  `security-profile-mtls-dpop`, `message-signing` or `all` (the default); the skips that are
  expected are in one file per plan (#40, #41). The resource server asks for JSON introspection
  answers in the four `security-profile*` plans and for signed JWT answers (RFC 9701) in
  `message-signing`; `run.sh` recreates the `resource` container when the format changes (#152).
- `komainu-resource-server`: the example `fapi_resource_server`, a resource server that checks
  access tokens by introspection (features `introspection-jwt`, `dpop`, `mtls` and
  `http-signatures`). It requires DPoP; with `RS_TRUSTED_PROXIES` set it accepts a DPoP-bound or a
  certificate-bound token (#40). With `RS_INTROSPECTION_JWT_ISSUER` and `RS_JWKS_URL` set it asks
  for signed JWT answers and accepts `ES256` only (#152). With `RS_SIGNATURE_CLIENTS` and
  `RS_SIGNATURE_KEY` set it verifies the HTTP message signatures (RFC 9421) of requests, signs the
  responses of `/resource`, and publishes the response key at `GET /jwks.json` (#290).
- `komainu serve` logs a warning at start-up for each introspection client whose
  `introspection_signed_response_alg` is not in `[signing].algorithms` (signing on), because every
  request of that client for a JWT answer gets a `500`.
  `AdminService::introspection_clients_with_disabled_alg` lists these clients.
- FAPI 2.0 Security Profile (authorization server): a checklist of the requirements of §5.3.2 and
  §5.4, with the status of each row. The checklist is
  [docs/security/fapi2-security-profile.md](docs/security/fapi2-security-profile.md). The HAIP checklist
  now refers to its rows.
- FAPI mode (#40, #266, #267, #268): a client with `security_profile = "fapi2"` gets the constraints
  of the FAPI 2.0 Security Profile. Set it with `komainu client create --security-profile fapi2`,
  with the `security_profile` member of Dynamic Client Registration, or in a Client ID Metadata
  Document. The client is confidential and authenticates with `private_key_jwt`,
  `tls_client_auth` or `self_signed_tls_client_auth`; it has `dpop_bound_access_tokens` or
  `tls_client_certificate_bound_access_tokens` (or both, with any method; the default is DPoP, and
  the certificate for a mutual TLS method) and `require_pushed_authorization_requests`; its access
  tokens and introspection responses are signed with `ES256`; an authorization code lives 60
  seconds at most and a `request_uri` 599 seconds at most; the `iat` window of a DPoP proof is held
  within 10 to 60 seconds; the `aud` of a client assertion is the issuer string only; `/par` requires
  `redirect_uri`; and every JWS (client assertion, `jwt-bearer` assertion, DPoP proof, software
  statement) must be `ES256`. A registration that sets another value is refused.
  With `--security-profile fapi2`, `komainu client create` takes `ES256` as the default of
  `--access-token-signing-alg` and `--introspection-signed-response-alg`. The profile can be
  removed with `komainu client update --security-profile none`, but not by DCR, and not from a
  client that comes from a Client ID Metadata Document (delete it instead). The PostgreSQL schema
  needs migration 0029 (run `komainu migrate`). See
  [docs/getting-started.md](docs/getting-started.md#fapi-20-optional).
- `[proxy]` section (#3): `trusted` (addresses or CIDRs of reverse proxies, empty by default) and
  `client_ip_header` (`x-forwarded-for` or `forwarded`). When the peer is a trusted proxy, the
  audit `client_ip` is taken from that header, read from the right. Library:
  `HttpConfig::with_trusted_proxies` and `TrustedProxies` (`komainu_http`). See
  [docs/getting-started.md](docs/getting-started.md#operations-notes).
- Signed Request Objects ([RFC 9101](https://www.rfc-editor.org/rfc/rfc9101), JAR; #41).
  `POST /par` takes a Request Object in `request` (RFC 9126 §3), signed with `RS256` or `ES256`
  (`ES256` only for a FAPI client) with a key of the client (`jwks` or `jwks_uri`). `iss` and
  `client_id` must be the client, `aud` the issuer, and `nbf` and `exp` are required (`nbf` at most
  60 minutes in the past and `exp` at most 60 minutes after `nbf`, as FAPI 2.0 Message Signing
  §5.3.1 says). Only the claims are used, never the other parameters of the body. A bad object
  is `400 invalid_request_object`. Encrypted Request Objects and a `request_uri` that the server
  fetches are not supported.
  `require_signed_request_object` makes a client (`komainu client create
  --require-signed-request-object`, `client update --require-signed-request-object true|false`,
  DCR and CIMD) or all clients (`oauth.require_signed_request_object`) use it: a request without
  one is `invalid_request`, "signed request object is required", at `/par` and at `/authorize`.
  The server metadata has `request_object_signing_alg_values_supported` and
  `require_signed_request_object`. The PostgreSQL schema needs migration 0030 (run
  `komainu migrate`). The checklist is [docs/security/rfc9101.md](docs/security/rfc9101.md).
- Signed authorization responses ([JARM](https://openid.net/specs/oauth-v2-jarm-final.html); #41).
  `response_mode=jwt` or `query.jwt` at `/authorize` (also in a pushed request and in a Request
  Object) returns `response`, a JWT signed with `[signing]` keys that has `iss`, `aud`, `exp` (300
  seconds) and `code` and `state`, or `error`, `error_description` and `state`; no `iss` query
  parameter is added. Every error that `/authorize` sends by redirect, a consent denial and an
  error that waited for the login are signed too. The client attributes `response_modes`
  (`query`, `query.jwt`, `jwt`; a list without `query` requires JARM) and
  `authorization_signed_response_alg` (`ES256` or `RS256`; `ES256` only for a FAPI client) are set
  with `komainu client create` and `client update` (`--response-mode`, `--clear-response-modes`,
  `--authorization-signed-response-alg`), in DCR and in Client ID Metadata Documents. An omitted
  algorithm is `ES256` for the CLI, and `RS256` (`ES256` for `fapi2`) for DCR and CIMD. A client
  whose `response_modes` has `jwt` is refused when signing is off or the algorithm is not in
  `[signing].algorithms`, and `komainu serve` logs a warning for each stored client in that state
  (`AdminService::clients_with_disabled_authorization_response_alg`). The server metadata adds
  `query.jwt` and `jwt` to `response_modes_supported` and publishes
  `authorization_signing_alg_values_supported` while signing is on. Encrypted responses,
  `fragment` and `form_post` are not supported. The PostgreSQL schema needs migrations 0031 and
  0032 (run `komainu migrate`). The checklist is [docs/security/jarm.md](docs/security/jarm.md).

### Changed

- Breaking (grouped fields): nine attributes of a client move into three types in
  `komainu_domain`, `AccessTokenSettings`, `IntrospectionSettings` and `AuthorizationSettings`.
  `NewClient`, `ClientRecord` (`komainu_domain`), `RegisterClient` and `ClientView`
  (`komainu_application`) have the fields `access_token`, `introspection` and `authorization` in
  place of the nine. `ClientUpdate` has the fields of the same names, of the types
  `AccessTokenUpdate`, `IntrospectionUpdate` and `AuthorizationUpdate`, which hold the old
  `Option` fields (`None` leaves the value, `Some(None)` removes `encryption` and
  `response_modes`). The three settings types implement `Default`, with the values of the
  database column defaults; the update types implement `Default` too. `Client` has the new
  readers `access_token()`, `introspection()` and `authorization()`; its other readers are
  unchanged. The registration members, the CLI and the database columns of the nine do not change.
  The old names and the new ones:
  - `access_token`: `access_token_format` is `format`, `access_token_audiences` is `audiences`,
    `access_token_signing_alg` is `signing_alg`, `dpop_bound_access_tokens` is `dpop_bound`. New:
    `tls_client_certificate_bound`.
  - `introspection`: `introspection_allowed` is `allowed`, `introspection_signed_response_alg`
    is `signed_response_alg`, `introspection_encryption` is `encryption`,
    `introspection_resources` is `resources`.
  - `authorization`: `require_pushed_authorization_requests` is `require_pushed_requests`. New:
    `require_signed_request_object`, `response_modes` and `signed_response_alg` (the attribute
    `authorization_signed_response_alg`).
- Breaking (new fields). A struct literal must set them (`ClientUpdate` and `AuthorizeParams`
  implement `Default`), and a custom store must keep the fields of the records:
  - `NewClient`, `ClientRecord`, `ClientUpdate` (`komainu_domain`), `RegisterClient` and
    `ClientView` (`komainu_application`): `security_profile` and `tls_client_auth_subject`.
  - `AccessTokenRecord` and `RefreshTokenRecord` (`komainu_domain`), `AccessTokenInfo` and
    `IntrospectedToken` (`komainu_application`): `x5t_s256`.
  - `NewAuthorizationRequest`, `AuthorizationRequestRecord`, `NewDeferredAuthorizationError` and
    `DeferredAuthorizationErrorRecord` (`komainu_domain`): `signed_response`.
  - `AuthorizeParams` (`komainu_application`): `response_mode`.
  - `RequestContext` (`komainu_application`): `client_certificate`.
  - `komainu_server::config`: `Config::proxy`, `OauthConfig::require_signed_request_object` and
    `OauthConfig::tls_client_auth_trust_anchors`.
- Breaking (new variants), for code that matches these enums exhaustively:
  `TokenEndpointAuthMethod::TlsClientAuth` and `SelfSignedTlsClientAuth` (`komainu_domain`), and
  `AuthorizeError::ResponseSigning`, `AuthorizeErrorCode::InvalidRequestObject` and
  `RequestNotSupported`, `AdminError::IntrospectionAlgorithmNotEnabled`,
  `AuthorizationResponseAlgorithmNotEnabled` and `ClientCertificatesDisabled`
  (`komainu_application`).
- Breaking: `RESERVED_METADATA_MEMBERS` has seven more names:
  `introspection_encryption_alg_values_supported` and
  `introspection_encryption_enc_values_supported`, which komainu already served, and
  `require_signed_request_object`, `request_object_signing_alg_values_supported`,
  `authorization_signing_alg_values_supported`, `tls_client_certificate_bound_access_tokens` and
  `mtls_endpoint_aliases`. An `ExtensionClientAuth` whose `metadata` returns one of them now fails
  `build` with `metadata member collides`.
- `ProtectedResourceMetadataError` has a new variant, `InvalidJwksUri`. The enum is
  `#[non_exhaustive]`.
- `/authorize` reads `response_mode` (also from `/par` and from a Request Object). A value other
  than `query`, `jwt` and `query.jwt` is `invalid_request`, "response_mode is not supported";
  before, it was ignored.
- `conformance/vci/`: the files shared with `conformance/fapi2/` (`versions.env`,
  `Dockerfile.runtime`, `lib/render.py`, `lib/jwk.py`, `lib/conditions.py`) moved to
  `conformance/common/`. `lib/jwk.py` prints the public key only when `JWK_PUBLIC=1` is set.
- `/par` requires `redirect_uri` from a Wallet (`attest_jwt_client_auth`,
  `attest_jwt_client_auth_dpop`); without it the answer is `400 invalid_request` (#267). Before, a
  Wallet with one registered redirect URI could leave it out.
- DPoP proofs at `/token` and `/par` are checked in two steps. Before client authentication, the
  `iat` window is `max(dpop.iat_leeway_secs, 10)` seconds, and the client's own window is checked
  after it. With `dpop.iat_leeway_secs` below 10, a proof of a client that is not a FAPI client with
  an `iat` outside the window but within 10 seconds is now `400 invalid_dpop_proof` after client
  authentication (a failed authentication is `401 invalid_client`), and its `jti` is recorded.
- `komainu client create` signs JWT introspection responses with `ES256` by default
  (`--introspection-signed-response-alg`), as the default `[signing].algorithms = ["ES256"]` can
  sign it; it was `RS256`. Existing clients do not change. To keep `RS256`, pass
  `--introspection-signed-response-alg RS256` and add `RS256` to `[signing].algorithms`.
- While signing is on, `AdminService::register_client` and `update_client` (so
  `komainu client create` and `client update`, exit code 2) refuse a client with
  `introspection_allowed` whose `introspection_signed_response_alg` is not in
  `[signing].algorithms`. The error is
  `AdminError::IntrospectionAlgorithmNotEnabled`. Nothing is checked when signing is off.
- Every redirect of the authorization flow is now `303 See Other`, after a GET as well
  ([FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html)
  §5.3.2.2-11): `GET /authorize` and `GET /authorize/resume` answered `302 Found`. `Location` and
  `Set-Cookie` are the same as before, and browsers follow both the same way. A client or test that
  checks for a `302` after these GETs must accept `303`.
- The audit `client_ip` records an IPv4-mapped IPv6 peer address (`::ffff:198.51.100.7`) as the
  IPv4 address (`198.51.100.7`) (#3).
- `/authorize` no longer ignores `request`: without a `request_uri`, it redirects with
  `request_not_supported`, "request objects are only accepted at the pushed authorization request
  endpoint" (#41). A request object is accepted at `/par` only. `/par` used to answer
  `400 invalid_request` to `request`.
- An extension client authentication method can no longer be named `tls_client_auth` or
  `self_signed_tls_client_auth`.
- `AdminService::update_client` checks the keys of the client when only the authentication method
  changes, as it does when the keys change.

### Fixed

- A JWT introspection response (`Accept: application/token-introspection+jwt`) no longer gets a
  `500` with the default configuration (#118).

## [0.1.0-alpha.5] - 2026-12-09

### Added

- `docs/credential-issuance.md`, a guide that goes from a fresh `komainu serve` to a first SD-JWT VC,
  then a Credential Offer, an mDL, encrypted Credential Requests and Responses, and HAIP; and the
  example `wallet_proofs` of `komainu`, which makes the wallet's key, DPoP proofs and Credential
  proofs for it. `docs/getting-started.md` has a short "Issuing Credentials" section that points to
  it, and the README `Command line` lists the `credential-key`, `credential-data`,
  `credential-offer` and `credential-status` commands.
- `komainu-vc-postgres`: the PostgreSQL stores for the Verifiable Credential crates, with their
  migrations: `PostgresIssuanceStore` and `PostgresCredentialOfferStore` (feature `vci`) for
  `komainu-vci`, and `PostgresStatusListStore` (feature `status-list`) for `komainu-status-list`.
  `komainu-vci` and `komainu-status-list` do not depend on sqlx.
- `komainu-vc-http`: the axum `Router`s of the Verifiable Credential crates: `metadata_router`,
  `jwt_vc_issuer_router`, `nonce_router`, `credential_offer_router`, `credential_router`
  (the Credential, Deferred Credential and Notification Endpoints, behind a `BearerLayer`, which it
  re-exports) and, with the feature `status-list`, `status_list_router`. `komainu-vci` and
  `komainu-status-list` do not depend on axum or `komainu-resource-server`. The feature `vci` of
  `komainu` enables the crate.
- `komainu`: every public crate a feature pulls in is re-exported at the top level, as the crate
  name without `komainu-` and with `_`: `vc_http` and `sd_jwt` (feature `vci`; `vc_postgres` too
  with `postgres`), `mdoc` and `cose` (feature `mdoc`), and `resource_server` with `vci` as well as
  `http`.
- `komainu-vci` has the features `qr`, `mdoc`, `status-list` and `test-util`. The Credential
  Endpoint, the Deferred Credential and Notification Endpoints and the Credential Offer need no
  feature, and `komainu-sd-jwt` and `tracing` are dependencies of the crate. The feature `mdoc`
  enables `mso_mdoc` Credentials, and the feature `mdoc` of `komainu` enables it in `komainu-vci`.
- `komainu-vci`: entry points that do not use HTTP, for HTTP frameworks other than axum:
  `CredentialEndpoint::credential`, `deferred_credential`, `notification` and `paths`
  (with `EndpointRequest`, `EndpointResponse`, `ResponseBody`, `EndpointPaths` and
  `MAX_REQUEST_BYTES`), `CredentialIssuerMetadata::document_bytes`, and
  `CredentialOfferEndpoint::path` and `offer_json`. `AccessToken` is the verified access token these
  take, and `CredentialDataRequest::token` is an `AccessToken`. `komainu_vci::Clock` and
  `SystemClock` are taken by `CredentialEndpointBuilder::clock`.
- `komainu-server`: `komainu serve` takes its listeners from the parent process when they are
  handed over as in systemd socket activation (`LISTEN_FDS=2`: file descriptor 3 is the main
  listener, 4 is the ops listener), and does not bind `server.listen` and `ops.listen` then. Any
  other layout of inherited sockets is an error (exit code 1). The `komainu started` log now
  reports the addresses the listeners really use, and has a new `inherited` field.
- HAIP 1.0 (issuer side): a checklist of the HAIP 1.0 requirements that concern a Credential Issuer
  and its authorization server, with the status of each row. Signed Credential Issuer Metadata is a
  gap (#203); the FAPI 2.0 Security Profile provisions are partially met: the rest of FAPI 2.0 (#40)
  is not done yet. The checklist is [docs/security/haip.md](docs/security/haip.md).
- `komainu-vci`: `RequestEncryption::zip_values` and `ResponseEncryption::zip_values`, the
  `zip_values_supported` member of `credential_request_encryption` and
  `credential_response_encryption`, `zip` in the `credential_response_encryption` of a request
  (the Credential Response is compressed with `zip=DEF`), and Credential Requests whose JWE has
  `zip=DEF`, on the Credential and Deferred Credential Endpoints. Both are off by default.
- `komainu-server`: `zip_values` (`["DEF"]`) in `[credential_issuer.request_encryption]` and
  `[credential_issuer.response_encryption]`, to accept Credential Requests compressed with
  `zip=DEF` and to compress the Credential Response when the Wallet asks. Empty by default.
- `komainu-vci`: `IssuanceTime` (`Exact`, `Randomized`, `Rounded`) and
  `CredentialEndpointBuilder::issuance_time`, `CredentialEndpointError::InvalidIssuanceTime`, and
  `CredentialSigner::not_before` (with an implementation for `KeySigner` and
  `komainu::StoreCredentialSigner`), so the time claims of a batch of Credentials can differ
  (OpenID4VCI 1.0 section 15.4.1). By default the times of a Credential (`iat`, `nbf`, `exp`, and
  `signed`, `validFrom` and `validUntil` of an mdoc) are moved back by up to 24 hours, by a
  different random amount for each Credential of a batch, and the `expires_at` and `not_before` of
  `CredentialData` move by the same amount; `IssuanceTime::Exact` keeps them.
- `komainu-server`: `issuance_time` (`"randomized"`, the default, `"rounded"` or `"exact"`) and
  `issuance_time_secs` in `[credential_issuer]`, to choose how the times of a Credential are moved
  back.
- `conformance/vci/`: a script that runs the OpenID Foundation `oid4vci-1_0-issuer-haip-test-plan`
  (SD-JWT VC and mdoc, wallet-initiated and issuer-initiated) against `komainu-server` in Docker,
  the manual and weekly workflow `conformance-vci.yml`, and the guide
  [docs/conformance/oid4vci.md](docs/conformance/oid4vci.md). The test PKI makes a CRL of the
  issuer CA on every run, Caddy serves it at `http://komainu.test/crl/iaca.crl`, and
  `lib/conditions.py` counts the failures and warnings per condition in the exported logs.
  The issued mDL has all mandatory data elements of ISO/IEC 18013-5 Table 20, the test PKI's
  issuing CA and leaf certificates start two days back (so that the randomized issuance time is not
  cut short), `expected-skips.json` and `expected-failures.json` are passed by default (change them
  with `EXPECTED_SKIPS` and `EXPECTED_FAILURES`), and the test clients receive refresh tokens. They also show the consent screen, a user `bob`
  exists to deny consent, and `plans/haip.json` overrides the scripted browser per module: it denies
  consent, captures the `request_uri` error page, and, in
  `fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`,
  only opens the login page on the first visit.
- Token Status List in `komainu-server`. With `[credential_issuer.status_list]` (`bits`,
  `list_size`, `ttl_secs`, `validity_secs`), every issued SD-JWT VC carries `status.status_list`
  (`idx`, `uri`) and the server serves the lists at `/status-lists/{id}` as `statuslist+jwt`. The
  tokens are signed with a new `status-list` credential key: create it with
  `komainu credential-key create --usage status-list`, certify it, and set
  `[credential_keys] status_list_trust_anchors` (required by the section). `komainu
  credential-status list --user <name> [--configuration <id>]` shows the entries and
  `komainu credential-status set --list <id> --index <idx> --status valid|invalid|suspended`
  changes one (`invalid` is final). `komainu migrate` and `serve --migrate` now also create the
  tables of the Status List store (`_komainu_status_list_migrations`), whether or not
  `[credential_issuer]` is set. Migration `0027` allows `status-list` rows in
  `credential_signing_keys`.
- `komainu`: `StoreStatusListSigner` (feature `status-list`) signs Status List Tokens with the
  current `status-list` key and puts its certificate chain in `x5c`.
- `komainu-status-list`: `StatusListSigner::for_token` (default: `None`) lets a signer choose the
  key, `kid` and `x5c` for each token. `build_jwt` and `build_cwt` use it when it returns `Some`;
  `KeySigner` output is unchanged.
- `komainu-server` serves a Credential Issuer when the configuration has a `[credential_issuer]`
  section: the metadata (`/.well-known/openid-credential-issuer`), the Nonce and Credential
  Endpoints, Deferred and Notification Endpoints (`deferred`, `notification`), encrypted Credential
  Requests and Responses (`request_encryption`, `response_encryption`), Key Attestation
  (`key_attestation_trust_anchors`, `key_attestations`) and `batch_size`, for `dc+sd-jwt` and
  `mso_mdoc` Credential configurations. It issues the claims set with `komainu credential-data`
  (to users, not to `client_credentials` tokens) and needs `signing.encryption_key`. Without the
  section nothing changes. `credential-data` checks the claims against the format of the
  configuration. The Credential Endpoint (and the Deferred and Notification Endpoints) requires
  DPoP-bound access tokens: a Bearer credential gets 401. With `[dpop] nonce_secret` set, its
  proofs must also carry a server-provided DPoP nonce.
- `komainu credential-offer create --configuration <id>... [--by-reference] [--output uri|json]`
  makes a Credential Offer for the authorization code grant. Its `issuer_state` is signed with
  `[credential_issuer] issuer_state_secret` (32 bytes or more in base64, valid for
  `issuer_state_ttl_secs`), and the server accepts only such values in authorization requests, so
  a changed or expired `issuer_state` gets `invalid_request`. With `--by-reference` the offer is
  kept in Postgres for `offer_ttl_secs` and served at `/credential-offer/{id}`; the cleanup job
  deletes expired offers. `komainu migrate` creates the new table.
- `komainu-vci`: `StoredOffer::new`; `komainu-vc-postgres`: `PostgresCredentialOfferStore`
  (feature `vci`). The Postgres stores for `komainu-vci` share one migration history
  (`_komainu_vci_migrations`), so `PostgresIssuanceStore::migrate` and
  `PostgresCredentialOfferStore::migrate` can run in any order.
- `komainu-resource-server`: DPoP nonces (RFC 9449 section 9). `DpopConfig::with_nonces` takes a
  `DpopNonces` (`issue`, `verify`); a proof without a valid nonce is answered with 401
  `use_dpop_nonce` and a `DPoP-Nonce` header. `BearerError::UseDpopNonce` is new.
  `komainu_application::DpopNonceConfig` has `issue` and `verify`, and `Komainu::dpop_nonces()`
  returns them as a `DpopNonces`, so a nonce from the token endpoint is also valid at a resource
  server.
- `komainu credential-data` (`set`, `show`, `list`, `ready`, `delete`) manages the claims that Credentials
  are issued with, kept per user and Credential configuration in the new `credential_data` table
  (run `komainu migrate`). `set` reads a JSON object from standard input and rejects the claims the
  issuer sets itself (`vct`, `iss`, `sub`, `cnf`, `status` and more) and unknown `$` keys.
- `komainu-status-list` has a Status List checker for the verifying side: `StatusListChecker::check`
  fetches a Status List Token through a `StatusListFetcher`, verifies it against `TrustAnchors`,
  caches the list and returns the `Status` at a `StatusListRef` (`CheckError` says why not). It does
  not log.
- Key Attestation (OpenID4VCI 1.0 Appendix D, HAIP 1.0 §4.5.1) in `komainu-vci`.
  `CredentialConfiguration::key_attestations` takes a `KeyAttestationRequirement`: `Optional`
  adds the proof type `attestation` to the metadata, and `Required(KeyAttestationsRequired)`
  publishes `key_attestations_required` (with `key_storage` and `user_authentication`) on `jwt`
  and `attestation`. It needs `key_binding`. `ProofVerifier::key_attestation_trust` takes the
  `TrustAnchors` of the key storage providers (the Key Attestation JWT has an `x5c` chain, a
  `typ` of `key-attestation+jwt`, `attested_keys`, a `nonce` and `iat`, and at most 24 KiB), and
  `verify` reads the `key_attestation` header of a `jwt` proof. `ProofVerifier::verify_attestation`
  verifies a proof of type `attestation`. `KeyAttestation` (`attested_keys`, `key_storage`,
  `user_authentication`, `certification`, `status` as an `AttestationStatus`, and more) is read
  from `VerifiedProof::key_attestation`. `CredentialEndpointBuilder::key_attestation_trust` sets
  the anchors, and the Credential Endpoint issues one Credential for each attested key; the keys of
  all proofs together are limited by `batch_size`. With the feature `status-list`,
  `key_attestation_status` takes an `Arc<StatusListChecker>` that checks the `status` of an attestation
  (an attestation with a `status` and no checker is refused; a list that cannot be fetched is a
  503). `VerifiedProof::key` is the key that signed a `jwt` proof (or the first attested key of an
  `attestation` proof), and `VerifiedProof::keys` gives the keys to bind Credentials to (all
  `attested_keys` with a Key Attestation). `CredentialDataRequest::proofs` has the verified proofs
  (empty without key binding and on a Deferred Credential Request). `build()` fails with
  `ConfigurationError::KeyAttestationWithoutKeyBinding` or `InvalidKeyAttestationRequirement`, and
  the endpoint with `CredentialEndpointError::KeyAttestationTrustMissing`. The checklist is
  [docs/security/oid4vci.md](docs/security/oid4vci.md).
- Encrypted introspection responses (RFC 9701 §5): a client with `introspection_encryption` (a JWE
  `alg` and `enc`, and `keys`) gets the JWT introspection response as a JWE (`cty` `JWT`) that
  holds the signed `token-introspection+jwt`, encrypted to its keys. The CLI has
  `client create` / `client update --introspection-encrypted-response-alg` and
  `--introspection-encrypted-response-enc` (both or neither; `--jwks-file` / `--jwks-uri` can now
  be used with them on a secret-authenticated client) and `client update
  --no-introspection-encryption`. If the encryption fails the endpoint answers `server_error`.
  The authorization server metadata has `introspection_encryption_alg_values_supported` and
  `introspection_encryption_enc_values_supported`. Dynamic registration never sets it. The
  PostgreSQL schema needs migration 0025.
- Encrypted access tokens: when the client's JWT access token is for a resource server in the
  registry, the token is a JWE (`cty` `JWT`) that holds the signed JWT, encrypted to that resource
  server's key. A token for several resources is `invalid_target` (`a resource that requires
  encrypted access tokens must be the only resource`) when one of them is a registered resource
  server. If the encryption fails (no key, the `jwks_uri` cannot be fetched, the token is too long)
  the token endpoint answers `server_error`, nothing is stored and the audit log gets
  `token.encryption_failed`. Without registered resource servers nothing changes.
- `komainu-resource-server`: `JwtVerifierBuilder::decryption_keys` and `decryption_enc` accept
  encrypted access tokens (JWE with `cty` `JWT`; the default `enc` values are `A128GCM` and
  `A256GCM`). `JwtVerifier` still accepts a plain JWT when it has keys. The crate re-exports
  `DecryptionKey`, `KeyManagementAlgorithm` and `ContentEncryptionAlgorithm` with the feature
  `jwt`, and `DEFAULT_MAX_ACCESS_TOKEN_LEN` (16384) is the default length limit of `JwtVerifier`
  and `IntrospectionVerifier`.
- The resource server registry: a resource server is registered per resource URI with its public
  keys (`jwks` or `jwks_uri`) and the JWE `alg` and `enc` to encrypt to. `AdminService` has
  `register_resource_server`, `update_resource_server`, `remove_resource_server`,
  `get_resource_server` and `list_resource_servers`, and the audit kinds are
  `resource_server.registered`, `resource_server.updated` and `resource_server.removed`
  (no key material). `komainu resource-server register|update|remove|show|list` manages it.
  `EncryptionKeyResolver` is the new `Dependencies::encryption_keys`; it takes an optional
  `JwksFetcher` and a `Clock`, and has no public methods yet. The migration `0023` adds the table
  `resource_servers`.
- `StoreRequestDecryptionKeys` (feature `vci`): the `request-encryption` keys of the issuer key
  store as a `DecryptionKeySource`, for `RequestEncryption::new`. `komainu credential-key create
  --usage request-encryption` makes such a key; it takes no `--subject` and prints only the `kid`
  (`{"kid": ...}` with `--format json`).
- `CredentialKeyUsage::RequestEncryption` (`request-encryption`): an issuer key that decrypts VCI
  Credential Requests. It is a P-256 key with no certificate, active from creation.
  `CredentialKeyService::create_request_encryption_key` makes one and `decryption_keys` returns
  them all, newest first, as `ECDH-ES` `DecryptionKey`s (cached for 60 seconds). `create` and
  `current` with this usage fail with `CredentialKeyError::UnsupportedUsage`, and
  `attach_certificate` with `CertificateNotUsed`. The migration `0022` allows the usage in
  `credential_signing_keys` and keeps a certificate off its rows.
- `komainu-jose` has the module `jwe`: JWE Compact Serialization (RFC 7516) with `encrypt`,
  `decrypt`, `decrypt_with_any`, `decrypt_with_options`, `decrypt_with_any_options` and
  `peek_header`. The key management algorithms are `ECDH-ES`, `ECDH-ES+A128KW` and
  `ECDH-ES+A256KW` on P-256 and `RSA-OAEP-256`; the content encryption algorithms are `A128GCM`
  and `A256GCM`. `EncryptionKey`, `EncryptionKeySet` (which selects the key to encrypt to) and
  `DecryptionKey` hold the keys. `EncryptOptions::zip` compresses the plaintext with
  `CompressionAlgorithm::Deflate` (`zip=DEF`) and `JweHeader::zip` reports it. `crit` is
  rejected; `zip` (`DEF`) is read only when `DecryptOptions::allowed_zip` allows it, and
  `DecryptOptions::max_plaintext_len` limits the plaintext after decompression.
- The `komainu-status-list` crate: Token Status List
  ([draft-ietf-oauth-status-list-21](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21))
  for the Status Issuer and the Status Provider. `StatusList` packs 1, 2, 4 or 8 bits per status
  and encodes it (ZLIB, base64url); `build_jwt` and `build_cwt` make the Status List Token (JWT with
  `typ` `statuslist+jwt`, and CWT with `type` (label 16) `application/statuslist+cwt`, signed with
  a `StatusListSigner` such as `KeySigner`); `StatusListManager` allocates random
  indexes without reuse, opens and closes lists, changes statuses (`set_status`), finds entries by
  their context and caches the tokens until `ttl`. Storage is `MemoryStore` or
  `PostgresStatusListStore` of `komainu-vc-postgres` (its own migration history table).
  `status_list_router` of `komainu-vc-http` serves `GET {base}/status-lists/{list_id}` (JWT or CWT by `Accept`, CORS)
  and the Aggregation `GET {base}/status-lists`. Historical requests (`time`) answer `501`, the response
  is not compressed (see the gzip example in the checklist), and there is no HTTP API to change a
  status. With the feature `test-util`, `komainu_status_list::conformance::run_store_conformance`
  runs the store conformance tests against a `StatusListStore` of your own. The checklist is
  [docs/security/status-list.md](docs/security/status-list.md)
  ([#37](https://github.com/ryoshrimp/komainu/issues/37)).
- `komainu-vci` has the feature `status-list`: `CredentialEndpointBuilder::status_list` takes a
  `StatusListManager` (the crate `komainu-status-list` is `komainu::status_list` in the facade),
  and the Credential Endpoint gives every Credential (each one of a
  batch) its own Status List entry, writes `status.status_list` (`idx` and `uri`) and records who
  it was issued to, so that the application can revoke it later
  ([#37](https://github.com/ryoshrimp/komainu/issues/37)).
- `komainu`: the feature `status-list` re-exports `komainu-status-list` as `komainu::status_list`
  and enables the `status-list` feature of `komainu-vci`. With the feature `postgres` it also
  enables the feature `status-list` of `komainu-vc-postgres`
  ([#37](https://github.com/ryoshrimp/komainu/issues/37)).
- The Pre-Authorized Code grant and Credential Offer of OpenID4VCI 1.0
  ([#36](https://github.com/ryoshrimp/komainu/issues/36), §3.5, §4, §6.1).
  The authorization server has the grant `urn:ietf:params:oauth:grant-type:pre-authorized_code`
  and the `tx_code` (a wrong value counts, and 5 failures lock the code), and a code is used once
  and stored as a SHA-256 hash. Your app issues a code with `Komainu::pre_authorization()`
  (`PreAuthorizationService`); the grant needs `KomainuBuilder::credential_datasets`, and
  `komainu-server` does not issue Pre-Authorized Codes. The authorization request and PAR accept
  `issuer_state` (§5.1.3), which `CredentialDatasets::accept_issuer_state` checks: its default
  refuses every `issuer_state`, and a request without `issuer_state` passes. A failed check
  answers `server_error`. The metadata lists the grant and
  `pre-authorized_grant_anonymous_access_supported` (always `false`). `ApplicationConfig` has
  `pre_authorized_code_ttl` (300 seconds by default). New audit kinds:
  `pre_authorized_code.issued`, `.replayed`, `.tx_code_failed`, `token.rejected` and
  `authorization.issuer_state_check_failed`; `authorization.approved` has `issuer_state_present`.
  The migration `0019_pre_authorized_codes.sql` adds the table, and the cleanup job deletes expired
  codes. A client uses the grant when its `grant_types` has the URN and it may use
  `openid_credential`; it can be registered through dynamic client registration or the admin API,
  and only when `CredentialDatasets` is given. Anonymous access (a token request without `client_id`) is not supported.
- `komainu-vci` has the Credential Offer: `CredentialOffer` (a builder, JSON, `check_against` the
  metadata), `PreAuthorizedCodeGrant`, `TxCode`, `AuthorizationCodeGrant`, and `OfferUri` for the
  by value and the by reference `openid-credential-offer://` URIs. It also has `CredentialOfferEndpoint` (serves
  `GET {credential_issuer}/credential-offer/{id}`), the port `CredentialOfferStore` and
  `InMemoryCredentialOfferStore`. The feature `qr` adds `qr_svg` (and the
  `qrcode` dependency). The `vci` feature of `komainu` turns them on, and the example
  `pre_authorized_offer` shows the flow.
- Extension points for the token endpoint ([#151](https://github.com/ryoshrimp/komainu/issues/151)):
  the traits `ExtensionGrant` (a grant type with an absolute URI) and `ExtensionClientAuth` (a
  client authentication method), registered with `KomainuBuilder::grant_handler` and
  `KomainuBuilder::client_auth_method`. They only decide; the server issues and stores the token and
  does the DPoP, refresh token, audit (`token.rejected`) and `authorization_details`. The client
  registration and the admin API accept the names, and the metadata lists them
  (`ServerCapabilities::extension_auth_signing_algs`). A bad name fails `build()` with
  `BuildError::InvalidExtension`.
- The `komainu-mdoc` crate: the issuer side of mdoc (ISO/IEC 18013-5, see
  [docs/security/iso18013-5.md](docs/security/iso18013-5.md),
  [#38](https://github.com/ryoshrimp/komainu/issues/38)). `IssuerSignedBuilder` makes the
  `IssuerSignedItem`s (random `digestID`s and 32 random bytes each), the Mobile Security Object
  (SHA-256 `valueDigests`, `deviceKeyInfo`, `validityInfo` and an optional `status`) and `issuerAuth`
  (a COSE_Sign1 with the certificate chain in `x5chain`), signing in the process (`sign`) or
  elsewhere (`prepare`, `to_be_signed`, `attach_signature`). `IssuerSigned::verify` reads one back
  and checks the signature, the MSO and every digest. Device authentication, presentation and
  decoy digests are not built.
- `komainu-jose` has the module `x509`: `certificate_signing_request` makes a PKCS#10 CSR for an
  ES256 key, and `validate_chain` checks a `CertificateChain` against `TrustAnchors` (signatures,
  names, validity at a given time, CA constraints, critical extensions) and, with
  `CertificateProfile::MdocDocumentSigner`, the Document Signer profile of ISO/IEC 18013-5
  Annex B.1.4. Revocation is not checked. The feature `test-util` adds `x509::test_util::TestCa`,
  which issues test certificates at run time (not for production). `CertificateChain` has the new
  methods `leaf_subject` and `leaf_issuer` (RFC 4514 strings).
- `StatusReference::to_cbor` of `komainu-status-list` makes the `status` of an mdoc MSO
  (draft-ietf-oauth-status-list-21 §6.3).
- `komainu-vci` has the feature `mdoc`: the Credential Endpoint issues `mso_mdoc` Credentials
  (`MdocSigner`, `MdocSigning`, `CredentialData::mdoc` and `mdoc_namespace`,
  `CredentialEndpointBuilder::mdoc_signer` and `mdoc_validity`, 365 days by default). The device key
  is the key of the `jwt` proof (P-256), the signing algorithm of the configuration must list -7 or -9
  (ES256), and the MSO carries a Token Status List reference when `status_list` is set. A `Pending`
  answer, the Deferred Credential Endpoint and the `notification_id` work for `mso_mdoc` too. The
  crate `komainu-mdoc` is `komainu::mdoc` in the facade.
- Keys and certificates for signing Credentials: `CredentialKeyService` (in `komainu-application`)
  makes an ES256 key inside the store (sealed with the `KeySealer`), returns the CSR, and attaches
  the certificate chain that your CA (for mdoc, the IACA) issued after validating it against the
  trust anchors of `CredentialKeyConfig`. The usage (`CredentialKeyUsage`, `#[non_exhaustive]`) is
  `mdoc`, `sd-jwt-vc` (an SD-JWT VC signed with an `x5c` header), `status-list` (Status List
  Tokens) or `request-encryption` (see below). `CredentialKeyService::current` picks the active
  key with the latest
  `notBefore`. The migration `0020_credential_signing_keys` adds the table, and the audit events
  are `credential_key.created`, `credential_key.certificate_attached` and `credential_key.revoked`.
  `UnitOfWork` has the new method `credential_signing_keys`, which returns the new port
  `CredentialSigningKeyRepository` (implemented by `komainu-adapter-postgres` and `komainu-testkit`;
  see the conformance suite).
- `komainu`: `KomainuBuilder::credential_keys` builds the `CredentialKeyService` (it needs a
  `KeySealer`, independent of `[signing]`), and `StoreCredentialSigner::mdoc` and `sd_jwt_vc`
  sign Credentials with the stored keys. The feature `mdoc` enables the `mdoc` feature of
  `komainu-vci`, and `test-util` the one of `komainu-jose`. `komainu::jose` re-exports
  `komainu-jose`. The example `mdoc_issuance` issues an mdoc with a test CA.
- `komainu credential-key create|attach-cert|list|revoke` and the section `[credential_keys]`
  (`mdoc_trust_anchors`, `sd_jwt_vc_trust_anchors`: PEM files) of `komainu-server`. `create` needs
  `--subject` for `mdoc` and `sd-jwt-vc` (`error: --subject is required for <usage>`, exit code 2).
  See [docs/credential-issuance.md](docs/credential-issuance.md).
- The `komainu-cose` crate: CBOR ([RFC 8949](https://www.rfc-editor.org/rfc/rfc8949)) with
  deterministic encoding, COSE_Sign1 with ES256 and COSE_Key for P-256
  ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052),
  [RFC 9053](https://www.rfc-editor.org/rfc/rfc9053)). It is the building block for mdoc
  ([#38](https://github.com/ryoshrimp/komainu/issues/38)). `label::TYP` (16,
  [RFC 9596](https://www.rfc-editor.org/rfc/rfc9596)) is the header label `type`.
- `komainu-jose` has new functions for COSE: `SigningKey::sign_message` and
  `VerifyingKey::verify_message` sign and verify raw bytes, and `VerifyingKey::p256_coordinates`,
  `VerifyingKey::from_p256_coordinates` and `VerifyingKey::from_p256_sec1` convert a P-256 key
  from and to its coordinates or SEC1 encoding
  ([#38](https://github.com/ryoshrimp/komainu/issues/38)).
- `komainu-vci` has the Credential Endpoint (OpenID4VCI 1.0 §8):
  `CredentialEndpoint` answers `POST {credential_issuer}/credential` (`credential_router` of
  `komainu-vc-http`, behind a `BearerLayer`), checks the `jwt` key proofs (one Credential for each key, up to `batch_size`),
  and issues `dc+sd-jwt` Credentials immediately or later. You give it a `CredentialDataSource` for
  the claims (it returns a `CredentialIssuance`: `Ready` with the `CredentialData`, or `Pending` to
  answer `202`, see the Deferred Credential Endpoint below) and a `CredentialSigner` (`KeySigner`
  for a key in memory, optionally with `x5c`). A configuration is allowed by the `scope` of the
  token or by an `openid_credential` element of its `authorization_details`.
  `CredentialIssuerMetadataBuilder::batch_size` publishes
  `batch_credential_issuance`. The checklist is [docs/security/oid4vci.md](docs/security/oid4vci.md)
  ([#36](https://github.com/ryoshrimp/komainu/issues/36)).
- `komainu-vci` has the Deferred Credential Endpoint (OpenID4VCI 1.0 §9) and the Notification
  Endpoint (§11). Declare them with
  `CredentialIssuerMetadataBuilder::deferred_credential_endpoint` and `notification_endpoint`
  (they publish `deferred_credential_endpoint` and `notification_endpoint`). When your
  `CredentialDataSource` returns `Pending`, the Credential Endpoint answers `202` with a
  `transaction_id` and `interval`, and `POST {credential_issuer}/deferred_credential` asks the data
  source again; a transaction is used once, and only by the same `client_id` and `sub`. With
  Notification, a successful response has a `notification_id`, and
  `POST {credential_issuer}/notification` hands the event to your `NotificationHandler`. The port
  `IssuanceStore` keeps the transactions and notification records (ids are stored as SHA-256
  hashes): `InMemoryIssuanceStore`, or `PostgresIssuanceStore` of `komainu-vc-postgres` (its own
  migration history table, `delete_expired`). The builder has `issuance_store`, `transaction_ttl`,
  `notification_handler` and `notification_ttl`, and `build()` rejects a declaration and a builder
  that disagree. With the feature `test-util`,
  `komainu_vci::conformance::run_issuance_store_conformance` runs the store conformance tests
  against an `IssuanceStore` of your own. The `komainu` feature
  `postgres` enables the feature `vci` of `komainu-vc-postgres` with `vci`
  ([#36](https://github.com/ryoshrimp/komainu/issues/36)).
- `komainu-resource-server`: `Authenticated::insufficient_scope` answers `403 insufficient_scope`
  for a requirement that is not a list of scopes (the Deferred Credential Endpoint uses it).
- `komainu-resource-server`: `VerifiedToken::authorization_details` (with
  `VerifiedToken::with_authorization_details`), filled by `JwtVerifier` and `IntrospectionVerifier`.
- The authorization server supports `authorization_details` of type `openid_credential`
  (OpenID4VCI §5.1.1, §6.2): the port `CredentialDatasets` (in `komainu::application::port`),
  `KomainuBuilder::credential_datasets`, and `AuthorizationDetailsPolicy::enrich`, which puts
  `credential_identifiers` in the token response, the JWT access token and the introspection
  answer. `BuildError::AuthorizationDetailsTypeConflict` is a new variant when the type is defined
  twice. `komainu-server` gives its `CredentialDatasets` when `[credential_issuer]` is set.
- `komainu`: the feature `vci` re-exports `komainu-vci` as `komainu::vci`.
- `komainu-jose` can sign a JWS with its public key in the `jwk` header (`SignOptions::embed_jwk`)
  and verify one with that key (`jws::verify_embedded_jwk`, which returns `EmbeddedKeyVerified`).
  It rejects `x5c`, `x5u` and `jku`, private key parameters in `jwk`, and a key that does not
  match `alg`. It does not decide whether the embedded key is trusted. These are parts for
  OpenID for Verifiable Credential Issuance
  ([#36](https://github.com/ryoshrimp/komainu/issues/36)) and DPoP
  ([#32](https://github.com/ryoshrimp/komainu/issues/32)).
- `komainu-jose` can write the `x5c` header (RFC 7515 §4.1.6): `CertificateChain` reads an X.509
  certificate chain from DER or PEM, and `SignOptions::x5c` adds it in `jws::sign` and
  `jwt::encode`, failing with `JoseError::CertificateKeyMismatch` unless the first certificate
  holds the signing key. The chain is not validated, and verification still ignores `x5c`.
- `komainu-sd-jwt` issues SD-JWT VCs (draft-ietf-oauth-sd-jwt-vc-28) with the new `vc` module:
  `SdJwtVcBuilder` sets `vct` and the SD-JWT VC claims, rejects those claim names in the claims
  and makes `vct`, `vct#integrity`, `aka_vcts` and `status` non-disclosable. `UnsignedSdJwtVc`
  signs with `typ: dc+sd-jwt`, optionally with `x5c`, or attaches an external JWS
  ([#37](https://github.com/ryoshrimp/komainu/issues/37)). Type Metadata is not included.
- `JwtVcIssuerMetadata` in `komainu-vci`: the JWT VC Issuer Metadata of SD-JWT VC
  (draft-ietf-oauth-sd-jwt-vc-28 §4), with either a `jwks_uri` or an inline `JwkSet`. It checks
  that the issuer is an `https` URL, and `jwt_vc_issuer_router` of `komainu-vc-http` serves it at
  `/.well-known/jwt-vc-issuer` ([#37](https://github.com/ryoshrimp/komainu/issues/37)).
- The `komainu-sd-jwt` crate issues SD-JWTs ([RFC 9901](https://www.rfc-editor.org/rfc/rfc9901)):
  Disclosures, decoy digests, `cnf`, and signing with `komainu-jose` or an external signer
  ([#37](https://github.com/ryoshrimp/komainu/issues/37)). It has no Holder or Verifier side.
- The `komainu-vci` crate, for a Credential Issuer (OpenID for Verifiable Credential Issuance 1.0,
  [#36](https://github.com/ryoshrimp/komainu/issues/36)): `CredentialIssuerMetadata` (§12.2), built with a
  builder that checks the identifier, the authorization servers, the display and the Credential
  configurations for `dc+sd-jwt` and `mso_mdoc` (`CredentialConfiguration`, `ClaimDescription`,
  `IssuerDisplay`, `CredentialDisplay`). The builder refuses two configurations with the same
  `scope` and different Credential Types (format and `vct` or `doctype`) with
  `MetadataError::ScopeForSeveralCredentialTypes` (HAIP 1.0 section 4.3; `komainu-server` refuses
  the same in `[[credential_issuer.configurations]]`), and `CredentialConfiguration::key_binding`
  takes only `ES256` and `RS256`, the algorithms `komainu-jose` can verify
  (`ConfigurationError::InvalidProofSigningAlgorithm` otherwise). `document` and `document_bytes`
  give the JSON document (`Serialize` leaves out `credential_request_encryption.jwks`), and
  `metadata_router` of `komainu-vc-http` serves it at `/.well-known/openid-credential-issuer`. It
  also has a Nonce Endpoint (§7:
  `NonceKey`, `NonceIssuer`, whose `nonce_router` answers `POST` with a stateless `c_nonce`) and publishes
  `nonce_endpoint` when a configuration has `key_binding`. `ProofVerifier` checks the `jwt` proof of a
  Credential Request (Appendix F.1: `typ`, algorithm, the `jwk` header, `aud`, `iss`, `iat`, and the
  `c_nonce`) and returns the key to bind the credential to; it always requires a nonce. The crate
  depends on no komainu crate other than `komainu-jose` and `komainu-sd-jwt` (and, with its
  features, `komainu-status-list`, `komainu-mdoc` and `komainu-cose`). The checklist is
  [docs/security/oid4vci.md](docs/security/oid4vci.md).
- The `cnf` claim (RFC 7800) and JWK Thumbprint URI (RFC 9278), as parts for DPoP
  ([#32](https://github.com/ryoshrimp/komainu/issues/32)). `komainu-jose` has `JwkThumbprint`,
  `CertificateThumbprint`, `JwkThumbprintUri`, `Confirmation` (`Jwk`, `Jkt` and `X5tS256`, with
  `from_json`, `jwk_thumbprint` and `matches_key`), `VerifyingKey::jwk_thumbprint` and
  `VerifyingKey::jwk_thumbprint_uri`. `komainu-resource-server` has `Confirmation` (`Jkt`,
  `X5tS256` and `Unsupported`), `VerifiedToken::confirmation` and `VerifiedToken::with_confirmation`.
  `JwtVerifier` and `IntrospectionVerifier` read `cnf` into it. The checklists are
  [docs/security/rfc7800.md](docs/security/rfc7800.md) and
  [docs/security/rfc9278.md](docs/security/rfc9278.md). The authorization server issues `cnf` with
  `jkt` for a DPoP-bound token (see DPoP below).
- Rich Authorization Requests ([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396),
  [#31](https://github.com/ryoshrimp/komainu/issues/31)). `/authorize` and
  `/token` accept `authorization_details`, a JSON array of at most 10 elements and 2048 bytes. A
  request that is not valid is `invalid_authorization_details` (a redirect on `/authorize`, `400`
  on `/token`). The consent screen shows every element (`ConsentScreen::authorization_details`,
  `AuthorizationDetailView`), and a remembered consent never skips it. The granted elements are in
  the token response, in the `authorization_details` claim of a JWT access token, and in the
  introspection answer (JSON and JWT). A token request for an authorization code or a refresh token
  can narrow them with its own `authorization_details`; the `client_credentials` and `jwt-bearer`
  grants accept the parameter too. The `locations` of an element must be in the client's
  `access_token_audiences` and become the audience of a token request without `resource`. A number
  does not keep its notation and the order of the keys is not kept, so an amount should be a string.
  The checklist is [docs/security/rfc9396.md](docs/security/rfc9396.md).
- The server defines the supported types in `[[authorization_details_types]]` (`type`,
  `description`) of the configuration, and the metadata advertises them as
  `authorization_details_types_supported` (absent when there is none). A library user passes the
  port `AuthorizationDetailsPolicy` (`supported_types`, `validate`, `contains`, `describe`) to
  `KomainuBuilder::authorization_details_policy`; the default is
  `ConfiguredAuthorizationDetailsPolicy`, built from `ApplicationConfig::authorization_details_types`
  (`AuthorizationDetailTypeDefinition`, `with_authorization_details_types`). `BuildError` has the
  new variant `UnsupportedAuthorizationDetailsType`.
- Each client has the list `authorization_details_types` (at most 20) of the types it may use. A
  client without types cannot send `authorization_details`. `komainu client create` and
  `komainu client update` have `--authorization-details-types "a b"`; `update` replaces the list,
  `""` empties it, and leaving the option out keeps it. A dynamic client sets it with the
  registration metadata `authorization_details_types`, and a client ID metadata document with the
  member of the same name (a type that is not supported or not allowed is dropped). The
  `[registration]` and `[client_metadata_document]` sections have `allowed_authorization_details_types`
  (`with_allowed_authorization_details_types` on `RegistrationPolicy` and
  `ClientMetadataDocumentPolicy`).
- The migration `0016_rich_authorization_requests` stores the elements with the authorization
  request, the code, the grant and the access token, and the types with the client (`jsonb`).
- DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449),
  [#32](https://github.com/ryoshrimp/komainu/issues/32)). `POST /token`
  accepts a DPoP proof in the `DPoP` header, for every grant (ES256 and RS256). With a proof, the
  access token is bound to the proof's key (`token_type` `DPoP`, `cnf.jkt` in a JWT access token
  and in the introspection response), and so is the refresh token of a public client. A proof can
  be used once; a bad or repeated one is `invalid_dpop_proof`. With a nonce secret configured
  (`DpopPolicy::with_nonce`), the endpoint answers `use_dpop_nonce` and sends `DPoP-Nonce`; the
  nonce is stateless. The CORS preflight of `/token` and `/revoke` allows the `DPoP` header. The
  authorization server metadata has `dpop_signing_alg_values_supported` (`["ES256", "RS256"]`), and
  `ServerCapabilities` has the field `dpop_signing_algs`. The server reads the `[dpop]` section
  (`iat_leeway_secs`, `nonce_secret`, `nonce_lifetime_secs`; `KOMAINU_DPOP__NONCE_SECRET`).
  The checklist is [docs/security/rfc9449.md](docs/security/rfc9449.md).
- `GET /authorize` accepts `dpop_jkt` (RFC 9449 §10). The authorization code is then bound to that
  key: the token request needs a proof of the same key, or it fails with `invalid_grant`. A
  malformed or repeated `dpop_jkt` is `invalid_request`.
- `dpop_bound_access_tokens` (RFC 9449 §5.2) can be set in dynamic client registration (create,
  update and read; a non-boolean value is `invalid_client_metadata`), in a client ID metadata
  document, and with `client create` / `client update --dpop-bound-access-tokens <true|false>`.
  `client show` prints it. A client with it must send a proof.
- `komainu-resource-server` with the feature `dpop` accepts DPoP-bound tokens
  ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) §7). `BearerConfig::with_dpop` takes a
  `DpopConfig` (a `DpopMode` of `Disabled`, `Allowed` or `Required`, the public origin, and a
  `DpopReplayCache`; `InMemoryDpopReplayCache` is provided). In `Allowed` and `Required` mode,
  `BearerLayer` checks `Authorization: DPoP` with the `DPoP` proof (method, URI, `ath`, `jkt`
  against `cnf.jkt`, and replay of the `jti`) and puts `Authenticated` in the request.
  `Authenticated::scheme()` tells `AuthScheme::Bearer` from `AuthScheme::Dpop`. `Required` refuses
  Bearer tokens with `401`. A `DPoP` request that fails answers `401` with
  `WWW-Authenticate: DPoP error="invalid_dpop_proof"` or `error="invalid_token"`; a replay cache
  that is full or fails answers `503`. `Allowed` sends a `Bearer` and a `DPoP algs="ES256 RS256"`
  challenge (`Challenge::header_values`, `Challenge::response_for`), and the 403 of
  `require_scopes` names the scheme of the request. The protected resource metadata has
  `dpop_signing_alg_values_supported` and, in `Required` mode, `dpop_bound_access_tokens_required`.
  `IntrospectionVerifier` accepts `token_type` `DPoP` when `cnf.jkt` is present.
- `komainu-application` exports `DpopPolicy`, `DpopPolicyError`, `DpopNonceConfig`, `DpopNonceSecret`
  and `InvalidNonceSecret`, and `ApplicationConfig` has the field `dpop` and `with_dpop`.
- `komainu-jose` has the module `dpop` (`verify_proof`, `normalize_htu`, `access_token_hash`) and
  `komainu-domain` has `Jkt`.
- The migration `0017_dpop` adds `dpop_jkt` to the authorization request, the code, the access
  token and the refresh token, `dpop_bound_access_tokens` to the client, and the kind `dpop_proof`
  to the used assertions.
- Pushed Authorization Requests ([RFC 9126](https://www.rfc-editor.org/rfc/rfc9126),
  [#31](https://github.com/ryoshrimp/komainu/issues/31); JAR is not part of it). `POST /par`
  authenticates the client like `/token` (`client_secret_basic`, `client_secret_post`,
  `private_key_jwt` with `{issuer}/par` as an accepted `aud`, and `none` for a public client),
  validates the request like `/authorize`, stores it, and answers `201` with
  `{"request_uri": "urn:ietf:params:oauth:request_uri:...", "expires_in": ...}`. `/authorize`
  accepts `request_uri` (with `client_id`) and takes the stored parameters. A `request_uri` works
  only for the client that pushed it and is used up when the authorization completes (a code is
  issued, or the user denies; FAPI 2.0 Security Profile 5.3.2.2 Note 3), not when `/authorize`
  loads it, so reloading the authorization page or a browser prefetch does not end in the error
  screen. A failure that is not a completion (a validation error, a disabled client, a `client_id`
  of another client) does not use it up. An unknown, expired, used or foreign `request_uri` is the
  error screen `400`, never a redirect (`ErrorKind::InvalidRequestUri`), and so is the completion
  of a second authorization request made from a used one. A `request` or `request_uri`
  given twice is refused at `/authorize` too. A new client ID metadata document client has its
  document fetched by its first `POST /par`. `dpop_jkt` can be pushed like the other parameters.
  The checklist is [docs/security/rfc9126.md](docs/security/rfc9126.md).
- PAR can be required. `oauth.require_pushed_authorization_requests` (default `false`) applies to
  every client, and each client has `require_pushed_authorization_requests`, set with
  `komainu client create --require-pushed-authorization-requests`,
  `komainu client update --require-pushed-authorization-requests true|false`, the registration
  metadata (DCR and RFC 7592) and the member of a client ID metadata document. A request that does
  not use `/par` is `invalid_request`, "pushed authorization request is required". A client
  registered through DCR or CIMD can write the flag itself (a RFC 7592 update that leaves it out
  sets `false`, and a new fetch of the document replaces it), so an administrator who must enforce
  PAR uses the server-wide setting.
- The server metadata has `pushed_authorization_request_endpoint` (`{issuer}/par`) and
  `require_pushed_authorization_requests`. `/par` answers CORS like `/token` for a public client's
  `allowed_origins`.
- The settings `oauth.pushed_authorization_request_ttl_secs` (default 60, 1 to 600; the lifetime
  of a `request_uri`) and `oauth.require_pushed_authorization_requests`
  (`ApplicationConfig::with_pushed_authorization_request_ttl`,
  `with_require_pushed_authorization_requests`). A value out of range stops the start.
- The metric `komainu_pushed_authorization_requests_total{result}` (`success` or the error code)
  and the audit event `authorization_request.pushed`. The migration
  `0018_pushed_authorization_requests` adds the table of pushed requests and the client column
  `require_pushed_authorization_requests`, and the migration `0028` adds the `used_at` and
  `retain_until` of a pushed request. A pushed request is kept until `retain_until` (`expires_at`
  plus `oauth.authorization_request_ttl_secs`), and then `purge_expired` deletes it (counted in
  `PurgeCounts::pushed_authorization_requests`). A custom store implements the port
  `PushedAuthorizationRequestRepository` (`find` and `mark_used`).
- `komainu-vci` encrypts the Credential Request and the Credential Response (OID4VCI 1.0
  sections 8.2 and 8.3). `RequestEncryption` (with `DecryptionKeySource` and
  `StaticDecryptionKeys`) and `ResponseEncryption` go to the metadata builder as
  `credential_request_encryption` and `credential_response_encryption`. A Credential Request or a
  Deferred Credential Request of `Content-Type: application/jwt` is a JWE that is decrypted with
  the keys of the source, and `credential_response_encryption` encrypts the 200 and the 202 of both
  endpoints as `application/jwt`; errors stay plaintext JSON. `CredentialIssuerMetadata::document`
  gives the document with the public `jwks`, and the new accessors and
  `MetadataError::ResponseEncryptionWithoutRequestEncryption` and
  `MetadataError::EmptyEncryptionValues` go with them.
- Attestation-Based Client Authentication
  ([draft-ietf-oauth-attestation-based-client-auth-12](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12),
  HAIP 1.0 §4.4.1), so a wallet can authenticate at `/token`, `/par`, `/revoke` and `/introspect` with
  the `OAuth-Client-Attestation` and `OAuth-Client-Attestation-PoP` headers. `WalletAttestationAuth`
  (`komainu-application`, re-exported by `komainu`) is an `ExtensionClientAuth` with the methods
  `attest_jwt_client_auth` and `attest_jwt_client_auth_dpop`. The attestation is checked with its
  `x5c` chain against the trust anchors of that client (`ES256` and `RS256`); the PoP is checked with
  the `cnf` key (`iat` window, `aud`, `jti` replay). With `attest_jwt_client_auth_dpop`, a `/token`
  or `/par` request with an attestation and a `DPoP` proof and no PoP is authenticated by the DPoP
  key (the combined mode); `/revoke` and `/introspect` do not read a `DPoP` header. The checklist is
  [docs/security/wallet-attestation.md](docs/security/wallet-attestation.md).
- The challenge of the attestation: `POST /challenge` and `challenge_endpoint` in the metadata, a
  stateless HMAC value (`AttestationChallengeConfig`, `ChallengeSecret`, `AttestationChallenges`),
  optional or required, and the errors `use_attestation_challenge` (400, with the
  `OAuth-Client-Attestation-Challenge` header) and `use_fresh_attestation` (400, set by
  `max_attestation_age_secs`).
- A check of the attestation's `status` claim against a Token Status List (JWT form): the
  `AttestationStatusCheck` port (with `StatusListReference`, `AttestationStatusOutcome` and
  `AttestationStatusError`) in `komainu-application`, which has no dependency on
  `komainu-status-list`; `StatusListAttestationCheck`, `ReqwestStatusListFetcher` and
  `StatusListFetcherConfig` in `komainu-adapter-reqwest`; and a cache of at most
  `status_max_cache_secs`. A status that is not valid is `invalid_client`; a list that cannot be
  fetched or verified is `temporarily_unavailable` (503).
- The metadata members `client_attestation_signing_alg_values_supported`,
  `client_attestation_pop_signing_alg_values_supported`, `challenge_endpoint` and, with
  `advertise_pop_methods`, `client_attestation_pop_methods_supported`.
- `KomainuBuilder::wallet_attestation` and `KomainuBuilder::attestation_status_check`, and the server
  section `[wallet_attestation]` (`pop_iat_window_secs`, `max_attestation_age_secs`, `combined_mode`,
  `advertise_pop_methods`, `status_check`, `status_max_cache_secs`, `challenge_secret`,
  `challenge_lifetime_secs`, `challenge_required` and `[wallet_attestation.clients]`, a PEM file of
  trust anchors per `client_id`). It is on when `clients` has an entry. See `docs/getting-started.md`.
- `komainu client create --client-id` and `--auth-method attest_jwt_client_auth` or
  `attest_jwt_client_auth_dpop` (for a confidential client; also in `client update`).
- An administrator can register a client with a `client_id` of their choice (`RegisterClient::client_id`),
  and a URL `client_id` such as `https://wallet.example/product`. The server does not fetch a client
  ID metadata document for such a client.
- `ExtensionClientAuth` has new methods for an extension that needs them: `additional_methods`
  (more method names), `advertised_methods` (the names in the metadata) and `metadata` (members of the
  authorization server metadata; `validate_extensions`, and so `KomainuBuilder::build`, rejects a
  member in `RESERVED_METADATA_MEMBERS` or one that another extension returns).
  `ExtensionClientAuth::verify` returns a `ClientAuthVerified`, which can carry the `jti` that the
  core records against replay and the instance key, or a `ClientAuthRejection` (`UseChallenge`,
  `UseFreshAttestation` and `Unavailable` among them). `ClientAuthRequest` gives the `method` and
  the `dpop_jkt` of the request, at `/token` and `/par`. The authentication runs without holding
  the database transaction.
- `POST /par` accepts a DPoP proof (RFC 9449 §10.1). The proof in the `DPoP` header is checked
  as at `/token` (`htm` `POST`, `htu` `{issuer}/par`, `iat`, the nonce, and the `jti` against
  replay), and the thumbprint of its key becomes the `dpop_jkt` of the pushed request, so the
  authorization code is bound to that key with no `dpop_jkt` in the body. A body `dpop_jkt` that is
  not the key of the proof is `invalid_dpop_proof`. Every response of `/par` has `DPoP-Nonce` (when
  a nonce is configured) and `Access-Control-Expose-Headers: DPoP-Nonce`. A proof for `/token`,
  without the nonce, or reused is refused with `400` (`PushedAuthorizationError::InvalidDpopProof`
  and `UseDpopNonce`). `PushedAuthorizationService::push` takes the `DPoP` header value. The audit
  event `authorization_request.pushed` has the `dpop_jkt` in its detail. A proof is not required.

### Changed

- Breaking (new members): `NewAuthorizationRequest::request_uri_hash`,
  `AuthorizationRequest::request_uri_hash` (a getter) and
  `AuthorizationRequestRecord::request_uri_hash`.
  Code that builds the record or `NewAuthorizationRequest` with a struct literal no longer
  compiles. The migration `0028` adds `authorization_requests.request_uri_hash`.
- Breaking (new members): `NewClient::introspection_encryption`, `ClientRecord::introspection_encryption`,
  `ClientUpdate::introspection_encryption`, `RegisterClient::introspection_encryption` and
  `ClientView::introspection_encryption`. Code that builds these with a struct literal no longer
  compiles.
- A client that authenticates with a secret can now have `keys` when it has
  `introspection_encryption` (before, only `private_key_jwt` and extension methods could). The
  migration `0025` rebuilds the `clients_keys_check` constraint for this. Removing the encryption
  (`ClientUpdate::introspection_encryption: Some(None)`, `client update
  --no-introspection-encryption`) also removes the keys of a secret-authenticated client.
- Access token length: a token is now accepted up to 16384 bytes (`OpaqueToken`,
  `JwtVerifier` and `IntrospectionVerifier`, was 8192), and the server issues a token of up to
  15360 bytes at most (a longer one is `server_error`; with encryption, audit
  `token.encryption_failed` with `reason` `too_long`). The limits of DPoP proofs and VCI proofs stay
  8192. The form body limit stays 16384.
- Introspection returns `jti` from the value stored with the access token. Tokens issued before
  the migration `0024` have no stored `jti`, so Introspection omits `jti` for them until they expire
  (`access_token_ttl`). The migration `0024` adds the nullable column `access_tokens.jti`.
- Breaking (new members): `AccessTokenRecord::jti` (a new public field), `AuditKind::TokenEncryptionFailed`
  and `InvalidTargetReason::EncryptionRequiresSingleAudience`. Code that builds an
  `AccessTokenRecord` with a struct literal or matches `AuditKind` exhaustively no longer compiles.
- Breaking (new members; `AuditKind` is exhaustive): `UnitOfWork::resource_servers` (implement it
  in your own unit of work), `Dependencies::encryption_keys`, and
  `AuditKind::ResourceServerRegistered`, `ResourceServerUpdated` and `ResourceServerRemoved`. An
  exhaustive `match` on `AuditKind` no longer compiles.
- `komainu_jose::JoseError` has a new variant, `DecryptionFailed` (the type is `#[non_exhaustive]`,
  so adding it is compatible).
- `BuildError::MissingKeySealer` now reads "a key sealer is required when signing or credential keys are enabled; call KomainuBuilder::key_sealer", because `KomainuBuilder::credential_keys` needs a key sealer too.
- Breaking: `GrantType`, `TokenEndpointAuthMethod` and `GrantOrigin` are no longer `Copy` (they
  have new values that hold a name). Use
  `.clone()`. `GrantType::PreAuthorizedCode`, `GrantType::Extension` and
  `TokenEndpointAuthMethod::Extension` are new values of these enums (`GrantType` and
  `TokenEndpointAuthMethod` are not `#[non_exhaustive]`), and so are `GrantOrigin::PreAuthorizedCode`
  and `GrantOrigin::Extension`.
- Breaking: `ClientAuthentication` is `#[non_exhaustive]`, and `AuthorizeErrorCode` has the new
  value `ServerError` (`server_error`), used when `CredentialDatasets::accept_issuer_state` fails.
- Breaking (new fields): `TokenRequest::tx_code`, `TokenRequest::pre_authorized_code`,
  `TokenRequest::extension_parameters` and `AuthorizeParams::issuer_state` (a struct literal needs
  them; `TokenRequest` implements `Default`). The lists in the authorization server metadata of
  `komainu-http` are `Vec<String>` (they were `Vec<&'static str>`).
- Breaking (new values; `AuditKind` and `ApplicationConfigError` are exhaustive):
  `AuditKind::AuthorizationIssuerStateCheckFailed`, `PreAuthorizedCodeIssued`,
  `PreAuthorizedCodeReplayed`, `PreAuthorizedCodeTxCodeFailed` and `TokenRejected`, and
  `ApplicationConfigError::PreAuthorizedCodeTtlOutOfRange`, `UnknownGrantType` and
  `UnknownAuthMethod`. An exhaustive `match` on these enums no longer compiles.
- Breaking (new fields): `PurgeCounts::pre_authorized_codes`; `Dependencies::extension_grants`,
  `extension_client_auths` and `credential_datasets`; and `issuer_state` in `GrantRecord`,
  `AuthorizationCodeRecord`, `AuthorizationRequestRecord` and `NewAuthorizationRequest` of
  `komainu-domain`. A struct literal must set them.
  The trait `UnitOfWork` has the new method `pre_authorized_codes`, which returns the new port
  `PreAuthorizedCodeRepository`, so a custom store must implement both (`komainu-testkit` has a
  conformance test).

- Breaking (new values): `TokenError::InvalidDpopProof` and `TokenError::UseDpopNonce`
  (`invalid_dpop_proof` and `use_dpop_nonce`, both `400`) and `BearerError::InvalidDpopProof`
  (`401`, in `komainu-resource-server`); `TokenResponse::token_type` can be `"DPoP"`. Add the new
  arm where you match them.
- Breaking (new fields): `TokenRequest::dpop_proof`, `AuthorizeParams::dpop_jkt` (use
  `..Default::default()` where you build it), `AccessTokenInfo::dpop_jkt`,
  `IntrospectedToken::dpop_jkt`, `NewClient::dpop_bound_access_tokens`,
  `RegisterClient::dpop_bound_access_tokens` and `ClientView::dpop_bound_access_tokens`
  (`ClientUpdate` has an `Option<bool>` of the same name). For a store implementer, the records
  `AuthorizationRequestRecord`, `AuthorizationCodeRecord`, `AccessTokenRecord` and
  `RefreshTokenRecord` (and `NewAuthorizationRequest`) have the new field `dpop_jkt: Option<Jkt>`,
  `ClientRecord` has `dpop_bound_access_tokens`, `AssertionKind` has the new value `DpopProof`,
  and `AccessToken::issue` and `RefreshToken::issue` take the thumbprint. The conformance suite of
  `komainu-testkit` checks them.
- `BearerLayer` answers `401 invalid_token` to a token that has a `cnf` claim when it is sent
  with the `Bearer` scheme, whether it is a JWT or comes from an introspection response: a
  sender-constrained token is not a Bearer token. With the feature `dpop` and a `DpopConfig` in
  `Allowed` or `Required` mode (`BearerConfig::with_dpop`), a DPoP-bound token is accepted with the
  `DPoP` scheme. A token with a `cnf` that cannot be read is also `401 invalid_token`
  ([#32](https://github.com/ryoshrimp/komainu/issues/32)).
- The response of dynamic client registration (and of `GET` and `PUT /register/{client_id}`) always
  has `authorization_details_types`, `[]` when the client has none.
- Breaking (new values): `AdminError::UnsupportedAuthorizationDetailsType` (a type that the server
  does not support; the CLI reports a usage error), `AuthorizeErrorCode::InvalidAuthorizationDetails`,
  `TokenError::InvalidAuthorizationDetails` and
  `ApplicationConfigError::AuthorizationDetailsTypeDuplicated`. An exhaustive `match` on them no
  longer compiles.
- Breaking (new fields): `RegisterClient::authorization_details_types` and
  `ClientView::authorization_details_types` in `komainu-application`; `AuthorizeParams::authorization_details`,
  `ConsentPrompt::authorization_details`, `TokenRequest::authorization_details`,
  `TokenResponse::authorization_details`, `AccessTokenInfo::authorization_details` and
  `IntrospectedToken::authorization_details`; `Dependencies::authorization_details`. A struct
  literal must set them. In `komainu-domain`, `NewClient`, `ClientUpdate`, `ClientRecord`,
  `NewAuthorizationRequest` and the records of the authorization request, the authorization code,
  the grant and the access token have `authorization_details_types` or `authorization_details`.
- Breaking (arguments): `AccessToken::issue`, `Grant::for_client_credentials` and
  `Grant::for_jwt_bearer` have the new argument `authorization_details`, and
  `ServerCapabilities::from_config` is now `ServerCapabilities::new(config, policy)`.
- Breaking (new fields, new values; `AuditKind` is exhaustive): `AuthorizeParams::request_uri`
  and `AuthorizeParams::request`;
  `RegisterClient::require_pushed_authorization_requests` and
  `ClientView::require_pushed_authorization_requests` in `komainu-application`; `NewClient`,
  `ClientUpdate` and `ClientRecord` in `komainu-domain` (`require_pushed_authorization_requests`);
  `PurgeCounts::pushed_authorization_requests`; `NonRedirectableError::InvalidRequestUri`,
  `ApplicationConfigError::PushedAuthorizationRequestTtlOutOfRange` and
  `AuditKind::AuthorizationRequestPushed`. A struct literal must set the fields, and an exhaustive
  `match` on the enums no longer compiles.
  The trait `UnitOfWork` has the new method `pushed_authorization_requests`, which returns the new
  port `PushedAuthorizationRequestRepository`, so a custom store must implement both
  (`komainu-testkit` has a conformance test).
- `AuthorizationServerMetadata`, `ServerCapabilities`, `ConsentScreen`, `ApplicationConfig`,
  `RegistrationPolicy` and `ClientMetadataDocumentPolicy` are `#[non_exhaustive]`, so the new
  fields (`authorization_details_types_supported`, `authorization_details_types`,
  `authorization_details`, `allowed_authorization_details_types`) do not break a caller. A
  custom `ScreenRenderer` that does not show `ConsentScreen::authorization_details` hides the
  elements from the user, so it should show them.
- Breaking: `TokenError`, `RevocationError`, `IntrospectionError` and `AssertionKind` are now
  `#[non_exhaustive]`. New values: `UseAttestationChallenge` and `UseFreshAttestation` of the three
  error enums (and of the new `PushedAuthorizationError`), and
  `AssertionKind::ExtensionClientAuthentication`. A `match` needs a wildcard arm.
- Breaking: `RegisterClient` has the new field `client_id: Option<ClientId>`; a struct literal sets
  `client_id: None`.
- Breaking: `RefreshTokenRecord::instance_jkt` is new, and `RefreshToken::issue` takes one more
  argument (`instance_jkt: Option<Jkt>`, last). A refresh token issued to a client that authenticated
  with an instance key (a Client Attestation) is bound to that key, and a refresh with another key is
  rejected. A custom store must keep the field. The migration `0021_extension_client_authentication`
  adds the column `refresh_tokens.instance_jkt` and the kind `extension_client_authentication` of
  `used_assertions`.
- Breaking: `komainu_server::wiring::services` takes the new argument
  `wallet_attestation: Option<WalletAttestationConfig>`, and `komainu_server::wiring::Settings` and
  `komainu_server::config::Config` have the new public field `wallet_attestation` (a struct literal
  must set it).
- `BuildError` (already `#[non_exhaustive]`) has the new values `WalletAttestation`,
  `MissingAttestationStatusCheck`, `AttestationStatusCheck` and `AttestationChallengeWithoutDpopNonce`.
- The token endpoint now answers an authorization code request without `code_verifier` with
  `invalid_grant` instead of `invalid_request`, like a malformed or mismatched verifier. The code
  stays unused. The request is counted under `result="invalid_grant"` in
  `komainu_token_requests_total`.
- The token endpoint no longer rotates sender-constrained refresh tokens (those of a client that
  authenticates, or bound to a DPoP key or a client instance key), as FAPI 2.0 Security Profile
  §5.3.2.1 requires. The response to a refresh has no `refresh_token`, and the same token can be
  used again until it expires. Using it does not extend its lifetime: such a token now expires
  `refresh_token_ttl` (default 30 days) after its issuance, so a client that refreshes regularly has
  to be authorized again after that time. A public client's refresh token without a binding is
  still rotated, and reuse of a rotated token still revokes the grant.
- Breaking (new value; `RefreshTokenEvent` is exhaustive): `komainu_domain::RefreshTokenEvent::Used`.
  New method `RefreshToken::use_in_place`.

### Security

- The workspace now requires `serde_json` 1.0.157 or later, which fixes RUSTSEC-2026-0649
  (a `RawValue` read from a map skips JSON validation) and RUSTSEC-2026-0650 (parsing a `Value`
  from untrusted input can overflow the stack).

## [0.1.0-alpha.4] - 2026-12-01

### Added

- JWT access tokens for DCR and CIMD clients ([#101](https://github.com/ryoshrimp/komainu/issues/101)).
  `RegistrationPolicy` and `ClientMetadataDocumentPolicy` have the fields `access_token_format`
  (default `Opaque`) and `access_token_signing_alg` (default `Es256`, used only for `Jwt`) and the
  builders `with_access_token_format` and `with_access_token_signing_alg`. The server
  configuration has the keys `access_token_format` and `access_token_signing_alg` in
  `[registration]` and `[client_metadata_document]`. The example `jwt_mcp_server` in
  `komainu-resource-server` (`cargo run -p komainu-resource-server --features jwt --example jwt_mcp_server`) is new, and
  `scripts/mcp-e2e/run.sh [opaque|jwt|all]` runs a scenario for each format (CI runs both).
- The login screen and the consent screen show an extra warning when a DCR or CIMD client's redirect
  URI is an `http` URI on loopback (`http://localhost`, `http://127.0.0.1` or `http://[::1]`). New fields: `LoginScreen::loopback_redirect`
  and `ConsentScreen::loopback_redirect` in `komainu-http`, `ConsentPrompt::loopback_redirect` and
  `LoginFormView::loopback_redirect` in `komainu-application`.
- `Challenge::with_scope` and `Challenge::scope` in `komainu-resource-server`, with
  `ChallengeError::InvalidScope` and `ChallengeError::DuplicateScope`: the 401 responses (missing
  token, `invalid_token`) now carry the `scope` attribute of the challenge. A 400 never has it and a
  403 keeps only the scopes the handler required. The `mcp_server` example sets `scope="mcp"`.
- Support for protecting an MCP server with komainu as its authorization server: the example
  `mcp_server` in `komainu-resource-server` (`cargo run -p komainu-resource-server
  --features introspection --example mcp_server`, an `rmcp` server that checks tokens by introspection), the checklist
  [docs/security/mcp-authorization.md](docs/security/mcp-authorization.md) for the MCP authorization
  specification (2026-07-28), the guide [docs/mcp.md](docs/mcp.md), and the end-to-end check
  `scripts/mcp-e2e/run.sh` (an MCP TypeScript SDK client, run in CI by the `mcp-e2e` job).
- Optional authorization server metadata members (RFC 8414), set in the new `[metadata]` section of
  the server configuration (`service_documentation`, `op_policy_uri`, `op_tos_uri`,
  `ui_locales_supported`, `publish_scopes`, `signed_metadata`). In `komainu-http`: `MetadataConfig`
  and `MetadataConfigError`, `AppState::with_metadata_config` and `AppState::metadata_response`, the
  four new fields of `AuthorizationServerMetadata`, and the re-export `komainu_http::Url`
  (`komainu::http::Url`). In the facade: `KomainuBuilder::with_metadata_config`,
  `Komainu::metadata_response` and `BuildError::SignedMetadataRequiresSigning`. In
  `komainu-application`: `CachedJwtSigner`, which reuses a signed JWT while the signing key stays
  active (used for `signed_metadata`). The checklist is [docs/security/rfc8414.md](docs/security/rfc8414.md).
- The `jwt` feature of `komainu-resource-server` (`komainu_resource_server::jwt`), for a resource server in another process: `JwtVerifier`, a
  `TokenVerifier` that checks RFC 9068 JWT access tokens locally (`typ`, allowed `alg`, signature,
  `iss`, `aud`, `exp`), with `JwtVerifierBuilder`, `KeySource` (`JwksUri`, `Discover` through RFC 8414
  metadata, `Static`), `BuildError` and `KeyFetchError`. Keys are
  cached and fetched again for an unknown `kid`. A revocation is not detected before `exp`.
- The `introspection` feature of `komainu-resource-server` (`komainu_resource_server::introspection`), for a resource server in another process:
  `IntrospectionVerifier`, a `TokenVerifier` that asks the authorization server's introspection
  endpoint (RFC 7662) about every token, with `IntrospectionVerifierBuilder`,
  `IntrospectionEndpoint` (`Url`, `Discover` through RFC 8414 metadata), `ClientCredentials`,
  `ClientAuthMethod` (`ClientSecretBasic`, `ClientSecretPost`), `BuildError` and
  `IntrospectionError`. Answers are not cached, so a revocation is seen on the next request.
- `komainu-resource-server`: the shared parts for token verifiers, `Clock` and `SystemClock`.
- `komainu-jose`: `jws::peek_header`, which reads the header of a JWS Compact string without
  verifying the signature (it fails like `jws::verify` on a malformed token, `alg: none` or `crit`).
- `komainu-jose`: `jwt::Validation::accept_audience`, which accepts more `aud` values in addition
  to the one given to `Validation::new`, and `jwt::peek_unverified`, which reads the registered
  claims of a JWT without verifying anything (only to pick the verification key).
- The checklists [docs/security/rfc6749.md](docs/security/rfc6749.md),
  [docs/security/rfc7009.md](docs/security/rfc7009.md),
  [docs/security/rfc7523.md](docs/security/rfc7523.md),
  [docs/security/rfc7636.md](docs/security/rfc7636.md),
  [docs/security/rfc8252.md](docs/security/rfc8252.md) and
  [docs/security/rfc9207.md](docs/security/rfc9207.md), and the list of all checklists
  [docs/security/README.md](docs/security/README.md).
- The `komainu-resource-server` crate (RFC 6750, for a resource server): `bearer_from_headers`,
  `bearer_from_form`, `BearerToken`, `BearerError`, `Challenge` (with `realm` and RFC 9728
  `resource_metadata`), `BearerConfig` (the resource server's own Resource URI is required;
  `allow_form_body`, `with_max_form_bytes`, `with_challenge`), the axum `BearerLayer`, the
  `Authenticated` extractor with `require_scopes`, `BearerRejection`, and the `TokenVerifier`
  trait with `VerifiedToken` and `VerifyError`. The audience is always checked; a token in the URI query is never read.
- `komainu_http::TokenServiceVerifier`, a `TokenVerifier` for a resource server in the same
  process as komainu, and `komainu::resource_server` (the `http` feature re-exports `komainu-resource-server`,
  without the `jwt` and `introspection` verifiers).
- The example `resource_server` (`cargo run -p komainu --example resource_server`) and the
  checklist [docs/security/rfc6750.md](docs/security/rfc6750.md).
- Protected resource metadata (RFC 9728) for a resource server: `ProtectedResourceMetadata` and
  `ProtectedResourceMetadataError` in `komainu-resource-server` (the JSON document and `router()`, which
  serves it at `/.well-known/oauth-protected-resource` plus the resource's path),
  `BearerConfig::with_metadata` and `BearerConfig::metadata` (the challenge's `resource_metadata`
  becomes the document's URL), `BearerConfigError::MetadataResourceMismatch`, and
  `Komainu::protected_resource_metadata`. The example `resource_server` now serves the metadata,
  and the checklist is [docs/security/rfc9728.md](docs/security/rfc9728.md).
- `introspection_resources` (0 to 10 Resource URIs; 1 to 10 when `introspection_allowed`, empty
  otherwise, no duplicates) in `Client`, `NewClient`, `ClientRecord`, `ClientUpdate`,
  `RegisterClient` and `ClientView`, with the accessor `Client::introspection_resources()`.
  `komainu client create --introspection-resource` and `komainu client update CLIENT_ID
  --introspection-resource` / `--clear-introspection-resources`; the field is in the output of the
  `komainu client` commands.
- Migration `0010` (applied automatically by `migrate`) adds the `introspection_resources` column
  to `clients`. Existing clients get an empty list.
- `AdminService::introspection_clients_without_resources`, and a warning at `serve` start for each
  introspection client with no `introspection_resources`.
- The conformance case `client_introspection_resources_roundtrip` in `komainu-testkit`.
- Target resources (RFC 8707) in the stored records. `resources` in `AuthorizationRequest`,
  `AuthorizationCode`, `Consent` and `Grant` (and their `*Record`s and `NewAuthorizationRequest`),
  `audiences` in `AccessToken` and `AccessTokenRecord`, with the accessors `resources()` and
  `audiences()`. Migration `0010` adds the columns; existing grants, unredeemed authorization codes
  and pending authorization requests get the `access_token_audiences` of their client, existing
  consents and access tokens get an empty list. The `consent.granted` audit event has a
  `resources` detail (space separated). `AccessToken::issue` rejects an audience that is not in
  the grant's `resources` with `InvalidState("audiences exceed the grant")`.
- The conformance case `resource_indicator_records_roundtrip` in `komainu-testkit`.
- `resource` (RFC 8707) on `GET` and `POST /authorize`. It can be repeated; every value must be in
  the client's `access_token_audiences`, else the user agent is redirected to the client with
  `error=invalid_target` (`state` and `iss` as for other redirect errors). When omitted, the target
  resources are all `access_token_audiences` of the client. The consent screen lists them under
  "Resource servers" (nothing when empty), and `consent.granted` records them.
  `AuthorizeParams::resources`, `AuthorizeErrorCode::InvalidTarget`, `ConsentPrompt::resources` and
  `ConsentScreen::resources`.
- `resource` (RFC 8707) on `POST /token`. It can be repeated; the audience of the access token is
  the requested values (without duplicates, in request order) or, when omitted, the only target
  resource. For `authorization_code` and `refresh_token` the values must be among the grant's
  target resources, for `client_credentials` and jwt-bearer among the client's
  `access_token_audiences`; every value must also still be in `access_token_audiences`. A refresh
  can pick a different subset each time. When omitted with more than one target resource, or when
  a value is invalid or not allowed, the answer is `400 invalid_target` (with a reason in
  `error_description`), before anything is stored (an authorization code stays unused).
  `client_credentials` and jwt-bearer grants now keep the decided audience as their `resources`.
  `TokenRequest::resources`, `TokenResponse::audiences`, `TokenError::InvalidTarget` and
  `InvalidTargetReason`. The `token.issued` audit event has an `audience` detail (space
  separated). `komainu-testkit` and other `TokenError` matches need an `InvalidTarget` arm.
- Resource Indicators ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)) as a whole: the
  `resource` parameter picks the audience of access tokens, and `POST /introspect` shows a token
  only to a resource server it is meant for. [docs/security/rfc8707.md](docs/security/rfc8707.md)
  is a checklist of what RFC 8707 asks of an authorization server, with the steps for upgrading;
  the checklists for RFC 9068, 9700, 9701 and 7662 are updated, and the narrowing of `scope` for
  an introspecting resource server (RFC 9701 §5 SHOULD) is left as a gap with no issue yet.
- JWT response for token introspection ([RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)).
  `POST /introspect` with `Accept: application/token-introspection+jwt` answers `200` with
  `Content-Type: application/token-introspection+jwt` and a JWT (`typ: token-introspection+jwt`,
  `kid` of the signing key) with `iss`, `aud` (the `client_id` of the caller), `iat` and
  `token_introspection` (the RFC 7662 answer; `{"active":false}` for an inactive token), verifiable
  with `GET /jwks`. Other `Accept` values get JSON as before. If komainu cannot sign (`[signing]`
  off, the client's algorithm not in `[signing].algorithms`, no active key, or a signing failure)
  the answer is `500 server_error` (JSON). The response is not encrypted (no JWE). Like the JSON
  answer, it is `active: false` for a token that is not meant for the caller (see "Introspection
  is now narrowed by audience" under `### Changed`).
- `TokenService::introspect_jwt`, `SignedIntrospection` and `TOKEN_INTROSPECTION_JWT_TYP` in
  `komainu-application`, and `impl Serialize for Introspection`, which the JSON answer and the
  `token_introspection` claim share.
- `introspection_signed_response_alg` (`RS256` or `ES256`, default `RS256`) in `Client`,
  `NewClient`, `ClientRecord`, `ClientUpdate`, `RegisterClient` and `ClientView`, with the accessor
  `Client::introspection_signed_response_alg()`. `komainu client create
  --introspection-signed-response-alg` and `komainu client update CLIENT_ID
  --introspection-signed-response-alg`; the field is in the output of the `komainu client`
  commands.
- Migration `0009` (applied automatically by `migrate`) adds the `introspection_signed_response_alg`
  column to `clients`. Existing clients get `RS256`.
- `introspection_signing_alg_values_supported` in the authorization server metadata (the
  `[signing].algorithms`, when signing is on), and the matching field of
  `AuthorizationServerMetadata`.
- The conformance case `client_introspection_signed_response_alg_roundtrip` in `komainu-testkit`.
- [docs/security/rfc9701.md](docs/security/rfc9701.md), a checklist of what RFC 9701 asks of an
  authorization server and whether komainu does it.
- Token introspection ([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)): `POST /introspect`
  (`application/x-www-form-urlencoded`, `token` required, `token_type_hint` ignored). A resource
  server is registered as a confidential client with `introspection_allowed`, authenticates as on
  `/token` (`client_secret_basic`, `client_secret_post` or `private_key_jwt`), and can get
  `active: true` only for an access token, opaque or JWT, whose audience has one of its
  `introspection_resources` (RFC 8707). The answer is `{"active":true,...}` with `scope`,
  `client_id`, `token_type`, `exp`, `iat`, `sub`, `iss`, the stored `aud` and, for a JWT, the
  `jti`, or `{"active":false}` and nothing else for an unknown, expired, revoked or
  refresh token. A revoked JWT is inactive at once. A client without `introspection_allowed` gets
  `401 invalid_client`. There is no CORS.
- `TokenService::introspect`, with `IntrospectionRequest`, `Introspection`, `IntrospectedToken`
  and `IntrospectionError` in `komainu-application`. A
  `private_key_jwt` assertion for `/introspect` may name the issuer, the token endpoint or
  `{issuer}/introspect` as `aud`.
- `introspection_allowed` (default `false`, confidential clients only; otherwise
  `ClientInvariant("introspection_allowed requires a confidential client")`) in `Client`,
  `NewClient`, `ClientRecord`, `ClientUpdate`, `RegisterClient` and `ClientView`, with the accessor
  `Client::introspection_allowed()`. `komainu client create --introspection-allowed` and
  `komainu client update --introspection-allowed <true|false>`; the field is in the output of the
  `komainu client` commands.
- Migration `0008` (applied automatically by `migrate`) adds the `introspection_allowed` column to
  `clients`. Existing clients keep `false`.
- `introspection_endpoint`, `introspection_endpoint_auth_methods_supported` and
  `introspection_endpoint_auth_signing_alg_values_supported` in the authorization server
  metadata, and the matching fields of `ServerCapabilities` and `AuthorizationServerMetadata`.
- The audit event `token_introspection.not_allowed` (`AuditKind::TokenIntrospectionNotAllowed`)
  for a client that authenticated but may not introspect. A successful introspection is not
  audited.
- The metric `komainu_introspection_requests_total{result}` (`active`, `inactive`,
  `invalid_request`, `invalid_client` or `server_error`).
- The conformance case `client_introspection_allowed_roundtrip` in `komainu-testkit`.
- [docs/security/rfc7662.md](docs/security/rfc7662.md), a checklist of what RFC 7662 asks of an
  authorization server and whether komainu does it.
- JWT access tokens ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068)), chosen per client. A
  client with `access_token_format = jwt` gets an access token that is a JWS (`typ: at+jwt`,
  `kid` of the signing key) with `iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `client_id` and `scope`,
  verifiable with `GET /jwks`. This works for the `authorization_code`, `refresh_token`,
  `client_credentials` and `jwt-bearer` grants. The hash of the JWT is stored, so `POST /revoke`,
  `verify_access_token` and the revocation on code reuse work as for opaque tokens. If the token
  cannot be signed (signing is off, the algorithm is not enabled, no active key, or the JWT is
  longer than 8192 bytes), the request fails with `server_error` and nothing is stored. A resource
  server that verifies the JWT itself does not learn of a revocation before `exp`.
- `ResourceUri` (a validated resource server identifier) and `AccessTokenFormat` (`opaque` or
  `jwt`) in `komainu-domain`. `NewClient`, `ClientRecord`, `ClientUpdate`, `RegisterClient` and
  `ClientView` have the new fields `access_token_format` (default `opaque`),
  `access_token_audiences` (1 to 10 for `jwt`, 0 to 10 for `opaque`) and `access_token_signing_alg`
  (default `RS256`, kept but not used for `opaque`). `Client` has the accessors
  `access_token_format()`, `access_token_audiences()` and `access_token_signing_alg()`.
- `AdminService::clients_with_disabled_access_token_alg`, and a warning at `komainu serve` start
  for each JWT client whose signing algorithm is not enabled in `[signing] algorithms`. The server
  still starts.
- `komainu client create|update` take `--access-token-format opaque|jwt`, `--access-token-audience
  URI` (repeatable) and `--access-token-signing-alg RS256|ES256`. `komainu client update` also takes
  `--clear-access-token-audiences`. The three fields are in the output of the `komainu client`
  commands.
- Migration `0007` (applied automatically by `migrate`) adds the `access_token_format`,
  `access_token_audiences` and `access_token_signing_alg` columns to `clients`. Existing clients
  keep `opaque`, no audience and `RS256`.
- [docs/security/rfc9068.md](docs/security/rfc9068.md), a checklist of what RFC 9068 asks of an
  authorization server and whether komainu does it.
- CORS for browser-based apps ([RFC 10017](https://www.rfc-editor.org/rfc/rfc10017) §6.3.3.4)
  on `POST /token` and `POST /revoke`. A public client lists the origins of its pages in the new
  `allowed_origins` (at most 10; `komainu client create|update --allowed-origin`, and
  `komainu client update --clear-allowed-origins` to remove them all). A request whose `Origin`
  is registered for its `client_id` gets `Access-Control-Allow-Origin`; other requests get no
  CORS header and the same status and body as before. `Vary: Origin` is added when the request
  has a valid `Origin`. `Access-Control-Allow-Credentials` is never sent.
- Preflight requests: `OPTIONS /token` and `OPTIONS /revoke` answer `204` with
  `Access-Control-Allow-Methods: POST`, `Access-Control-Allow-Headers: Content-Type` and
  `Access-Control-Max-Age: 600` for a valid `Origin`. The preflight cannot see the `client_id`,
  so it sends `Access-Control-Allow-Origin` for any valid `Origin`, and the `POST` response decides.
- `Origin` in `komainu-domain` (a validated `scheme://host[:port]`), `Client::allowed_origins`
  and `Client::allows_origin`, and `TokenService::cors_allowed` in `komainu-application`.
  `RegisterClient` and `ClientView` have an `allowed_origins` field, and `allowed_origins` is in
  the JSON output of the `komainu client` commands.
- Migration `0006` (applied automatically by `migrate`) adds the `allowed_origins` column to
  `clients`.
- `refresh_token_max_lifetime` in `ApplicationConfig`
  (`ApplicationConfig::with_refresh_token_max_lifetime`; `[oauth] refresh_token_max_lifetime_secs`
  in the server configuration, unset by default). A refresh token, the first one or a rotated one,
  does not live beyond the creation of the grant plus this period. A refresh request after
  that time is answered with `invalid_grant`.
- [docs/security/rfc10017.md](docs/security/rfc10017.md), a checklist of what RFC 10017 asks of
  an authorization server and whether komainu does it.
- The `iss` parameter ([RFC 9207](https://www.rfc-editor.org/rfc/rfc9207)) in authorization
  responses, both success and error, added to the query of the redirect. The metadata has
  `authorization_response_iss_parameter_supported: true`.
- Authorization server metadata ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)) at
  `GET /.well-known/oauth-authorization-server`, built from `server.public_base_url` and the
  configuration.
- `ServerCapabilities` (with `ResponseType` and `ResponseMode`) in `komainu-application`, which
  lists what the server supports, and `TokenService::server_capabilities`.
- `AuthorizationServerMetadata` in `komainu-http`, the document served by the endpoint, and
  `AppState::metadata`.
- `Komainu::metadata`, which returns the same document for library users.
- PKCE ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636)) with the `S256` method. The
  authorization endpoint takes `code_challenge` and `code_challenge_method`, and the token
  endpoint takes `code_verifier` for the `authorization_code` grant.
- Migration `0003` (applied automatically by `migrate`) adds the `code_challenge` and
  `code_challenge_method` columns to `authorization_requests` and `authorization_codes`.
- `private_key_jwt` client authentication
  ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) §2.2, [RFC 7521](https://www.rfc-editor.org/rfc/rfc7521)
  §4.2) at `/token` and `/revoke`. A client registers a JWK Set (`--jwks-file`) or a `jwks_uri`
  (`--jwks-uri`, `https` only) and signs the assertion with RS256 or ES256. `client_assertion`
  and `client_assertion_type` are new parameters of both endpoints.
- The JWT bearer authorization grant `urn:ietf:params:oauth:grant-type:jwt-bearer`
  ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) §2.1, [RFC 7521](https://www.rfc-editor.org/rfc/rfc7521)
  §4.1) at `/token`. A confidential client exchanges an assertion signed by a trusted issuer for
  an access token. No refresh token is issued. The `sub` of the assertion is mapped to a user
  through a table managed with `komainu issuer map-subject`, and can be mapped differently by
  replacing `AssertionSubjectResolver`.
- A request that sends `client_assertion` together with a Basic header or `client_secret`, or
  only one of `client_assertion` and `client_assertion_type`, is answered with `invalid_request`.
  In the jwt-bearer grant, an omitted `scope` becomes the default scopes of the client; a client
  without default scopes must send `scope`.
- An assertion may be valid for at most 300 seconds, is accepted once (its `jti` is remembered
  until it expires, plus the clock skew, even when the request then fails), and must have the issuer URL or the token endpoint URL as `aud`; 60 seconds
  of clock skew are tolerated. The limit applies to the assertion only, not to the access token.
- `komainu issuer` commands to manage trusted external issuers: `create`, `list`, `show`,
  `update`, `disable`, `enable`, `map-subject`, `unmap-subject` and `list-subjects`.
  `komainu client create` and `update` take `--jwks-file` and `--jwks-uri`, and `--auth-method`
  and `--grant-type` accept `private_key_jwt` and the jwt-bearer URN.
- Audit events `issuer.registered`, `issuer.updated`, `issuer.disabled`, `issuer.enabled`,
  `issuer.subject_mapped`, `issuer.subject_unmapped` and `assertion.rejected`. A failed
  `private_key_jwt` authentication is recorded as `client_authentication.failed` with a
  `reason`. The cleanup job deletes expired assertion records
  (`komainu_cleanup_deleted_total{kind="used_assertions"}`).
- The new crate `komainu-adapter-reqwest` with `ReqwestJwksFetcher`, which fetches `jwks_uri`
  documents (public addresses only, no redirects, 5 seconds, 64 KiB). The `komainu` facade enables
  it with the new `reqwest` feature (on by default), and `KomainuBuilder::jwks_fetcher` and
  `KomainuBuilder::subject_resolver` replace the fetcher and the subject resolver.
- Migration `0004` (applied automatically by `migrate`) allows the `private_key_jwt` auth method
  and the `jwt_bearer` grant origin, adds the `jwks` and `jwks_uri` columns to `clients`, and
  creates the `trusted_issuers`, `trusted_issuer_clients`, `issuer_subjects` and `used_assertions`
  tables. It does not delete rows.
- Loopback redirect URIs (`http://127.0.0.1`, `http://[::1]` and `http://localhost`) are matched
  without the port ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252) §7.3), on both the
  registered and the requested side, for public clients (stored confidential clients still
  match). A native app can listen on any free
  port without registering it, but must send `redirect_uri` in the authorization request. A code
  is still redeemed only with the exact URI of the authorization request. `RedirectUri` has new
  methods `is_loopback` and `accepts`.
- [`docs/security/rfc9700.md`](docs/security/rfc9700.md), a checklist of the requirements of
  [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) (OAuth 2.0 Security Best Current Practice) for
  an authorization server, with the status of each (met, gap with an issue number, planned, or
  not applicable).
- Dynamic client registration ([RFC 7591](https://www.rfc-editor.org/rfc/rfc7591) and
  [RFC 7592](https://www.rfc-editor.org/rfc/rfc7592)), off by default. `POST /register` and
  `GET`, `PUT` and `DELETE /register/{client_id}` (`RegistrationService`, `RegistrationRequest`,
  `ClientInformation`, `RegistrationError`, `komainu_http` `with_registration`). The new
  `[registration]` section has `mode` (`disabled`, `initial_access_token`, `open`),
  `allowed_scopes`, `access_token_audiences`, `unused_client_ttl_secs` and
  `require_software_statement`. The metadata has `registration_endpoint` when it is on. A dynamic
  client always has `skip_consent = false`, opaque access tokens and no introspection rights.
  komainu has no rate limit for `POST /register`; use the reverse proxy.
- Initial access tokens: `komainu access-token create | list | revoke`
  (`--label`, `--expires-in-secs`, `--max-uses`); the token is shown once and stored as a hash.
- Software statements (RFC 7591 §2.3): a trusted issuer created with
  `komainu issuer create --software-statements allow` signs statements that `POST /register` and
  `PUT` accept. `--client` may be omitted for such an issuer.
- `komainu client delete CLIENT_ID` and `AdminService::delete_client`: a logical delete
  (`ClientStatus::Deleted`) that revokes the grants of the client. The cleanup job removes the
  client and its data after `cleanup.grace_secs`, and deletes dynamic clients that were never used
  after `registration.unused_client_ttl_secs` (`kind="unused_clients"` of
  `komainu_cleanup_deleted_total`).
- RFC 9700 §4.11.2: a redirectable error before the user has signed in is held, and sent to the
  client only after the user confirms it on a confirmation screen
  (`AuthorizeOutcome::ErrorRedirectConfirmation`, the `error_redirect_confirmation` result of
  `komainu_authorization_requests_total`). The login and consent screens call a dynamic client an
  unverified application and show the host of its redirect URI.
- Migrations `0011` and `0012` (applied by `migrate`): `deferred_authorization_errors`, and the
  tables and columns for dynamic clients and initial access tokens.
- The checklists [docs/security/rfc7591.md](docs/security/rfc7591.md) and
  [docs/security/rfc7592.md](docs/security/rfc7592.md). [docs/security/rfc9700.md](docs/security/rfc9700.md)
  now marks §4.11.2 as met.
- Client ID Metadata Document support
  ([draft-ietf-oauth-client-id-metadata-document-03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03),
  2026-11-02): a client may use an `https` URL as its `client_id`. komainu fetches the JSON document
  at the URL (SSRF-safe: `https` only, no redirects, no proxy, global addresses only), validates
  it, and creates a client with `origin = metadata_document` on the first `/authorize`. Off by
  default. The AS metadata advertises `client_id_metadata_document_supported` when it is on. The
  checklist is [docs/security/client-id-metadata-document.md](docs/security/client-id-metadata-document.md).
- The `[client_metadata_document]` section of the server configuration: `enabled` (default
  `false`), `allowed_hosts` (`host` or `*.suffix`; empty allows every host), `allowed_scopes`
  (empty means every defined scope), `access_token_audiences`, `max_document_bytes` (default 5120,
  1 to 65536) and `unused_client_ttl_secs` (default 86400; `0` never deletes, otherwise at least
  3600). Unused CIMD clients are deleted by the cleanup job (`kind="unused_metadata_document_clients"`).
- `KomainuBuilder::with_metadata_document_fetcher`, `komainu::BuildError::MetadataDocumentFetcher`
  and `komainu::BuildError::MissingMetadataDocumentFetcher`.
  With the `reqwest` feature the builder uses a `ReqwestMetadataDocumentFetcher` by default.
  Without the feature, `build` returns `BuildError::MissingMetadataDocumentFetcher` when the policy
  is enabled and no fetcher is given.
- `ReqwestMetadataDocumentFetcher` and `MetadataDocumentFetcherConfig` in `komainu-adapter-reqwest`,
  and the port `MetadataDocumentFetcher` (with `FetchedMetadataDocument` and
  `MetadataDocumentFetchError`) in `komainu-application`.
- The module `komainu_application::client_metadata`: `ClientMetadataDocumentResolver`,
  `ResolveEndpoint`, `ResolveError` and `TerminalReason`. `ClientMetadataDocumentPolicy` and
  `HostPattern` in the application configuration (`ApplicationConfig::with_client_metadata_document`),
  `MetadataDocumentState` and `MetadataRefresh` in `komainu-domain`, and
  `AppState::with_client_metadata_document` in `komainu-http`.
- `StaticMetadataDocumentFetcher` in `komainu-testkit`, and the conformance case for
  `ClientRepository::delete_unused_metadata_document`.
- `ConsentPrompt::client_id_host` and `LoginFormView::client_id_host`: the consent and login
  screens of a CIMD client show the host of its `client_id` (without the port).
- `frame_ancestors` of a client: the origins that may show its login screen and consent screen in a
  frame (RFC 9700 §4.16). Only clients registered by an administrator can have them (at most 10).
  With origins set, these two screens send no `X-Frame-Options` and a `frame-ancestors` of that
  list; all other screens are unchanged. `komainu client create --frame-ancestor` (repeatable),
  `komainu client update --frame-ancestor` and `--clear-frame-ancestors`, the field in the output
  of `komainu client show` and in the JSON of `komainu client list`, and the accessor
  `Client::frame_ancestors()`.
- Detection of a reused PKCE challenge (RFC 9700 §2.1.1): `start` rejects an authorization request
  whose `code_challenge` was already used for an issued code of the same client, and writes the
  audit event `authorization.pkce_challenge_reused` (`AuditKind::AuthorizationPkceChallengeReused`).
  `AuthorizationCodeRepository::exists_with_challenge`.
- `[clients] allow_private_use_redirect_schemes` (default `false`) and
  `ApplicationConfig::allow_private_use_redirect_schemes` with the builder
  `with_allow_private_use_redirect_schemes` ([#103](https://github.com/ryoshrimp/komainu/issues/103)).
  `komainu_http::ErrorKind::RedirectUriSchemeNotAllowed` is the new error screen for a private-use
  scheme at `/authorize` (the enum is `#[non_exhaustive]`).
- `Client::MAX_ACCESS_TOKEN_AUDIENCES` in `komainu-domain`, the largest number of
  `access_token_audiences` a client can have (10).

### Changed

- Breaking (default behavior): redirect URIs with a private-use scheme (`com.example.app:/cb`) are
  now rejected by default, both at registration (administrator, DCR and CIMD) and at `/authorize`,
  because MCP allows only `localhost` and HTTPS. Set
  `[clients] allow_private_use_redirect_schemes = true` to get the old behavior back. Clients that
  are already stored are affected: a CIMD client whose document has a private-use redirect URI is
  treated as an invalid document the next time the document is fetched again (at `/authorize` or
  `/token`), and all its grants, refresh tokens included, are revoked; a DCR client with such a URI
  can no longer be updated with `PUT /register/{client_id}` (even to change only its name), because
  the update sends all fields again and `redirect_uris` is validated; `/authorize` refuses the
  stored URI. An administrator update that does not change `redirect_uris` still works.
- Breaking (arguments, new values): `Client::check_redirect_uris` has the new argument
  `allow_private_use`, and `NonRedirectableError` has the new variant `RedirectUriSchemeNotAllowed`.
  A call must pass the argument, and an exhaustive `match` on `NonRedirectableError` no longer
  compiles.
- Breaking (new values): `ApplicationConfigError::JwtAccessTokenWithoutAudience`,
  `JwtAccessTokenWithoutSigning` and `JwtAccessTokenAlgorithmDisabled`. An exhaustive `match` on
  `ApplicationConfigError` no longer compiles.
- Breaking (new values): `ApplicationConfigError::AccessTokenAudiencesTooMany` and
  `AccessTokenAudienceDuplicated`. An exhaustive `match` on `ApplicationConfigError` no longer
  compiles.
- `AccessTokenInfo` (from `TokenService::verify_access_token`) has a new public field `audiences`;
  code that builds `AccessTokenInfo` with a struct literal must set it.
- A client with two or more `access_token_audiences` must send `resource` on `POST /token`; when
  it is omitted the answer is `400 invalid_target` (the grant's target resources decide for
  `authorization_code` and `refresh_token`). `client_credentials` and jwt-bearer used to put every
  registered audience in the token; now they put the requested `resource` values (or the only
  registered one).
- `TokenError` has a new variant `InvalidTarget(InvalidTargetReason)`, so an exhaustive `match`
  on it no longer compiles. `InvalidTargetReason` is new, and `TokenResponse` has a new public
  field `audiences`.
- `AuthorizeParams`, `ConsentPrompt` and `ConsentScreen` have a new `resources` field, and
  `AuthorizeErrorCode` has the new variant `InvalidTarget` (a `match` over the enum must handle it;
  a struct literal of the others must set `resources`). A custom `Screens` implementation can show
  `ConsentScreen::resources`.
- A stored consent now skips the consent screen only when it covers both the requested scope and
  the target resources. A client with `access_token_audiences` therefore shows the screen once more
  for a consent that was given before (its resources are empty).
- `Consent::grant`, `Consent::extend`, `Consent::covers`, `Grant::for_client_credentials`,
  `Grant::for_jwt_bearer` and `AccessToken::issue` take the target resources (or audiences) as an
  extra argument, `ConsentEvent::Granted` has a `resources` field, and the `*Record` structs of
  the authorization and token entities have a new field.
- `access_token_audiences` can now be set on `opaque` clients too (0 to 10 entries, no
  duplicates); `jwt` clients still need 1 to 10. It is the list of resource servers the client may
  request.
- An existing introspection client has an empty `introspection_resources`. Until it has one, every
  `client update` of it that does not also pass `--introspection-resource` fails with an invariant
  error, and `--introspection-allowed false` needs `--clear-introspection-resources` in the same
  command (as `access_token_format` and `access_token_audiences`).
- Introspection is now narrowed by audience (RFC 9701 §5). A token is `active: true` only when
  one of its stored audiences is in the caller's `introspection_resources`; otherwise the answer
  is `active: false`, in the JSON and the JWT response alike. So an existing introspection client
  sees every token as inactive until it has `introspection_resources`, and a token issued before
  this change, or with no audience (a client with an empty `access_token_audiences`), is always
  inactive. The `aud` of an active answer is the stored audiences, for opaque tokens too, and
  `IntrospectedToken::audiences` is never empty there.
- `NewClient`, `ClientRecord`, `ClientUpdate`, `RegisterClient` and `ClientView` have the new field
  `introspection_resources`.
- A store adapter outside this repository must save and read `introspection_resources` of a
  client (the conformance case `client_introspection_resources_roundtrip` checks it).
- `NewClient`, `ClientRecord`, `ClientUpdate`, `RegisterClient` and `ClientView` have a new
  `introspection_signed_response_alg` field. Code that builds them with a struct literal must set
  it: `introspection_signed_response_alg: SigningAlgorithm::Rs256` (`None` in `ClientUpdate`)
  keeps the behavior of before.
- A store adapter outside this repository must save and read `introspection_signed_response_alg`
  of a client (the conformance case `client_introspection_signed_response_alg_roundtrip` checks
  it).
- `POST /introspect` without any client authentication (no Basic `Authorization`, and no
  `client_id`, `client_secret` or client assertion in the body) is now `400 invalid_request` without
  `WWW-Authenticate`, not `401 invalid_client`, as RFC 9701 §5 asks, and it no longer writes the
  audit event `client_authentication.failed`. A request that tried to authenticate and failed is
  still `401 invalid_client`. `TokenService::introspect` returns
  `IntrospectionError::InvalidRequest` for `ClientAuthentication::None`.
- With the default `[signing].algorithms = ["ES256"]` and the default client algorithm `RS256`, a
  request for a JWT answer always gets `500 server_error`. Add `RS256` to `[signing].algorithms`,
  or register the client with `--introspection-signed-response-alg ES256`. JSON answers are not
  affected.
- `NewClient`, `ClientRecord`, `ClientUpdate`, `RegisterClient` and `ClientView` have a new
  `introspection_allowed` field. Code that builds them with a struct literal must set it:
  `introspection_allowed: false` (`None` in `ClientUpdate`) keeps the behavior of before.
- `AuditKind::TokenIntrospectionNotAllowed` was added. The enum is exhaustive, so a `match` over it
  without a wildcard arm no longer compiles.
- A store adapter outside this repository must save and read `introspection_allowed` of a client.
  The conformance suite of `komainu-testkit` (`client_introspection_allowed_roundtrip`) checks it.
- `NewClient`, `ClientRecord`, `ClientUpdate`, `RegisterClient` and `ClientView` have three new
  fields: `access_token_format`, `access_token_audiences` and `access_token_signing_alg`. Code
  that builds them with a struct literal must set them: `access_token_format:
  AccessTokenFormat::Opaque, access_token_audiences: Vec::new(), access_token_signing_alg:
  SigningAlgorithm::Rs256` (`None` in `ClientUpdate`) keeps the behavior of before.
- `AdminError::AccessTokenAlgorithmNotEnabled` was added, returned when a client in the `jwt`
  format names a signing algorithm that is not enabled in `[signing] algorithms` (or signing is
  off). The enum is exhaustive, so a `match` over it without a wildcard arm no longer compiles.
  `komainu client create|update` exit with code 2.
- `OpaqueToken::try_new` accepts up to 8192 bytes instead of 512, so that a JWT access token can be
  passed to `/revoke` and `verify_access_token`. The limit applies to every `OpaqueToken`: client
  secrets, authorization codes, refresh tokens, cookies and form values too. The error message is
  now `length must be 1 to 8192 bytes`.
- `NewClient`, `ClientUpdate`, `ClientRecord` and `RegisterClient` have a new `allowed_origins`
  field. Code that builds them with a struct literal must set it: `allowed_origins: Vec::new()`
  (`None` in `ClientUpdate`) keeps the behavior of before. `ClientView` has the same field.
- `ApplicationConfigError::RefreshTokenMaxLifetime` was added, returned when
  `refresh_token_max_lifetime` is zero or negative. The enum is exhaustive, so a `match` over it
  without a wildcard arm no longer compiles.
- `RefreshToken::issue` takes a new last argument `max_lifetime: Option<Duration>`. Pass `None` for
  the behavior of before.
- The redirect after a POST is now `303 See Other` instead of `302 Found`
  ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) §4.12): `POST /authorize`, `POST /login`
  and `POST /authorize/decision`, including the redirect to the login screen when the session
  has expired. The redirect after a GET (`GET /authorize`, `GET /authorize/resume`) stays `302`.
  `Location` and `Set-Cookie` are the same as before. A client that checks for a `302` after
  these POSTs must accept `303`.
- A confidential client can no longer have an `http` redirect URI, loopback or not
  ([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) §2.6). Only a public client may use `http`,
  and only with a loopback URI. `komainu client create`, `komainu client update` and
  `AdminService` answer with `ClientInvariant("redirect_uri scheme or host is not allowed")`.
  Stored clients still load and their redirect URIs still match, but `komainu client update` on
  such a client fails for any change, not only for `--redirect-uri`, until its URI is fixed,
  because `update` checks the whole client again. Fix it with
  `komainu client update <id> --redirect-uri https://...`, or register it again as a public
  client. `rotate-secret`, `disable` and `enable` are not affected.
- PKCE is now required for every client, confidential or public. An authorization request without
  `code_challenge`, or with a `code_challenge_method` other than `S256`, is answered with
  `invalid_request`, and a code exchange without a matching `code_verifier` is refused. Clients
  must send the PKCE parameters; there is no setting to turn this off.
- Migration `0003` deletes all rows of `authorization_requests` and `authorization_codes`, because
  they carry no challenge. Users in the middle of a sign-in start again.
- `NewAuthorizationRequest`, `AuthorizationRequestRecord` and `AuthorizationCodeRecord` have a new
  `pkce: PkceChallenge` field, and `AuthorizeParams` and `TokenRequest` have new fields for the
  PKCE parameters. Code that builds them with a struct literal must set the new fields.
- `AuthorizationCode::redeem` takes a new `code_verifier: &CodeVerifier` argument, and
  `RedeemCodeError` has a new variant `PkceMismatch`. It is exhaustive, so a `match` without a
  wildcard arm no longer compiles.
- A store adapter outside this repository must save and read `pkce` for authorization requests and
  codes. The `authorization_flow_records_roundtrip` case of `komainu-testkit` checks this.
- The `komainu` facade with the `http` feature uses `server.public_base_url` as
  `ApplicationConfig::issuer` when no application config is given. So the metadata now lists
  `private_key_jwt` in `token_endpoint_auth_methods_supported` and
  `revocation_endpoint_auth_methods_supported`, the jwt-bearer URN in `grant_types_supported`, and
  `RS256` and `ES256` in `token_endpoint_auth_signing_alg_values_supported` and
  `revocation_endpoint_auth_signing_alg_values_supported`. To turn off `private_key_jwt` or the
  jwt-bearer grant, use `disabled_auth_methods` or `disabled_grant_types`.
  Pass the issuer to `ApplicationConfig::new` when you build the use cases yourself.
- `ApplicationConfig::issuer` is now a required `String`. `ApplicationConfig::default` and
  `ApplicationConfig::with_issuer` are removed; build the config with
  `ApplicationConfig::new(issuer)` and adjust it with the other `with_*` methods.
  `ApplicationConfig::validate` returns the new `ApplicationConfigError::EmptyIssuer` for an empty
  issuer.
- `AppState::new` returns `Result<Self, AppStateError>`. It fails with
  `AppStateError::IssuerMismatch` unless `ApplicationConfig::issuer` is exactly equal to
  `HttpConfig::public_base_url()`, which has no trailing `/`. Build `ApplicationConfig` with
  `http_config.public_base_url()`, and handle the `Result`.
- `KomainuBuilder::build` has the new error `BuildError::IssuerMismatch`, from the check above,
  and `BuildError::MissingApplicationConfig`, returned only without the `http` feature when no
  application config was given. With the `http` feature, the default is
  `ApplicationConfig::new(http_config.public_base_url())`.
- Because an issuer is now always set, `private_key_jwt` and the jwt-bearer grant are enabled for
  users who had not set an issuer (when you build `ApplicationConfig` yourself). To turn them
  off, use `disabled_auth_methods` or `disabled_grant_types`.
- `ApplicationConfig::validate` returns `ApplicationConfigError::NoAuthMethod` only when no method
  is left. Disabling both `client_secret_basic` and `client_secret_post` (with public clients not
  allowed, so `none` is unavailable too) no longer triggers it while `private_key_jwt` remains. So
  `disabled_auth_methods = ["client_secret_basic", "client_secret_post"]` without public clients
  in `komainu-server`, which used to fail at startup, now starts.
- `ClientAuthentication` has a new variant `Assertion`, `TokenEndpointAuthMethod` has
  `PrivateKeyJwt`, `GrantType` has `JwtBearer` and `GrantOrigin` has `JwtBearer`. They are
  exhaustive, so a `match` without a wildcard arm no longer compiles.
- `PurgeCounts` has a new field `used_assertions`. Code that builds it with a struct literal must
  set the new field.
- `ServerCapabilities` has the new fields `token_endpoint_auth_signing_algs` and
  `revocation_endpoint_auth_signing_algs`, and its `grant_types` and auth method lists include
  `JwtBearer` and `PrivateKeyJwt` when `ApplicationConfig::issuer` is set. The struct is
  `#[non_exhaustive]`, so only code that compares the lists is affected.
- `AdminError` has new variants `InvalidJwks` and `UnknownClient`. The CLI exits with 2 for both.
  It is exhaustive, so a `match` without a wildcard arm no longer compiles.
- `TokenRequest` has a new field `assertion` for the jwt-bearer grant. Code that builds it with a
  struct literal must set the new field.
- `AuditKind` has new variants for the `issuer.*` events, `issuer.subject_mapped`,
  `issuer.subject_unmapped` and `assertion.rejected`. It is exhaustive, so a `match` without a
  wildcard arm no longer compiles.
- `UnitOfWork` has new methods `trusted_issuers`, `subject_mappings` and `used_assertions`, and
  `Dependencies` has new fields `jwks` and `subject_resolver`. The client registration and update
  types and the client records have a new `keys` field. A store adapter outside this repository
  must implement the new repositories and save the keys. The `komainu-testkit` conformance suite
  checks this.
- `Client::resolve_redirect_uri` now returns the requested URI (with its port) instead of the
  matched registered URI. For anything but loopback URIs the two are the same string.
- Registering or updating a client now fails in these cases. Existing clients are still
  loaded and used, but `komainu client update` fails for them until the URIs are fixed. Run
  `komainu client update <ID> --redirect-uri <new value>...` and give every URI again:
  - `redirect_uris` that differ only in the port of a loopback URI are duplicates, for example
    `http://127.0.0.1:3000/cb` and `http://127.0.0.1:4000/cb`. Keep one without a port.
  - A private-use scheme of a public client must contain a period (reverse domain name,
    RFC 8252 §7.1). `myapp:/cb` is refused; use `com.example.app:/cb`.
  - An `http` URI must be written out as `http://` with `localhost`, `127.0.0.1` or `[::1]`, and
    must not contain a backslash. Other spellings of the host that were accepted before
    (`http://127.1/cb`, `http://[0:0:0:0:0:0:0:1]/cb`, `http://local%68ost/cb`, `http:/localhost/cb`,
    `http://127.0.0.1/a\b`) are refused.
- Stored consent no longer skips the consent screen for public clients
  ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252) §8.6). Public clients see the screen on every
  authorization. Consent is still saved, and `skip_consent` still works for public clients.
- `komainu issuer create` no longer needs `--client` when `--software-statements allow` is given;
  with `deny` (the default) it is still required (exit 2).
- Breaking (new values): `ClientStatus::Deleted`, `RevocationReason::ClientDeleted`,
  `ClientEvent::Deleted`, `AdminError::ClientDeleted`, new values of `ApplicationConfigError`,
  and `AuthorizeOutcome::ErrorRedirectConfirmation`. An exhaustive `match` on these enums no
  longer compiles.
- Breaking (new fields): `ClientRecord`, `NewTrustedIssuer`, `TrustedIssuerUpdate`,
  `TrustedIssuerRecord`, `ConsentPrompt`, `LoginFormView`, `PurgeCounts`, `PurgeReport` and
  `ClientView` have new public fields; a struct literal must set them.
- Breaking (return value): `Client::disable` and `Client::enable` return `Result<(), DomainError>`
  (a deleted client cannot be disabled or enabled).
- Breaking (traits): `UnitOfWork`, `ClientRepository` and `PurgeRepository` have new methods; an
  implementation of the store outside this repository must add them (the conformance suite of
  `komainu-testkit` covers them). `Screens` has new methods with default implementations, so
  existing implementations still compile.
- A redirectable authorization error before sign-in is no longer redirected at once (RFC 9700
  §4.11.2): the user first confirms it on a screen, so a client now sees such an error only after
  that.
- `komainu client list` and `komainu client show` print the origin of the client and the status
  `deleted`.
- Breaking (CIMD): `ClientId::try_new` now also accepts the URL form of a Client ID Metadata
  Document (`https`, no userinfo or fragment, a path other than `/`, no dot segments, under 256
  bytes); a value that looks like a URL but breaks these rules is still refused.
- Breaking (CIMD): `ClientOrigin` has a new variant `MetadataDocument` (stored as
  `metadata_document`), `ClientRecord` has a new field `metadata_document`
  (`Option<MetadataDocumentState>`), and `RevocationReason` has a new variant
  `ClientMetadataInvalidated` (`client_metadata_invalidated`). Migration `0013` adds the columns
  `metadata_fetched_at` and `metadata_expires_at` and widens the `origin` and revocation-reason
  checks of PostgreSQL.
- Breaking (CIMD): `NonRedirectableError` has a new variant `InvalidClientMetadataDocument`,
  `AuthorizeError` has `ClientMetadataUnavailable`, and `TokenError`, `RevocationError` and
  `IntrospectionError` have `TemporarilyUnavailable`; an exhaustive `match` must handle them.
  `komainu_http::ErrorKind` has the new variants `InvalidClientMetadataDocument` and
  `ClientMetadataUnavailable`. A transient failure to fetch the document is `503` (and
  `503 temporarily_unavailable` at `/token`, `/revoke` and `/introspect`); a terminal failure is an
  error screen without a redirect, or `invalid_client`.
- Breaking (CIMD): `Dependencies` has a new field `client_metadata_documents`, and
  `ApplicationConfig` has a new field `client_metadata_document`. `ApplicationConfigError` (not
  `#[non_exhaustive]`) has the new variants `ClientMetadataScopeUndefined`,
  `ClientMetadataUnusedTtlTooShort` and `ClientMetadataHostPatternInvalid`.
- Breaking (CIMD, traits): `ClientRepository` has the new method
  `delete_unused_metadata_document`; a store outside this repository must implement it (the
  conformance suite of `komainu-testkit` covers it). `PurgeReport` has the new field
  `unused_metadata_document_clients_deleted`.
- Breaking (CIMD): `ConsentPrompt` and `LoginFormView` have the new field `client_id_host` (a struct
  literal must set it), `AuthorizationServerMetadata` has the new field
  `client_id_metadata_document_supported`, and `AuditKind` has the new variant
  `ClientMetadataInvalidated` (`client.metadata_invalidated`).
- Breaking: `ConsentPrompt` and `LoginFormView` have the new field `loopback_redirect` (a struct
  literal must set it).
- When `[client_metadata_document]` is disabled, or a `ClientMetadataDocumentResolver` has no
  fetcher (`KomainuBuilder` refuses an enabled policy without a fetcher), a CIMD client that is
  already stored is treated as an unknown client. Nothing is revoked or deleted, and access
  tokens already issued stay valid until they expire. Turning the feature on again restores the
  client.
- Breaking (new values): `ApplicationConfigError` has the new variant `DurationTooLong`, and
  `ApplicationConfig` has the new constant `MAX_DURATION` (100 years). `ApplicationConfig::validate`
  and the settings of the server (`*_secs` and `*_days`) now refuse a duration longer than 100
  years (`3153600000` seconds, `36500` days).
- Breaking: `AuthorizationCodeRepository` has the new method `exists_with_challenge`, so every
  implementation must add it (the in-memory store of `komainu-testkit`, the PostgreSQL adapter and
  the conformance suite are updated).
- Breaking (new fields): `NewClient`, `ClientUpdate`, `ClientRecord`, `RegisterClient`,
  `ClientView`, `LoginFormView` and `ConsentPrompt` have a new public field `frame_ancestors`; code
  that builds them with a struct literal must set it.
- Breaking (new values): `AuditKind` has the new variant `AuthorizationPkceChallengeReused`. The
  enum is exhaustive, so a `match` over it without a wildcard arm no longer compiles.
- A store adapter outside this repository must save and read `frame_ancestors` of a client. The
  conformance suite of `komainu-testkit` (`client_frame_ancestors_roundtrip`) checks it.
- Migrations `0014` (an index on `authorization_codes (client_id, code_challenge)`) and `0015` (the
  `frame_ancestors` column of `clients`; existing clients get an empty list) are applied
  automatically by `migrate`.
- An authorization request whose `code_challenge` was already used for an issued code of the same
  client is now rejected with `invalid_request`. Clients that send a constant `code_verifier`
  must make a new one for each request.

### Fixed

- An extremely large duration setting no longer makes cleanup, token issuing or start-up panic
  (#76).
- `ApplicationConfig::validate` rejects more than 10 or duplicate `access_token_audiences` in a
  used `RegistrationPolicy` or `ClientMetadataDocumentPolicy`, so the server exits with code 2
  instead of failing every registration or metadata document fetch (#109).
- A dynamic client that only uses the jwt-bearer grant is now marked used when it gets a token, so
  the cleanup of unused clients (`unused_client_ttl`) no longer deletes it (#115). A client that got
  its tokens only by jwt-bearer before this fix is marked used the next time it gets one; until
  then it can still be deleted once it is older than `unused_client_ttl`.

## [0.1.0-alpha.3] - 2026-11-24

### Added

- New crate `komainu-jose`: JWS Compact Serialization, JWK / JWK Set and JWT with RS256 and
  ES256, built on RustCrypto. Nothing else in the workspace depends on it yet.
- `cargo deny check advisories` in CI (`deny.toml`).

## [0.1.0-alpha.2] - 2026-11-24

### Added

- Token revocation endpoint (`POST /revoke`, [RFC 7009](https://www.rfc-editor.org/rfc/rfc7009)).
  Revoking either an access token or a refresh token revokes the whole grant.
- `TokenService::revoke` and the public types `RevocationRequest`, `RevocationError` and
  `TokenTypeHint`.
- Audit event `token_revocation.client_mismatch`.
- Metric `komainu_revocation_requests_total`.
- Migration `0002` (applied automatically by `migrate`) allows the revocation reason
  `client_request`.
- Store conformance case `grant_revoked_by_client_request_roundtrip` in
  `komainu_testkit::conformance`. A store must persist the new revocation reason
  `client_request` to pass the suite.

### Changed

- `AuditKind::TokenRevocationClientMismatch` and `RevocationReason::ClientRequest` were added.
  Both enums are exhaustive, so a `match` over them without a wildcard arm no longer compiles.

## [0.1.0-alpha.1] - 2026-11-23

First pre-release. komainu is an OAuth 2.0 authorization server
([RFC 6749](https://www.rfc-editor.org/rfc/rfc6749)) that runs as a standalone binary or embeds
in an axum application.

### Added

#### Authorization server

- Authorization endpoint (`GET`/`POST /authorize`, `response_type=code` only) with login,
  consent and logout screens.
- Token endpoint (`POST /token`) with the `authorization_code`, `client_credentials` and
  `refresh_token` grants.
- Client authentication with `client_secret_basic` and, per client, `client_secret_post`.
  Public clients are disabled by default (`clients.allow_public`).
- Refresh token rotation. Reusing a rotated refresh token revokes the whole token series, and
  reusing an authorization code revokes the tokens issued from it.
- Remembered consent and a per-client `skip_consent` option.
- Access token verification for resource servers (`TokenService::verify_access_token`).
- Tokens, codes, client secrets and session IDs are stored only as SHA-256 hashes, passwords
  with Argon2id, and none of them is written to the logs.

#### Standalone server (`komainu-server`)

- The `komainu` binary with `serve`, `migrate`, and `client` and `user` admin commands.
- TOML configuration (`--config` or `./komainu.toml`) with `KOMAINU_<SECTION>__<KEY>`
  environment variable overrides. See `config/komainu.example.toml`.
- `server.content_security_policy` to set the `Content-Security-Policy` of the HTML screens.
- Structured logs, audit events stored in the database, Prometheus metrics, `/healthz` and
  `/readyz` on a separate ops listener, periodic deletion of expired data, and graceful
  shutdown.
- PostgreSQL 16 or later as the database, with embedded migrations.

#### Library

- `komainu` facade crate: `Komainu::builder()` assembles a store, an optional
  `ResourceOwnerAuthenticator` and optional `ScreenRenderer` into the use case services and an
  axum `Router`. The `http`, `postgres` and `std` features (all on by default) select the
  re-exported crates.
- Replaceable login, consent, error and logged-out screens (`ScreenRenderer`, `DefaultScreens`).
  komainu keeps the status codes, headers, cookies and CSRF checks.
- `komainu-domain`, `komainu-application`, `komainu-adapter-postgres`, `komainu-adapter-std` and
  `komainu-http` as separate crates for the domain model, use cases and ports, and adapters.
- `komainu-testkit` with in-memory adapters, fixed clocks and a store conformance suite
  (`komainu_testkit::conformance`).
- `minimal` and `custom_screens` examples in the `komainu` crate.

[Unreleased]: https://github.com/ryoshrimp/komainu/compare/v0.1.0-alpha.6...HEAD
[0.1.0-alpha.6]: https://github.com/ryoshrimp/komainu/compare/v0.1.0-alpha.5...v0.1.0-alpha.6
[0.1.0-alpha.5]: https://github.com/ryoshrimp/komainu/compare/v0.1.0-alpha.4...v0.1.0-alpha.5
[0.1.0-alpha.4]: https://github.com/ryoshrimp/komainu/compare/v0.1.0-alpha.3...v0.1.0-alpha.4
[0.1.0-alpha.3]: https://github.com/ryoshrimp/komainu/compare/v0.1.0-alpha.2...v0.1.0-alpha.3
[0.1.0-alpha.2]: https://github.com/ryoshrimp/komainu/compare/v0.1.0-alpha.1...v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/ryoshrimp/komainu/releases/tag/v0.1.0-alpha.1
