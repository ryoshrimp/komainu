# OAuth Attestation-Based Client Authentication checklist

[draft-ietf-oauth-attestation-based-client-auth-12](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-attestation-based-client-auth-12)
(*OAuth 2.0 Attestation-Based Client Authentication*) lets a client instance (a wallet) authenticate with a
Client Attestation JWT, signed by its Client Attester (the wallet provider), and a proof of possession of
the key that the attestation holds. This page lists the requirements for an **authorization server**, and
the Wallet Attestation items of [HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)
§4.4.1 that concern an issuer, and says whether komainu meets them. The draft is still in progress, so
the checklist is for draft-12 only.

- Checked on: 2026-12-06, against the code at the commit that adds this file. The rows marked Gap and Partially met, and all links, were re-checked on 2026-12-07.
- Keep it current: a pull request that adds or changes a security feature updates the matching
  row in the same pull request.
- Design notes: [Wallet Attestation design](../design/changes/wallet-attestation/README.md).
- See also: the [RFC 9449 checklist](rfc9449.md) (DPoP, used by the combined mode), the
  [Token Status List checklist](status-list.md) (the `status` claim), the [RFC 9126 checklist](rfc9126.md)
  (PAR), the [OpenID4VCI checklist](oid4vci.md), the [RFC 7800 checklist](rfc7800.md) (`cnf`) and the
  [HAIP 1.0 checklist](haip.md).

`Status` is one of:

- `Met`: komainu does it. `Notes` points to the code or to a design document.
- `Met when configured`: komainu does it when the operator sets it up. `Notes` says how.
- `Partially met`: komainu does part of it. `Notes` says which part. For a SHOULD, it ends with `The rest is tracked by #n.`
- `Gap (#n)`: komainu does not do it. Issue #n tracks it.
- `Not implemented`: komainu does not do it. The requirement is optional (MAY), or it is outside this
  change (`Notes` says which).
- `Not applicable`: the requirement is for a client, a Client Attester or an ecosystem.

Out of this checklist: the CWT form of a Status List Token and the checks of a resource server. The other items of HAIP are in the [HAIP 1.0 checklist](haip.md), and the tracking issue is #39.

Wallet Attestation is off until `[wallet_attestation].clients` (or `KomainuBuilder::wallet_attestation`)
names at least one wallet and its trust anchors. A wallet is registered by the administrator with its
`client_id` and the method `attest_jwt_client_auth` or `attest_jwt_client_auth_dpop`.

| Section | Requirement | Status | Notes |
|---|---|---|---|
| §4 | MUST: the Client Attestation is a JWT with the `typ` `oauth-client-attestation+jwt` | Met | The `typ` is required, and any other is `invalid_client` ([auth.rs](../../crates/application/src/client_attestation/auth.rs)) |
| §4 | MUST: `alg` is an asymmetric algorithm, and `none` is refused | Met | Only the key's own algorithm, `ES256` or `RS256`, verifies. MAC algorithms and `none` fail verification |
| §4 | MUST: `sub` is the `client_id` | Met | A `sub` that is not the registered client's `client_id` is `invalid_client` |
| §4 | MUST: `exp` is present, and an expired attestation is refused | Met | A missing or past `exp` is `invalid_client`. `iat` is also required, and one more than 60 seconds ahead of the clock is refused; `nbf`, when present, is checked with the same 60 seconds |
| §4 | MUST: `cnf` holds the `jwk` of the Client Instance Key | Met | A missing, malformed or non-`ES256`/`RS256` key is `invalid_client`. A JWK with private members is refused by `VerifyingKey::from_jwk` |
| §4 | MUST: the signature is checked | Met | With the key of the `x5c` leaf (see §7.1) |
| §4 | Other claims MAY be present and are ignored | Met | Unknown claims are ignored. The `status` claim is read (see the Status List rows below) |
| §4 | The attestation is sent in the `OAuth-Client-Attestation` header | Met | `/token`, `/par`, `/revoke` and `/introspect` read it. The header is read as a compact JWS and nothing else |
| §5.1 | MUST: the PoP is a JWT with the `typ` `oauth-client-attestation-pop+jwt` | Met | Required |
| §5.1 | MUST: the PoP is signed with the key of the attestation's `cnf` | Met | The verification key is the `cnf.jwk` of the verified attestation |
| §5.1 | MUST: `aud` is the issuer identifier of the authorization server | Met | A string or an array that holds the issuer. The issuer is the one in the metadata |
| §5.1 | MUST: `jti` is unique | Met | See §10.7 and §12.1 below. A `jti` of 1 to 255 bytes is required |
| §5.1 | MUST: `iat` is present | Met | Required, and checked against the window (§7.2) |
| §5.1 | `challenge` MAY be present | Met | Checked when the server has a challenge secret (§6) |
| §5.1 | The PoP is sent in the `OAuth-Client-Attestation-PoP` header | Met | One header only (§7.1) |
| §5.2 | The combined mode: the DPoP proof of RFC 9449 replaces the PoP JWT, and its key is the key of `cnf` | Met when configured | For a client registered with `attest_jwt_client_auth_dpop`, at `/token` and `/par`, when `combined_mode` is `true` (the default). The proof is checked as RFC 9449 (nonce, `jti` replay) before it is compared. `/revoke` and `/introspect` do not read a `DPoP` header, so a `_dpop` client sends the PoP JWT there. Tests at `/par`: `par_takes_the_combined_mode` |
| §6 | Challenges are OPTIONAL | Met when configured | `challenge_secret` turns them on, and `challenge_required` makes them mandatory. A PoP without a challenge is accepted when they are optional |
| §6.1 | MUST: the server answers a request with a missing, wrong or expired challenge with `use_attestation_challenge` and a fresh challenge in `OAuth-Client-Attestation-Challenge` | Met when configured | HTTP 400 at `/token`, `/par`, `/revoke` and `/introspect` ([oauth_error.rs](../../crates/http/src/oauth_error.rs)). A challenge is an HMAC value that lives for `challenge_lifetime_secs` (10 to 3600) |
| §6.1 | In the combined mode, the DPoP nonce is used instead of a challenge | Met | The combined mode has no challenge. `use_dpop_nonce` comes from the existing DPoP code |
| §6.2 | The server MAY send a fresh challenge in any response | Not implemented | Only an error response and `POST /challenge` carry one. Not needed: [the design](../design/changes/wallet-attestation/README.md) lists it as out of scope |
| §6.3 | MUST: `challenge_endpoint` is in the metadata when there is a challenge endpoint | Met when configured | `https://issuer/challenge` when `challenge_secret` is set |
| §6.3 | MUST: the challenge endpoint is `POST`, and answers 200 with `attestation_challenge` in a JSON object | Met when configured | [challenge.rs](../../crates/http/src/challenge.rs) |
| §6.3 | MUST: the response has `Cache-Control: no-store` | Met when configured | `Cache-Control: no-store` (and `Pragma: no-cache`) |
| §6.3 | MUST: the response has `DPoP-Nonce` when the server uses DPoP nonces | Met when configured | The current DPoP nonce is added to the response of `POST /challenge` when `dpop.nonce_secret` is set (as it is to every response of `/token` and `/par`). `challenge_required` with `combined_mode` needs the nonce secret, or the server does not start (`BuildError::AttestationChallengeWithoutDpopNonce`) |
| §7 | MUST: the mode follows the request: a PoP header means the normal mode, and an attestation with a `DPoP` header and no PoP means the combined mode | Met | A request with neither is `invalid_client`. A combined request from a client registered with `attest_jwt_client_auth`, or when `combined_mode` is `false`, is `invalid_client` |
| §7 | In the normal mode a `DPoP` header is independent of the attestation | Met | At `/token` the DPoP proof binds the access token as RFC 9449 says. At `/par` it binds the authorization code: the key of the proof becomes the `dpop_jkt` of the pushed request |
| §7.1 | MUST: exactly one `OAuth-Client-Attestation` header | Met | A repeated header is `invalid_request` ([client_auth.rs](../../crates/http/src/client_auth.rs)) |
| §7.1 | MUST: the attestation has the required claims | Met | See §4 |
| §7.1 | MUST: `alg` is registered, not `none`, and supported | Met | `ES256` and `RS256` |
| §7.1 | MUST: the signature is made by a trusted Client Attester | Met when configured | The `x5c` chain of the header is validated against the trust anchors of that client (`[wallet_attestation.clients]`, a PEM file per `client_id`). An attestation of a client with no anchors, or with the anchors of another client, is `invalid_client`. CRL and OCSP are not checked |
| §7.1 | MUST: the `cnf` key is a public key | Met | See §4 |
| §7.1 | The attestation is fresh by local policy | Met when configured | `max_attestation_age_secs` (0 turns it off): an older `iat` is `use_fresh_attestation` (§7.4) |
| §7.1 | MUST: the `client_id` of the request, when it has one, is the `sub` | Met | See §7.5 |
| §7.2 | MUST: exactly one `OAuth-Client-Attestation-PoP` header | Met | A repeated header is `invalid_request` |
| §7.2 | MUST: the PoP has the required claims and a supported `alg` | Met | See §5.1 |
| §7.2 | MUST: the PoP is signed with the `cnf` key | Met | See §5.1 |
| §7.2 | MUST: the `challenge` is the one the server gave, when the server provides challenges | Met when configured | A wrong or expired challenge is `use_attestation_challenge` |
| §7.2 | MUST: `iat` is inside a window | Met | `pop_iat_window_secs` (default 60, 1 to 600), both directions. The window is checked before the `jti` is recorded |
| §7.2 | MUST: `aud` is the issuer | Met | See §5.1 |
| §7.2 | MUST: a PoP is not accepted twice | Met | The `jti` is kept in `used_assertions` (kind `extension_client_authentication`, [0021_extension_client_authentication.sql](../../crates/adapter-postgres/migrations/0021_extension_client_authentication.sql)) until the `iat` can no longer pass the window, so it holds across instances. A repeat is `invalid_client` |
| §7.3 | MUST: the combined mode has no PoP header and exactly one `DPoP` header | Met | A repeated or unreadable `DPoP` header is `invalid_dpop_proof` at `/token` and `/par` |
| §7.3 | MUST: the DPoP proof is valid as RFC 9449, with the nonce when the server requires it | Met | See the [RFC 9449 checklist](rfc9449.md) |
| §7.3 | MUST: the thumbprint of the proof's key is that of the `cnf` key | Met | Otherwise `invalid_client` |
| §7.4 | MUST: `use_attestation_challenge` when a challenge is needed, with a fresh one in `OAuth-Client-Attestation-Challenge` | Met when configured | See §6.1 |
| §7.4 | MUST: `use_fresh_attestation` when the attestation is too old | Met when configured | `max_attestation_age_secs` |
| §7.4 | `invalid_client_attestation` MAY be used | Not implemented | A failed attestation is `invalid_client`, and the reason goes to the log only |
| §7.4 | SHOULD: the HTTP status is 400 for these codes | Met | 400 for `use_attestation_challenge` and `use_fresh_attestation` (`/par` too). `invalid_client` is 401 |
| §7.4 | `temporarily_unavailable` (not in the draft) | Met | A Status List that cannot be fetched is `temporarily_unavailable` with 503 (see the Status List rows below) |
| §7.5 | MUST: a `client_id` parameter, when present, equals the `sub` | Met | A different one is `invalid_client`. A request without the parameter is fine |
| §7.6 | `client_attestation_pop_methods_supported` MAY be in the metadata | Met when configured | `advertise_pop_methods` (default `false`) adds `attestation_pop_jwt`, and `dpop_combined` when `combined_mode` is on. `none` is never listed. The member is off by default because it is a new member of the draft |
| §8 | SHOULD: `token_endpoint_auth_methods_supported` has `attest_jwt_client_auth` and `attest_jwt_client_auth_dpop` | Met | When Wallet Attestation is on. `_dpop` only when `combined_mode` is `true`. |
| §8 | SHOULD: `client_attestation_signing_alg_values_supported` | Met | `["ES256", "RS256"]` |
| §8 | MUST: `client_attestation_pop_signing_alg_values_supported` when the PoP JWT is supported | Met | `["ES256", "RS256"]` |
| §8 | MUST: `dpop_signing_alg_values_supported` when the combined mode is supported | Met when configured | The DPoP feature publishes it (the `[dpop]` section). The combined mode needs a client registered with `_dpop` and DPoP configured |
| §9 | The client registers `token_endpoint_auth_method` with the two values | Met | The administrator registers the wallet with `komainu client create --type confidential --auth-method attest_jwt_client_auth[_dpop] --client-id <id>`. A wallet that is not registered is not accepted |
| §10.3 | MUST: a refresh token is bound to the Client Instance Key, and a refresh needs a client authentication with the same key | Met | The thumbprint of the `cnf` key is stored with the token (`refresh_tokens.instance_jkt`). The token is sender-constrained, so it is not rotated. A refresh authenticated with another key is rejected ([refresh_token.rs](../../crates/domain/src/token/refresh_token.rs), [mod.rs](../../crates/application/src/token/mod.rs)). The refresh request authenticates with the attestation like any other |
| §10.4 | RECOMMENDED: bind other artifacts (the authorization code) to the key | Gap (#206) | Only the refresh token is bound. The code is bound by PKCE and, when a DPoP key is used, by `dpop_jkt` |
| §10.7 | MUST: check `iat` first, then the `jti` | Met | See §7.2 |
| §10.8 | SHOULD: a way to find the Client Attester's key (`x5c`, `kid` with `jku`, or the client's metadata) | Partially met | `x5c` with the per-client trust anchors. A `kid` with `jku`, or a key in the client metadata, is not supported. The rest is tracked by #205. |
| §12.1 | SHOULD: detect a replay | Met | `jti` storage, and the challenge when it is on. A challenge is not single use; the replay protection is the `jti` |
| §12.1 | SHOULD: a freshness check with `iat` or a challenge | Met | `iat` window, optional challenge, `max_attestation_age_secs` |
| §12.2 | SHOULD: digital signatures, not MAC | Met | Only `ES256` and `RS256` |
| HAIP §4.4.1 | MUST: the issuer requires an OAuth 2.0 client authentication at the PAR and token endpoints | Met when configured | A client registered with `attest_jwt_client_auth[_dpop]` authenticates at `/par` and `/token` (and `/revoke` and `/introspect`) with the attestation, with the same code. Whether the issuer *requires* it is the operator's choice: a wallet is registered with one of the two methods, and a public client without authentication can still be registered |
| HAIP §4.4.1 | SHOULD: the ecosystem requires OpenID4VCI Appendix E | Not applicable | A decision of the ecosystem. komainu accepts the format of that appendix, which is this draft |
| HAIP §4.4.1 | MUST: the certificate of the signing key, and its chain without the trust anchor, are in `x5c` | Met | `x5c` is required (1 to 10 certificates). The chain is validated against the client's anchors |
| HAIP §4.4.1 | MUST NOT: reuse an attestation across issuers, and put a unique identifier of one wallet instance in it | Not applicable | For the Client Attester. komainu does not look at other claims, so it neither checks nor depends on it |
| HAIP §4.4.1 | The `sub` is a value shared by all instances of a wallet type | Not applicable | For the Client Attester. The `sub` is the registered `client_id`, so each wallet product is one client |
| HAIP §4.4.1 | MUST: the `client_id` of the PAR request is the `sub` of the attestation | Met | See §7.5 |
| HAIP §4.4.1 | MUST: the wallet authenticates with the attestation at the endpoints that support client authentication | Not applicable | For the wallet |
| HAIP §4.5.1 | Key Attestation | Met | Not part of Wallet Attestation. HAIP's `x5c` rules bind the wallet; komainu drops a trailing trust anchor certificate in `x5c` and accepts the chain. The Credential Endpoint of `komainu-vci` verifies it: see the Appendix D rows of the [OpenID4VCI checklist](oid4vci.md) |
| Status List | The attestation's `status` claim (`status_list` with `idx` and `uri`) | Met when configured | With `status_check` (default `true` in the server; off in the library until `WalletAttestationConfig::status_checking` is called), the Status List Token is fetched over HTTPS ([adapter-reqwest](../../crates/adapter-reqwest/src/status_list.rs): SSRF-safe, 5 seconds, 1 MiB), verified (`statuslist+jwt`, `sub` is the `uri`, `x5c` chain to the same client's anchors, `exp`, `ttl`) and cached for at most `status_max_cache_secs` (default 300). A status that is not `VALID` is `invalid_client`. A malformed `status` claim is `invalid_client`. Also when status checking is off (`status_check = false`, or `status_checking` not called in the library), an attestation that has a `status` claim fails with `temporarily_unavailable` (503) |
| Status List | An attestation with `status` and no way to check it | Met | Fail closed: `temporarily_unavailable` (503), also when the list cannot be fetched or verified. An attestation without `status` is not checked |
| Status List | CWT form of the Status List Token | Not implemented | Only the JWT form. Outside this change |

## Known limits

- One trust-anchor file per `client_id`, in the configuration file. There is no CLI or database for
  anchors, and no CRL or OCSP check of the chain.
- Only the token endpoint and the PAR endpoint read a `DPoP` header for the combined mode.
- The Client Attester's own metadata and `kid` with `jku` are not read.
- A wallet has to be registered. komainu does not accept an unknown wallet, and a client ID metadata
  document is not fetched for the `client_id` of a wallet that the administrator registered.
