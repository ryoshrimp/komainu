# JARM checklist

[JWT Secured Authorization Response Mode for OAuth 2.0 (JARM)](https://openid.net/specs/oauth-v2-jarm-final.html)
(Final) lets an authorization server return the authorization response as a signed JWT, so that the
client can check who sent it and that nobody changed it. This page lists the requirements that
concern an **authorization server** and says whether komainu meets them. komainu has only
`response_type=code`, so it handles `query.jwt` (and `jwt`, which means `query.jwt` for `code`). It
signs the response and does not encrypt it.

- Checked on: 2026-12-11, against the code at the commit that adds this file.
- Keep it current: a pull request that adds or changes a security feature updates the matching
  row in the same pull request.
- Design notes: [JARM design](../design/changes/jarm/README.md).
- See also: the [RFC 9207 checklist](rfc9207.md), the [RFC 8414 checklist](rfc8414.md), the
  [RFC 9101 checklist](rfc9101.md) and the [FAPI 2.0 Security Profile checklist](fapi2-security-profile.md).

`Status` is one of:

- `Met`: komainu does it. `Notes` points to the code, to a design document or to another checklist.
- `Met when configured`: komainu does it only when the operator sets the option named in `Notes`.
- `Not implemented`: komainu does not do it, and no issue tracks it. The requirement is optional (MAY or OPTIONAL).
- `Not applicable`: the requirement is for a client, a resource server or an operator, or for a
  feature komainu does not have.

| Section | Requirement | Status | Notes |
|---|---|---|---|
| §2.1 | The response JWT always contains `iss` (the issuer), `aud` (the `client_id`) and `exp` | Met | All three are always set: `iss` is the issuer of the server, `aud` is the `client_id` of the client, `exp` is the time of the response plus 300 seconds. Test: `the_code_response_is_a_signed_jwt` in [jarm.rs](../../crates/application/tests/jarm.rs) |
| §2.1 | RECOMMENDED: the lifetime of the JWT is short (at most 10 minutes) | Met | 5 minutes (`AUTHORIZATION_RESPONSE_TTL` in [response.rs](../../crates/application/src/authorization/response.rs)). Test: `the_code_response_is_a_signed_jwt` in [jarm.rs](../../crates/application/tests/jarm.rs) |
| §2.1 | MUST: the response parameters of RFC 6749 (and RFC 9207) are claims of the JWT, for an error response too | Met | `code` and `state`, or `error`, `error_description` and `state`, are claims. This covers a request error, a consent denial and an error that waits for the user to sign in. A `state` that is not well formed is left out, as in a plain response. Tests: `a_client_that_requires_jwt_gets_every_error_as_a_jwt`, `consent_and_denial_give_jwts`, `a_deferred_error_is_a_jwt_after_login` and `a_malformed_state_is_not_echoed_in_the_jwt` in [jarm.rs](../../crates/application/tests/jarm.rs) |
| §2.2 | The JWT is either signed, or signed and encrypted | Met | Signed only, with the key that `GET /jwks` publishes. The signing is done before anything is committed, so a failed signing stores no code, consent or state change. Tests: `a_failed_signing_commits_nothing_on_decide` and `a_failed_signing_keeps_the_deferred_error` in [jarm.rs](../../crates/application/tests/jarm.rs) |
| §2.2 | The algorithm of the signature is the one that the client asked for | Met | The `authorization_signed_response_alg` of the client (see §3 below). Test: `an_rs256_client_gets_an_rs256_response` in [jarm.rs](../../crates/application/tests/jarm.rs) |
| §2.2 | OPTIONAL: encrypt the signed JWT (a Nested JWT) | Not implemented | See the §5.4 row and `authorization_encrypted_response_alg` below |
| §2.3.1 | `query.jwt`: the JWT is the `response` parameter of the query of the redirect URI | Met | The query that komainu adds has `response` only: no `code`, `state` or `iss`. A query that the registered redirect URI already has is kept, because the plain and the signed response use the same `RedirectUri::with_query_params` (`success_redirect_keeps_existing_query_before_iss` in [authorization.rs](../../crates/application/tests/authorization.rs)). Tests: `a_response_without_state_has_no_state_and_no_iss_in_the_query` and `query_jwt_is_the_same_as_jwt` in [jarm.rs](../../crates/application/tests/jarm.rs), `the_decision_redirects_with_a_signed_response` in [jarm.rs](../../crates/http/tests/jarm.rs) |
| §2.3.2 | `fragment.jwt` | Not implemented | `response_mode=fragment.jwt` is `invalid_request`, "response_mode is not supported". Test: `unsupported_response_modes_are_invalid_request` in [jarm.rs](../../crates/application/tests/jarm.rs) |
| §2.3.3 | `form_post.jwt` | Not implemented | The same refusal as `fragment.jwt`. Test: `unsupported_response_modes_are_invalid_request` in [jarm.rs](../../crates/application/tests/jarm.rs) |
| §2.3.4 | `jwt` is `query.jwt` for a `response_type` that has only the `code` value | Met | `response_mode=jwt` and `response_mode=query.jwt` give the same response. Test: `query_jwt_is_the_same_as_jwt` in [jarm.rs](../../crates/application/tests/jarm.rs) |
| §3 | Client metadata `authorization_signed_response_alg` | Met | `ES256` or `RS256`, set per client with `komainu client create` and `client update --authorization-signed-response-alg`, in Dynamic Client Registration, in a Client ID Metadata Document and in the admin API (`RegisterClient`, `ClientView`). Registering or updating a client whose `response_modes` has `jwt` or `query.jwt` is refused when signing is off or the algorithm is not in `[signing].algorithms` (CLI exit code 2, DCR `invalid_client_metadata`, CIMD import fails), and `komainu serve` logs a warning for each stored client in that state. Tests: `jwt_response_mode_needs_an_enabled_authorization_response_algorithm` and `updating_a_client_to_jwt_is_refused_when_signing_is_off` in [admin.rs](../../crates/application/tests/admin.rs), `response_modes_and_authorization_signed_response_alg_are_registered_and_returned` in [registration.rs](../../crates/application/tests/registration.rs), `serve_warns_about_jwt_response_mode_clients_with_a_disabled_algorithm_and_starts` in [signing.rs](../../crates/server/tests/signing.rs) |
| §3 | The default of `authorization_signed_response_alg` is `RS256` | Met | `ES256` (the default of `komainu client create`; JARM's default `RS256` applies only when the metadata is omitted, and komainu always stores the value) or `RS256`. A client that comes by Dynamic Client Registration or a Client ID Metadata Document and omits it gets `RS256` (`ES256` for a client with `security_profile = "fapi2"`). With the default `[signing]` (`["ES256"]`), `RS256` is not enabled, so such a client that has `response_modes` with `jwt` must write `authorization_signed_response_alg: "ES256"`, or the registration is refused. A FAPI client may use `ES256` only. Tests: `response_modes_and_authorization_signed_response_alg_are_registered_and_returned` in [registration.rs](../../crates/application/tests/registration.rs), `response_modes_and_authorization_signed_response_alg_are_read_from_the_document` in [client_metadata.rs](../../crates/application/tests/client_metadata.rs), `cli_response_modes_and_authorization_signed_response_alg_are_created_updated_and_shown` in [cli.rs](../../crates/server/tests/cli.rs) |
| §3 | The algorithm `none` is not allowed | Met | Only `ES256` and `RS256` (`SigningAlgorithm`) are accepted, and the algorithm must be in `[signing].algorithms`. `none` is refused at registration. Test: `response_modes_and_authorization_signed_response_alg_are_registered_and_returned` in [registration.rs](../../crates/application/tests/registration.rs) |
| §3 | `authorization_encrypted_response_alg` and `authorization_encrypted_response_enc` | Not implemented | komainu does not encrypt the response, and does not read these members. They are not stored |
| §4 | `authorization_signing_alg_values_supported` in the server metadata | Met when configured | Published when signing is on (`[signing]`): the value of `[signing].algorithms`. Left out when signing is off. Tests: `metadata_lists_jarm_values_with_signing_keys` in [jwks.rs](../../crates/http/tests/jwks.rs), `without_signing_keys_it_is_404_and_the_metadata_has_no_jwks_uri` in [jwks.rs](../../crates/http/tests/jwks.rs) |
| §4 | `response_modes_supported` has the JWT values of the response modes | Met when configured | `["query","query.jwt","jwt"]` when signing is on, and `["query"]` when it is off. See §2 of the [RFC 8414 checklist](rfc8414.md). Tests: `metadata_lists_jarm_values_with_signing_keys` in [jwks.rs](../../crates/http/tests/jwks.rs), `serves_the_document_with_headers` in [metadata.rs](../../crates/http/tests/metadata.rs) |
| §4 | `authorization_encryption_alg_values_supported` and `authorization_encryption_enc_values_supported` | Not implemented | Not published, because there is no encryption |
| §2.4, §5.1 to §5.3 | The client's processing of the response, and the checks that it makes on the JWT (issuer, audience, expiry, signature, the `iss` and `state` claims) | Not applicable | These are for a client |
| §5.4 | MAY: encrypt the response to prevent leakage of the authorization code | Not implemented | The response is signed and not encrypted. A leaked code is not enough to get tokens, because PKCE is required (see the [RFC 7636 checklist](rfc7636.md)) |

## Notes

### FAPI 2.0 Message Signing

[FAPI 2.0 Message Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html) §5.4.1 says
that an authorization server provides signed authorization responses, requires their use and issues
them. komainu does this for a client with `response_modes = ["jwt"]`
(`komainu client create --response-mode jwt`): such a client that asks without `response_mode=jwt`
is refused with `invalid_request` ("response_mode is not allowed for this client"), and that error is
a JWT too. This is `Met when configured`. The NOTE in §5.4.1 is followed: with a signed response,
`iss` is a claim of the JWT only, and the query has `response` only (RFC 9207's `iss` query
parameter is not added). §5.3.3 (the `response_modes` client metadata, from the FAPI 2.0 Message
Signing specification) is read as the `response_modes` attribute of the client. A client with
`security_profile = "fapi2"` uses `ES256` only. There is no checklist for FAPI 2.0 Message Signing
yet, and the conformance suite is not run for its plans.

### Where komainu is stricter than the specification

- A `response_mode` that the client's `response_modes` does not list is refused, so the operator
  can require JARM for a client (JARM itself does not say how).
- Registering or updating a client that wants a signed response, with signing off or with an
  algorithm that is not enabled, is refused, instead of failing when the response is made.
- A `response_mode` of `fragment`, `form_post`, `fragment.jwt`, `form_post.jwt` or an unknown value
  is `invalid_request` instead of being ignored.
