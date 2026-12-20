# FAPI 2.0 Message Signing checklist

The [FAPI 2.0 Message Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html) (*FAPI
2.0 Message Signing*) specification adds signed messages to the FAPI 2.0 Security Profile: signed
authorization requests (JAR), signed authorization responses (JARM) and signed introspection
responses (RFC 9701). This page lists the requirements that concern an **authorization server** (§5,
§5.3.1, §5.3.3, §5.4.1, §5.5.1, §5.6.1, §6 and §7) and says whether komainu meets them. It also lists
§5.5.2, which concerns a resource server, for `komainu-resource-server`. The other requirements of a
client and of a resource server are not covered. A requirement of the
specification that says "shall" is written `MUST` here, as in the FAPI 2.0 Security Profile
checklist.

- Checked on: 2026-12-19, against the code at the commit that adds this file. The §5.5.2 rows were added on 2026-12-20.
- Keep it current: a pull request that adds or changes a security feature updates the matching
  row in the same pull request.
- Design notes: [JAR design](../design/core/jar.md#振る舞いの決定), [JARM design](../design/core/jarm.md#振る舞いの決定), [JWT-form introspection responses of the authorization server](../design/tokens/README.md#45-jwt-形式の-introspection-応答), [their verification by a resource server](../design/resource-server/README.md#46-introspection-での検証introspectionverifier) and [FAPI 2.0 conformance tests design](../design/conformance/fapi2.md#振る舞いの決定).
- See also: the [FAPI 2.0 Security Profile checklist](fapi2-security-profile.md), the
  [RFC 9101 checklist](rfc9101.md), the [JARM checklist](jarm.md), the
  [RFC 9701 checklist](rfc9701.md) and the [RFC 9421 checklist](rfc9421.md).

`Status` is one of:

- `Met`: komainu does it. `Notes` points to the code, to a design document or to another checklist.
- `Met when configured`: komainu does it only when the operator sets the option named in `Notes`.
- `Partially met`: komainu does part of it. `Notes` says which part, and ends with `The rest is tracked by #n.`
- `Not applicable`: the requirement is for a client, a resource server (other than what `komainu-resource-server` meets), an operator or the ecosystem, or for a
  feature komainu does not have.

The specification does not number the bullets of §5.3.1 and §5.5.2. The suffix of `§5.3.1-1` to
`§5.3.1-5` and of `§5.5.2-1` and `§5.5.2-2` is the position of the bullet in the list.

| Section | Requirement | Status | Notes |
|---|---|---|---|
| §5 | MUST: follow all the provisions of the FAPI 2.0 Security Profile | Partially met | See §5.4.1-1.1 (follow RFC 8725) of the [FAPI 2.0 Security Profile checklist](fapi2-security-profile.md). This row has the weakest `Status` in that table; see the table for the other provisions. The rest is tracked by #137. |
| §5.3.1-1 | MUST: support, require the use of, and verify signed Request Objects at the PAR endpoint | Met when configured | See §6.2 (validate the signature) and §10.5 (require signed Request Objects) of the [RFC 9101 checklist](rfc9101.md). Set `oauth.require_signed_request_object = true` for every client, or `require_signed_request_object` for one client (CLI `--require-signed-request-object`). `security_profile = "fapi2"` does not turn it on by itself. A FAPI client signs with `ES256` only. Tests: `a_signed_request_object_alone_is_pushed_and_used_by_authorize`, `a_signed_request_object_can_be_required`, `client_attribute_requires_a_signed_request_object`, `server_setting_requires_a_signed_request_object`, `fapi2_clients_take_es256_only_and_no_key_is_fetched` in [pushed_authorization.rs](../../crates/application/tests/pushed_authorization.rs); `a_signed_request_object_can_be_required_for_a_client` in [par.rs](../../crates/http/tests/par.rs); `rows_6_and_7_keys_and_signature` in [request_object.rs](../../crates/application/src/authorization/request_object.rs). |
| §5.3.1-2 | MUST: require `aud` to be the issuer, or an array that contains the issuer | Met | See §4 (`iss` and `aud`) of the [RFC 9101 checklist](rfc9101.md). Tests: `row_9_aud` in [request_object.rs](../../crates/application/src/authorization/request_object.rs); `typ_and_audience_forms_are_accepted` in [pushed_authorization.rs](../../crates/application/tests/pushed_authorization.rs). |
| §5.3.1-3 | MUST: require `nbf`, and refuse one that is more than 60 minutes in the past | Met | A missing `nbf` is refused. An old one gets `request object nbf is too old`. Exactly 60 minutes is accepted. Tests: `row_12_nbf_is_required`, `row_13_nbf_age_boundary` in [request_object.rs](../../crates/application/src/authorization/request_object.rs); `the_time_boundaries_are_inclusive` in [pushed_authorization.rs](../../crates/application/tests/pushed_authorization.rs). |
| §5.3.1-4 | MUST: require `exp`, and refuse one that is more than 60 minutes after `nbf` | Met | A long lifetime gets `request object lifetime is too long`. Exactly 60 minutes is accepted. Tests: `row_10_exp_with_leeway`, `row_14_lifetime_boundary` in [request_object.rs](../../crates/application/src/authorization/request_object.rs); `the_time_boundaries_are_inclusive` in [pushed_authorization.rs](../../crates/application/tests/pushed_authorization.rs). |
| §5.3.1-5 | MUST: accept a Request Object whose `typ` is `oauth-authz-req+jwt` | Met | See §10.8 (the `typ` header) of the [RFC 9101 checklist](rfc9101.md). A missing `typ` is accepted too, and another value is refused. Tests: `row_4_typ`, `typ_may_be_absent_or_written_either_way` in [request_object.rs](../../crates/application/src/authorization/request_object.rs); `typ_and_audience_forms_are_accepted` in [pushed_authorization.rs](../../crates/application/tests/pushed_authorization.rs). |
| §5.3.3 | OPTIONAL: the client metadata `response_modes`. When it is left out, the client may use any `response_mode` that the server supports | Met | The CLI, Dynamic Client Registration and Client ID Metadata Documents all take it. A client without it may use `query`, `query.jwt` and `jwt`. Tests: `cli_response_modes_and_authorization_signed_response_alg_are_created_updated_and_shown` in [cli.rs](../../crates/server/tests/cli.rs); `response_modes_and_authorization_signed_response_alg_are_registered_and_returned` in [registration.rs](../../crates/application/tests/registration.rs); `response_modes_and_authorization_signed_response_alg_are_read_from_the_document` in [client_metadata.rs](../../crates/application/tests/client_metadata.rs); `query_jwt_is_the_same_as_jwt`, `the_code_response_is_a_signed_jwt`, `query_and_a_missing_response_mode_keep_the_plain_response` in [jarm.rs](../../crates/application/tests/jarm.rs). |
| §5.4.1 | MUST: support, require the use of, and issue signed authorization responses (JARM) | Met when configured | See §2.1 (`iss`, `aud` and `exp`), §2.2 (the JWT is signed) and §2.3.4 (`jwt` is `query.jwt`) of the [JARM checklist](jarm.md). Set `response_modes = ["jwt"]` for the client (CLI `--response-mode jwt`), and turn on `[signing]`. A client that requires it and asks without `response_mode` gets `invalid_request` (`response_mode is not allowed for this client`), and that error is a JWT too. komainu signs the response for a FAPI client with `ES256` only (`authorization_signed_response_alg`). Tests: `the_code_response_is_a_signed_jwt`, `a_client_that_requires_jwt_gets_every_error_as_a_jwt`, `consent_and_denial_give_jwts` in [jarm.rs](../../crates/application/tests/jarm.rs); `the_decision_redirects_with_a_signed_response` in [jarm.rs](../../crates/http/tests/jarm.rs). |
| §5.4.1 NOTE | SHOULD: put the RFC 9207 `iss` only in the JWT | Met | See §2.3.1 (`query.jwt`) of the [JARM checklist](jarm.md). The query has `response` and nothing else. Test: `a_response_without_state_has_no_state_and_no_iss_in_the_query` in [jarm.rs](../../crates/application/tests/jarm.rs). |
| §5.5.1 | MUST: sign an introspection response in JWT format as RFC 9701 says | Met | See §5 (the response is signed) of the [RFC 9701 checklist](rfc9701.md). If komainu cannot sign, the answer is `500`, and an unsigned JWT is never returned. The requirement is to sign a JWT answer, so the row is `Met` whatever the settings are. The algorithm is a requirement of FAPI 2.0 Security Profile §5.4.1-1.2, and the §5 row above covers it. `introspection_signed_response_alg` is `ES256` (the default of `komainu client create`) or `RS256`, and FAPI 2.0 allows only `ES256` of the two. komainu does not support the other algorithms that FAPI 2.0 allows, `PS256` and `EdDSA`. Tests: `jwt_response_for_an_active_token`, `jwt_response_uses_the_clients_algorithm`, `jwt_response_without_signing_is_a_server_error` in [introspection.rs](../../crates/application/tests/introspection.rs); `jwt_accept_header_gets_a_jwt`, `jwt_without_signing_is_a_500` in [introspect.rs](../../crates/http/tests/introspect.rs). |
| §5.5.2-1 | MUST: ask for a signed introspection response (the resource server is a client of the introspection endpoint; the specification's heading is "Requirements for clients") | Met when configured | `komainu-resource-server` only. Set `signed_response` on the `IntrospectionVerifier` builder (feature `introspection-jwt`). The verifier then sends `Accept: application/token-introspection+jwt` and nothing else, and refuses a JSON answer; it does not fall back to JSON. Without `signed_response` it asks for JSON. See §4 of the [RFC 9701 checklist](rfc9701.md). Tests: `f1_without_signed_response_the_request_asks_for_json`, `f2_signed_response_asks_only_for_the_jwt_and_changes_nothing_else`, `row1_what_is_not_a_signed_jwt` in [introspection_jwt.rs](../../crates/resource-server/tests/introspection_jwt.rs). |
| §5.5.2-2 | MUST: verify the signed introspection response | Met when configured | `komainu-resource-server` only, with `signed_response`. It checks the signature, `typ`, `iss`, `aud` (the `client_id` of the resource server) and `iat`, and then reads `token_introspection`; a response that fails is an error (`500`), not a verdict on the token. For FAPI 2.0 allow `Algorithm::Es256` only, because FAPI 2.0 does not allow `RS256`. The signature shows that the authorization server issued the response and that nobody changed it; it does not name the token, so TLS is still needed. A JWE (encrypted) response is not decrypted and is refused. Tests: `row2_typ`, `row6_the_signature_must_be_valid`, `row8_iss`, `row9_aud`, `row10_iat_range_includes_both_ends`, `n2_other_algorithms_are_refused_before_a_key_is_used`, `f5_an_unknown_kid_fetches_the_jwks_once_and_then_verifies` in [introspection_jwt.rs](../../crates/resource-server/tests/introspection_jwt.rs); `signed_answer_for_a_dpop_token_checks_the_key_and_revocation` in [bearer_introspection.rs](../../crates/http/tests/bearer_introspection.rs); `a_signed_introspection_verifier_checks_the_certificate` in [bearer_mtls.rs](../../crates/http/tests/bearer_mtls.rs). |
| §5.6.1 | (no keyword) no requirement is added. The signature of an ID token is required by Security Profile §5.4.1 | Not applicable | komainu has no OpenID Connect and issues no ID token. |
| §6.1 | SHOULD NOT: encrypt the authorization response | Met | See §5.4 (encrypt the response) of the [JARM checklist](jarm.md). The JARM response is signed and not encrypted. |
| §6.2 | MUST: make sure that a resource server that calls introspection is not confused with a regular client, and that it may see the information of the token | Met | See §3 (authorizes the caller) and §5 (a token not meant for the caller is `active: false`) of the [RFC 9701 checklist](rfc9701.md). The caller needs `introspection_allowed`, and the token's audience must match its `introspection_resources`. Tests: `only_a_token_for_the_callers_resources_is_active`, `jwt_response_for_a_client_not_allowed_to_introspect_is_invalid_client` in [introspection.rs](../../crates/application/tests/introspection.rs); `caller_without_permission_gets_401` in [introspect.rs](../../crates/http/tests/introspect.rs). |
| §7 | MUST: protect signed messages that are stored for non-repudiation, with access control or in another way | Not applicable | This is for an operator who stores them. komainu stores no signed message (a Request Object, a JARM JWT or an introspection JWT). `/par` keeps only the parameters it has verified, and the audit event records only that the request was signed (`request_object: signed`). An operator who wants the signatures as evidence records them in front of komainu. |
| — | Client and resource server requirements not listed above | Not applicable | §5.3.2, §5.4.2 and §5.6.2. The sections that have no requirement (§5.1, §5.2, §6.3 to §6.6 and §8) are left out. |

## Notes

### Requiring signed messages

The profile `security_profile = "fapi2"` does not make signed requests or signed responses
mandatory. They belong to FAPI 2.0 Message Signing, which is a different profile from the
FAPI 2.0 Security Profile, and a client that sends plain requests and takes plain responses is still
a valid FAPI 2.0 Security Profile client. To require both for a client, register it with:

```sh
komainu client create --security-profile fapi2 --require-signed-request-object --response-mode jwt ...
```

`--require-signed-request-object` makes `/par` refuse a request that has no signed Request Object,
and `/authorize` refuse a request that carries its parameters in the clear (§5.3.1-1).
`--response-mode jwt` makes the client take only signed authorization responses (§5.4.1). To
require signed Request Objects for every client, set `oauth.require_signed_request_object = true`.

### Conformance suite

The [conformance guide](../conformance/fapi2.md) describes how to run the OpenID Foundation plan
`fapi2-message-signing-final-test-plan` against komainu. It runs JAR and JARM in one plan
(`fapi_request_method=signed_non_repudiation`, `fapi_response_mode=jarm`) with clients that need
signed Request Objects and take only signed responses.

- §5.3.1 is checked by these modules, each named `fapi2-security-profile-final-<name>`:
  `ensure-unsigned-request-at-par-endpoint-fails`, `ensure-request-object-with-bad-aud-fails`,
  `ensure-request-object-with-multiple-aud-succeeds`, `ensure-request-object-without-nbf-fails`,
  `ensure-request-object-with-nbf-over-60-fails`, `ensure-request-object-without-exp-fails`,
  `ensure-request-object-with-exp-over-60-fails`, `ensure-request-object-signature-algorithm-is-not-none`,
  `ensure-request-object-with-invalid-signature-fails` and `ensure-matching-key-in-authorization-request`.
- §5.4.1 has no module of its own. It is checked inside the modules that receive an authorization
  response, such as `happy-flow` and `user-rejects-authentication`.
- Signed introspection responses (§5.5.1) are not checked by this plan. The resource server of this plan asks for signed responses and verifies them (§5.5.2), and a bad one would make the resource answer `500`, but the suite does not check the format of the introspection responses.
- The module `ensure-signed-request-object-with-RS256-fails` is skipped, because komainu's FAPI
  clients use ES256 only; the tests named in §5.3.1-1 cover the refusal.

The HTTP Message Signatures (RFC 9421) are not part of this specification; see the
[RFC 9421 checklist](rfc9421.md).
