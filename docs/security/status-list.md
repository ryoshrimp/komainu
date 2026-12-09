# Token Status List checklist

[Token Status List](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-status-list-21)
(draft-ietf-oauth-status-list-21, *Token Status List*) defines a compressed bit array that holds the
status (valid, revoked, suspended, ...) of many tokens, the Status List Token that carries it as a JWT
or a CWT, the `status` claim of a Referenced Token that points to an entry, and the HTTP exchange
and the Aggregation that distribute it. This page lists the requirements of §4 to §7, §9 and §11 to
§13, and says whether komainu meets them. It also lists the sentences of §8 (Verification and
Processing). It covers draft-21 only. The draft is still in progress and may change; the page is to
be checked again when it does. §10 (X.509 extended key usage) and §14 onward (IANA and the rest)
are out of scope.

komainu covers the **Status Issuer** and the **Status Provider** as a library: `komainu-status-list`
makes the Status List, signs the Status List Token (JWT and CWT), allocates the entries, changes
statuses, keeps them in memory or in Postgres. `komainu-vc-http` serves the tokens and the
Aggregation with an axum `Router` (`status_list_router`). `komainu-vci` (feature `status-list`) writes `status.status_list` into every
`dc+sd-jwt` Credential it issues, and a Status List reference into the MSO of every `mso_mdoc`
Credential. `komainu-server` does all of this when the configuration has
`[credential_issuer.status_list]`: it serves the lists at `/status-lists/{id}` and changes a status
with `komainu credential-status set` (see [Issuing Credentials](../credential-issuance.md#11-other-optional-features)).
There is no HTTP API to change a status: a program that embeds the library calls
`StatusListManager::set_status`. komainu has no Verifier (Relying Party) side: it does not fetch or
validate Status List Tokens.

- Checked on: 2026-12-05, against the code at the commit that adds this file.
- Keep it current: a pull request that adds or changes a security feature updates the matching
  row in the same pull request.
- Design notes: [Token Status List design](../design/credential-formats/status-list.md#振る舞いの決定).
- See also: the [SD-JWT VC checklist](sd-jwt-vc.md), whose §2.2.2.3 row is about the `status` claim.

`Status` is one of:

- `Met`: komainu does it. `Notes` points to the code and the tests.
- `Met when configured`: komainu does it when the operator sets it up. `Notes` says how.
- `Partially met`: komainu does part of it. `Notes` says which part.
- `Not implemented`: komainu does not do it, on purpose. `Notes` says why and what to do instead.
- `Not applicable`: the requirement is for a Verifier or another client, for the application that
  calls a library crate, or for a format komainu does not issue. `Notes` says what the crates do
  about it.

One row is one sentence of the draft that has a BCP 14 keyword (MUST, MUST NOT, REQUIRED, SHALL,
SHALL NOT, SHOULD, SHOULD NOT, RECOMMENDED, NOT RECOMMENDED, MAY, OPTIONAL). A sentence with two
keywords is one row. A field list item such as `bits: REQUIRED` is one row. The rows of §8 are
Verifier requirements, except §8.1, §8.2 and the Status Provider sentences of §8.4, which komainu's
router answers. Test names are in `crates/status-list/tests/` (`encoding.rs`, `token.rs`,
`manager.rs`, `memory.rs`; the router is tested in
`crates/vc-http/tests/status_list_router.rs`; the Postgres store is tested in
`crates/vc-postgres/tests/status_list.rs`) and, where marked `(vc-http)`, in
`crates/vc-http/tests/status_list.rs` and `crates/vc-http/tests/mdoc.rs`.

| Section | Requirement | Status | Notes |
|---|---|---|---|
| §4.1 | MUST: The Status Issuer MUST define a number of bits (bits) of either 1,2,4 or 8, that represents the number of bits used to describe the status of each Referenced Token within this Status List. | Met | `Bits` has only `One`, `Two`, `Four` and `Eight` ([encoding.rs](../../crates/status-list/src/encoding.rs)); the token writes `bits` from the list. Tests: `appendix_c_vectors_decode`, `bits_helpers`, `set_and_get_for_every_bits` |
| §4.1 | RECOMMENDED: Implementations are RECOMMENDED to use the highest compression level available. | Met | `StatusList::compress` uses `miniz_oxide` at level 10, the highest. Test: `appendix_c_vectors_round_trip` |
| §4.2 | REQUIRED: [Status List (JSON)] bits: REQUIRED. | Met | `build_jwt` always writes `status_list.bits`. Tests: `jwt_verifies_for_es256_and_rs256` |
| §4.2 | REQUIRED: [Status List (JSON)] lst: REQUIRED. | Met | `build_jwt` always writes `status_list.lst`. Test: `jwt_verifies_for_es256_and_rs256` |
| §4.2 | MUST: The value MUST be the base64url-encoded compressed byte array as specified in Section 4.1. | Met | `StatusList::to_lst` is base64url (no padding) of the ZLIB-compressed array. Tests: `appendix_c_vectors_round_trip`, `jwt_verifies_for_es256_and_rs256` |
| §4.2 | OPTIONAL: [Status List (JSON)] aggregation_uri: OPTIONAL. | Met | `TokenClaims::aggregation_uri` is optional; the manager sets it to `{base}/status-lists`. Test: `jwt_without_aggregation_uri_and_headers` |
| §4.3 | REQUIRED: [Status List (CBOR)] bits: REQUIRED. | Met | `build_cwt` always writes `bits` in the status list map. Test: `cwt_verifies_and_has_claims` |
| §4.3 | REQUIRED: [Status List (CBOR)] lst: REQUIRED. | Met | `build_cwt` always writes `lst`. Test: `cwt_verifies_and_has_claims` |
| §4.3 | MUST: The value MUST be the compressed byte array as specified in Section 4.1. | Met | In the CWT, `lst` is a CBOR byte string holding the compressed array (no base64url). Test: `cwt_verifies_and_has_claims` |
| §4.3 | OPTIONAL: [Status List (CBOR)] aggregation_uri: OPTIONAL. | Met | Optional in `build_cwt`; the manager sets it. Test: `cwt_without_kid_and_aggregation_uri` |
| §5.1 | MUST: The Status List Token MUST be encoded as a "JSON Web Token (JWT)" according to [RFC7519]. | Met | `build_jwt` makes a compact JWS with `komainu-jose`, which `jws::verify` accepts. Test: `jwt_verifies_for_es256_and_rs256` |
| §5.1 | REQUIRED: [JWT Status List Token] typ: REQUIRED. | Met | `build_jwt` always writes `typ`. Test: `jwt_verifies_for_es256_and_rs256` |
| §5.1 | MUST: [JWT Status List Token] The JWT type MUST be statuslist+jwt. | Met | The `typ` is the constant `statuslist+jwt`, with no argument to change it. Tests: `jwt_verifies_for_es256_and_rs256`, `media_types` |
| §5.1 | REQUIRED: [JWT Status List Token] sub: REQUIRED. | Met | `sub` is always written. Test: `jwt_verifies_for_es256_and_rs256` |
| §5.1 | MUST: The sub (subject) claim MUST specify the URI of the Status List Token. | Met | `TokenClaims::uri` is the URI of the list (`{base}/status-lists/{list_id}`) and becomes `sub`. Tests: `jwt_verifies_for_es256_and_rs256`, `token_reflects_status_and_claims` |
| §5.1 | MUST: The value MUST be equal to that of the uri claim contained in the status_list claim of the Referenced Token. | Met | The manager builds the Status List Token with the same `uri` that `StatusReference::to_json` puts in `status.status_list.uri`. Tests: `token_reflects_status_and_claims` (checks `sub` equals the `uri` of the allocated reference); `issues_a_status_reference_and_records_the_context` (vc-http) |
| §5.1 | REQUIRED: [JWT Status List Token] iat: REQUIRED. | Met | `iat` is always written. Test: `jwt_verifies_for_es256_and_rs256` |
| §5.1 | MUST: The iat (issued at) claim MUST specify the time at which the Status List Token was issued. | Met | `iat` is `TokenClaims::issued_at`, the manager's clock at generation time. Test: `token_reflects_status_and_claims` |
| §5.1 | RECOMMENDED: [JWT Status List Token] exp: RECOMMENDED. | Met | `exp` is always written (the manager uses `validity`, 24 hours by default). Test: `token_reflects_status_and_claims` |
| §5.1 | MUST: The exp (expiration time) claim, if present, MUST specify the time at which the Status List Token is considered expired by the Status Issuer. | Met | `exp` is `TokenClaims::expires_at`; `build_jwt` rejects an `exp` that is not after `iat` with `InvalidClaims`. Test: `invalid_claims_fail_before_signing` |
| §5.1 | RECOMMENDED: [JWT Status List Token] ttl: RECOMMENDED. | Met | `ttl` is always written (the manager's `ttl`, 5 minutes by default). Test: `token_reflects_status_and_claims` |
| §5.1 | MUST and SHOULD: The ttl (time to live) claim, if present, MUST specify the maximum amount of time, in seconds, that the Status List Token can be cached by a consumer before a fresh copy SHOULD be retrieved. | Met | `ttl` is the seconds the token may be cached; the router's `Cache-Control: max-age` counts down to it. Tests: `token_reflects_status_and_claims`, `max_age_counts_down` |
| §5.1 | MUST: The value of the claim MUST be a positive number encoded in JSON as a number. | Met | `build_jwt` writes `ttl` as a JSON number and rejects zero with `InvalidClaims`. Test: `invalid_claims_fail_before_signing` |
| §5.1 | REQUIRED: [JWT Status List Token] status_list: REQUIRED. | Met | `status_list` is always written. Test: `jwt_verifies_for_es256_and_rs256` |
| §5.1 | MUST: The status_list (status list) claim MUST specify the Status List conforming to the structure defined in Section 4.2. | Met | The object is `{bits, lst, aggregation_uri?}` as in §4.2. Test: `jwt_verifies_for_es256_and_rs256` |
| §5.1 | MAY: [JWT Status List Token] The JWT MAY contain other claims. | Not applicable | Optional. `build_jwt` writes no other claims, and the caller cannot add any |
| §5.1 | MUST: The JWT MUST be secured using a cryptographic signature or MAC algorithm. | Met | `StatusListSigner` signs with a private key (`KeySigner`: ES256 or RS256) or an external signer; there is no MAC and no `none`. Test: `jwt_verifies_for_es256_and_rs256` |
| §5.1 | MUST: Relying Parties MUST reject JWTs with an invalid signature. | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §5.1 | MUST: Relying Parties MUST reject JWTs that are not valid in all other respects per "JSON Web Token (JWT)" [RFC7519]. | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §5.2 | MUST: The Status List Token MUST be encoded as a "CBOR Web Token (CWT)" according to [RFC8392]. | Met | `build_cwt` makes a CWT claims map (keys 2, 6, 4, 65534, 65533) in a COSE_Sign1 from `komainu-cose`. Test: `cwt_verifies_and_has_claims` |
| §5.2 | MUST NOT: The Status List Token MUST NOT be tagged with the CWT tag defined in Section 6 of [RFC8392]. | Met | `build_cwt` does not wrap the message in tag 61. Test: `cwt_verifies_and_has_claims` |
| §5.2 | MUST: The COSE message MUST either be the tagged COSE_Sign1_Tagged (18) or COSE_Mac0_Tagged (17) as defined in Section 2 of [RFC9052]. | Met | The output is tagged COSE_Sign1 (tag 18); COSE_Mac0 is not made. Test: `cwt_verifies_and_has_claims` |
| §5.2 | REQUIRED: [CWT Status List Token] 16 (type): REQUIRED. | Met | `build_cwt` writes `application/statuslist+cwt` at label 16 (`komainu_cose::label::TYP`), not content type (3). Test: `cwt_verifies_and_has_claims` |
| §5.2 | MUST: The type of the CWT MUST be application/statuslist+cwt or the registered CoAP Content-Format ID (see Section 14.8) as defined in [RFC9596]. | Met | The value is the text `application/statuslist+cwt` (`media_types` checks the constants). The CoAP Content-Format ID is not used. Tests: `cwt_verifies_and_has_claims`, `media_types` |
| §5.2 | REQUIRED: [CWT Status List Token] 2 (subject): REQUIRED. | Met | Claim `2` is always written. Test: `cwt_verifies_and_has_claims` |
| §5.2 | MUST: The subject claim MUST specify the URI of the Status List Token. | Met | Claim `2` is `TokenClaims::uri`, the list's URI. Test: `cwt_verifies_and_has_claims` |
| §5.2 | MUST: The value MUST be equal to that of the uri claim contained in the status_list claim of the Referenced Token. | Met | Same `uri` as in `status.status_list.uri` of the Referenced Token (see the JWT row). No test checks that claim `2` equals the `uri` of the reference; `cwt_verifies_and_has_claims` checks the claim against the `uri` given to `build_cwt` only |
| §5.2 | REQUIRED: [CWT Status List Token] 6 (issued at): REQUIRED. | Met | Claim `6` is always written. Test: `cwt_verifies_and_has_claims` |
| §5.2 | MUST: The issued at claim MUST specify the time at which the Status List Token was issued. | Met | Claim `6` is `TokenClaims::issued_at`. Test: `cwt_verifies_and_has_claims` |
| §5.2 | RECOMMENDED: [CWT Status List Token] 4 (expiration time): RECOMMENDED. | Met | Claim `4` is always written. Test: `cwt_verifies_and_has_claims` |
| §5.2 | MUST: The expiration time claim, if present, MUST specify the time at which the Status List Token is considered expired by its issuer. | Met | Claim `4` is `TokenClaims::expires_at`; `build_cwt` rejects an `exp` not after `iat`. Test: `invalid_claims_fail_before_signing` |
| §5.2 | RECOMMENDED: [CWT Status List Token] 65534 (time to live): RECOMMENDED. | Met | Claim `65534` is always written. Test: `cwt_verifies_and_has_claims` |
| §5.2 | MUST and SHOULD: The time to live claim, if present, MUST specify the maximum amount of time, in seconds, that the Status List Token can be cached by a consumer before a fresh copy SHOULD be retrieved. | Met | Same meaning as the JWT `ttl`. Tests: `cwt_verifies_and_has_claims`, `max_age_counts_down` |
| §5.2 | MUST: The value of the claim MUST be a positive number. | Met | `build_cwt` writes an unsigned integer and rejects zero. Test: `invalid_claims_fail_before_signing` |
| §5.2 | REQUIRED: [CWT Status List Token] 65533 (status list): REQUIRED. | Met | Claim `65533` is always written. Test: `cwt_verifies_and_has_claims` |
| §5.2 | MUST: The status list claim MUST specify the Status List conforming to the structure defined in Section 4.3. | Met | The map is `{"bits", "lst" (bstr), "aggregation_uri"?}` as in §4.3. Tests: `cwt_verifies_and_has_claims`, `cwt_without_kid_and_aggregation_uri` |
| §5.2 | MAY: [CWT Status List Token] The CWT MAY contain other claims. | Not applicable | Optional. `build_cwt` writes no other claims |
| §5.2 | MUST: The CWT MUST be secured using a cryptographic signature or MAC algorithm. | Met | `build_cwt` signs with ES256 only (`komainu-cose` does not support others) and returns `TokenError::UnsupportedAlgorithm` for an RS256 key. Tests: `cwt_verifies_and_has_claims`, `cwt_rejects_rs256` |
| §5.2 | MUST: Relying Parties MUST reject CWTs with an invalid signature. | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §5.2 | MUST: Relying Parties MUST reject CWTs that are not valid in all other respects per "CBOR Web Token (CWT)" [RFC8392]. | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §6.2 | MAY: The Referenced Token MAY be encoded as a "JSON Web Token (JWT)" according to [RFC7519], as an SD-JWT [RFC9901], as an SD-JWT VC [I-D.ietf-oauth-sd-jwt-vc] or other formats based on JOSE. | Met | The `status-list` feature of `komainu-vci` writes `status.status_list` into `dc+sd-jwt` Credentials (SD-JWT VC). Test: `issues_a_status_reference_and_records_the_context` (vc-http) |
| §6.2 | REQUIRED: [Referenced Token (JOSE)] status: REQUIRED. | Met | `CredentialEndpoint` writes `status` at the top level of the Credential when a Status List is configured. Test: `issues_a_status_reference_and_records_the_context` (vc-http) |
| §6.2 | MUST: The status (status) claim MUST specify a JSON Object that contains at least one reference to a status mechanism. | Met | `status` is `{"status_list": {...}}`. Test: `issues_a_status_reference_and_records_the_context` (vc-http) |
| §6.2 | REQUIRED: status_list: REQUIRED when the status mechanism defined in this specification is used. | Met | `StatusReference::to_json` returns the `status_list` member. Test: `uris_and_reference` |
| §6.2 | MUST: It MUST specify a JSON Object that contains a reference to a Status List Token. | Met | `StatusReference::to_json` returns a JSON object with `idx` and `uri`. Test: `uris_and_reference` |
| §6.2 | MUST: It MUST at least contain the following claims: | Met | Both `idx` and `uri` are always present. Test: `uris_and_reference` |
| §6.2 | REQUIRED: [Referenced Token (JOSE)] idx: REQUIRED. | Met | `idx` is always present. Test: `uris_and_reference` |
| §6.2 | MUST: The idx (index) claim MUST specify a non-negative Integer that represents the index to check for status information in the Status List for the current Referenced Token. | Met | `idx` is a `u32`, so it is a non-negative integer, and the allocation keeps it below the list size. Tests: `uris_and_reference`, `default_allocation_is_spread_and_random` |
| §6.2 | REQUIRED: [Referenced Token (JOSE)] uri: REQUIRED. | Met | `uri` is always present. Test: `uris_and_reference` |
| §6.2 | MUST: The uri (URI) claim MUST specify a String value that identifies the Status List Token containing the status information for the Referenced Token. | Met | `uri` is a string, `{base}/status-lists/{list_id}`. Test: `uris_and_reference` |
| §6.2 | MUST: The value of uri MUST be a URI conforming to [RFC3986]. | Met | `StatusListConfig` takes `base_url` as `url::Url` and requires `https` (`http` only for localhost and 127.0.0.1). Test: `config_errors` |
| §6.3 | MAY: The Referenced Token MAY be encoded as a "CBOR Web Token (CWT)" object according to [RFC8392], as an SD-CWTs [I-D.ietf-spice-sd-cwt] or as an ISO mdoc according to [ISO.mdoc] or other formats based on COSE. | Met | Optional. komainu issues mdoc Referenced Tokens: with the features `mdoc` and `status-list`, the Credential Endpoint writes `status` into the MSO of an `mso_mdoc` Credential (`StatusReference::to_cbor`). It does not issue CWT or SD-CWT Referenced Tokens. The CWT Status List Token itself is made by `build_cwt`. Tests: `reference_to_cbor` (status-list), `f15_status_reference_is_in_the_mso` (vc-http) |
| §6.3 | SHOULD: Referenced Tokens in CBOR SHOULD share the same core data structure for a status list reference: | Met | The mdoc `status` has the same `status_list` member with `idx` and `uri` as the JSON claim. Tests: `reference_to_cbor` (status-list), `f15_status_reference_is_in_the_mso` (vc-http) |
| §6.3 | MUST: The Status CBOR structure is a Map that MUST include at least one data item that refers to a status mechanism. | Met | `StatusReference::to_cbor` returns a map with one entry, `status_list`. The MSO `status` holds it as is. Tests: `reference_to_cbor` (status-list), `f15_status_reference_is_in_the_mso` (vc-http) |
| §6.3 | MUST: key MUST be a CBOR text string (major type 3) specifying the identifier of the status mechanism and the corresponding value defines its contents. | Met | The key is the text string `status_list`. Tests: `reference_to_cbor` (status-list), `f15_status_reference_is_in_the_mso` (vc-http) |
| §6.3 | REQUIRED: status_list (status list): REQUIRED when the status mechanism defined in this specification is used. | Met | `to_cbor` always writes `status_list`. Tests: `reference_to_cbor` (status-list), `f15_status_reference_is_in_the_mso` (vc-http) |
| §6.3 | MUST: It has the same definition as the status_list claim in Section 6.2 but MUST be encoded as a StatusListInfo CBOR structure with the following fields: | Met | `to_cbor` writes the same `idx` and `uri` as `to_json`, as a CBOR map. Tests: `reference_to_cbor` (status-list), `f15_status_reference_is_in_the_mso` (vc-http) |
| §6.3 | REQUIRED: [Referenced Token (COSE)] idx: REQUIRED. | Met | `idx` is always present in the `status_list` map. Tests: `reference_to_cbor` (status-list), `f15_status_reference_is_in_the_mso` (vc-http) |
| §6.3 | MUST: The idx (index) claim MUST specify a non-negative Integer that represents the index to check for status information in the Status List for the current Referenced Token. | Met | `idx` is written as a CBOR unsigned integer from a `u32`. Tests: `reference_to_cbor` (status-list), `f15_status_reference_is_in_the_mso` (vc-http) |
| §6.3 | REQUIRED: [Referenced Token (COSE)] uri: REQUIRED. | Met | `uri` is always present in the `status_list` map. Tests: `reference_to_cbor` (status-list), `f15_status_reference_is_in_the_mso` (vc-http) |
| §6.3 | MUST: The uri (URI) claim MUST specify a String value that identifies the Status List Token containing the status information for the Referenced Token. | Met | `uri` is written as a CBOR text string, `{base}/status-lists/{list_id}`. Tests: `reference_to_cbor` (status-list), `f15_status_reference_is_in_the_mso` (vc-http) |
| §6.3 | MUST: The value of uri MUST be a URI conforming to [RFC3986]. | Met | The `uri` is the same string as in the JSON claim, built from the `https` `base_url` of `StatusListConfig` (see the §6.2 row). Test: `config_errors` |
| §6.3 | REQUIRED: [Referenced Token (COSE)] 65535 (status): REQUIRED. | Not applicable | 65535 is the claim key of a CWT. The MSO of an mdoc is a text-keyed map and carries the structure under the text key `status` (ISO/IEC 18013-5 `MobileSecurityObject`), which komainu writes. komainu issues no CWT Referenced Token |
| §7 | MUST: If the Status List contains more than one bit per token (as defined by bits in the Status List), then the whole value of bits MUST describe one value. | Met | A value of 2, 4 or 8 bits is one whole status in `StatusList::get` and `set`. Tests: `set_and_get_for_every_bits`, `lsb_first_packing` |
| §7 | MUST: Status Types MUST have a numeric value between 0 and 255 for their representation in the Status List. | Met | `Status` wraps a `u8`; a value that does not fit in `bits` is rejected with `StatusTooLarge`. Tests: `status_values`, `out_of_range_status_and_index` |
| §7 | MUST: The issuer of the Status List MUST choose an adequate bits value (bit size) to be able to describe the required Status Types for its application. | Met | `StatusListConfig::bits` takes the size and the caller chooses it (default 1 bit). `set_status` rejects a status that does not fit. Tests: `set_status_errors`, `out_of_range_status_and_index` |
| §7.1 | MUST: To improve interoperability, applications MUST use registered values for statuses if they have the same or compatiable semantics of the use-case. | Met | `Status::VALID` (0), `INVALID` (1) and `SUSPENDED` (2) are the registered values; others are application-specific and only accepted when they fit in `bits`. Test: `status_values` |
| §8.1 | MUST: The Status Provider MUST return the Status List Token in response to an HTTP GET request to the URI provided in the Referenced Token, unless the Relying Party and the Status Provider have alternative methods of distribution for the Status List Token. | Met | `komainu_vc_http::status_list_router` serves `GET {base}/status-lists/{list_id}`. Tests: `jwt_for_missing_wildcard_and_explicit_accept`, `cwt_when_asked` |
| §8.1 | SHOULD: The HTTP endpoint SHOULD support the use of Cross-Origin Resource Sharing (CORS) [CORS] and/or other methods as appropriate to enable Browser-based clients to access it, unless ecosystems using this specification choose not to support Browser-based clients. | Met | Every 200, 404, 406 and 501 answer has `Access-Control-Allow-Origin: *`. Tests: `jwt_for_missing_wildcard_and_explicit_accept`, `unknown_or_malformed_list_is_not_found` |
| §8.2 | MUST: A successful response that contains a Status List Token MUST use an HTTP status code in the 2xx range. | Met | A token is returned with 200. Test: `jwt_for_missing_wildcard_and_explicit_accept` |
| §8.2 | MAY and SHOULD: A response MAY also choose to redirect the client to another URI using an HTTP status code in the 3xx range, which clients SHOULD follow. | Not applicable | The router never redirects. A proxy in front of it may |
| §8.2 | MUST: In the successful response, the Status Provider MUST use the following content-type: | Met | The `Content-Type` is `application/statuslist+jwt` or `application/statuslist+cwt`, chosen by `Accept`. Tests: `jwt_for_missing_wildcard_and_explicit_accept`, `cwt_when_asked`, `accept_negotiation` |
| §8.2 | MUST: In the case of "application/statuslist+jwt", the response MUST be of type JWT and follow the rules of Section 5.1. | Met | The body is the compact JWT of §5.1. Test: `jwt_for_missing_wildcard_and_explicit_accept` |
| §8.2 | MUST: In the case of "application/statuslist+cwt", the response MUST be of type CWT and follow the rules of Section 5.2. | Met | The body is the tagged COSE_Sign1 of §5.2. Test: `cwt_when_asked` |
| §8.2 | SHOULD: The HTTP response SHOULD use Content-Encoding (such as gzip) using the content negotiation and encoding mechanisms as defined in [RFC9110] for Status List Tokens in JWT format. | Met when configured | The router does not compress. Put `tower_http::compression::CompressionLayer` over the router (example below). Also `Vary: Accept` is set. Test: `jwt_for_missing_wildcard_and_explicit_accept` |
| §8.2 | MUST: If caching-related HTTP headers are present in the HTTP response, Relying Parties MUST prioritize the exp and ttl claims within the Status List Token over the HTTP headers for determining caching behavior. | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §8.3 | MUST: Upon receiving a Referenced Token, a Relying Party MUST first perform the validation of the Referenced Token - e.g., checking for expected attributes, valid signature and expiration time. | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §8.3 | MUST: The processing rules for Referenced Tokens (such as JWT or CWT) MUST precede any evaluation of a Referenced Token's status. | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §8.3 | MUST NOT: If the validation procedures for the Referenced Token determine it is invalid, further procedures regarding Status List MUST NOT be performed, e.g. fetching a Status List Token, unless the Referenced Token procedures or the use case require further evaluation. | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §8.3 | MUST: If this validation is not successful, the Referenced Token MUST be rejected. | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §8.3 | MUST: If the validation was successful, the Relying Party MUST perform the following validation steps to evaluate the status of the Referenced Token: | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §8.3 | MUST: All existing claims in the Status List Token MUST be checked according to the rules in Section 5.1 and Section 5.2 | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §8.3 | MUST: The subject claim (sub or 2) of the Status List Token MUST be equal to the uri claim in the status_list object of the Referenced Token | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §8.3 | SHOULD: If the Relying Party has local policies regarding the freshness of the Status List Token, it SHOULD check the issued at claim (iat or 6) | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §8.3 | MUST: If the expiration time is defined (exp or 4), it MUST be checked if the Status List Token is expired | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §8.3 | SHOULD: If the Relying Party is using a system for caching the Status List Token, it SHOULD check the ttl claim of the Status List Token and retrieve a fresh copy if (time status was resolved + ttl is before the current time) | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §8.3 | MUST: If the provided index is out of bounds of the Status List, no statement about the status of the Referenced Token can be made and the Referenced Token MUST be rejected. | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §8.3 | SHOULD: If any of these checks fails, no statement about the status of the Referenced Token can be made and the Referenced Token SHOULD be rejected. | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §8.4 | MUST: To obtain the Status List Token, the Relying Party MUST send an HTTP GET request to the URI provided in the Referenced Token with the additional query parameter time and its value being a unix timestamp, forming the query component time=`<timestamp>` (see below for a non- normative example of a request using such a query). | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §8.4 | SHOULD: The response for a valid request SHOULD contain a Status List Token that was valid for that specified time or an error. | Met | The router does not support `time` and answers 501, which the draft allows. Test: `time_query_is_not_implemented_before_accept` |
| §8.4 | SHOULD: If the Server does not support the additional query parameter, it SHOULD return a status code of 501 (Not Implemented) or if the requested time is not supported it SHOULD return a status code of 404 (Not Found). | Met | A `time` query gets 501 with no body, before the `Accept` check. Test: `time_query_is_not_implemented_before_accept` |
| §8.4 | MUST: Thus, the client MUST reject a response unless the requested timestamp is within the valid time of the returned token signaled via iat (6 for CWT) and exp (4 for CWT). | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §9 | SHOULD: If a Relying Party encounters an error while validating one of the Status List Tokens returned from the Status List Aggregation endpoint, it SHOULD continue processing the other Status List Tokens. | Not applicable | The Verifier (Relying Party) does this; komainu does not fetch or validate Status List Tokens. `komainu-status-list` only offers `StatusList::from_lst` and `from_compressed` for decoding |
| §9 | MAY: An Issuer MAY support any of these mechanisms: | Met | Aggregation through `aggregation_uri` in the Status List Token and the `GET {base}/status-lists` endpoint. Tests: `aggregation_lists_every_uri`, `jwt_without_aggregation_uri_and_headers` |
| §9.1 | MAY: The Issuer MAY link to the Status List Aggregation URI in metadata that can be provided by different means like .well-known metadata as is used commonly in OAuth as defined in [RFC8414], or within Issuer certificates or trust lists (such as VICAL as defined in Annex C of [ISO.mdoc]). | Not applicable | komainu does not publish Issuer metadata for it; the URI is in each token's `aggregation_uri` |
| §9.1 | RECOMMENDED: If the Issuer is an OAuth Authorization Server according to [RFC6749], it is RECOMMENDED to use the status_list_aggregation_endpoint parameter within its metadata defined by [RFC8414]. | Not implemented | The AS metadata parameter `status_list_aggregation_endpoint` is out of scope of the design. Aggregation is found through `aggregation_uri`. Not tracked as a Gap: the endpoint is a RECOMMENDED link only |
| §9.1 | MAY: The Issuer MAY limit the Status List Tokens listed by a Status List Aggregation to a particular type of Referenced Token. | Not applicable | Optional. The aggregation lists every list the manager made |
| §9.2 | MAY: The URI to the Status List Aggregation MAY be provided as the optional parameter aggregation_uri in the Status List itself as explained in Section 4.3 and Section 4.2 respectively. | Met | The manager sets `aggregation_uri` in each token. Tests: `jwt_verifies_for_es256_and_rs256` (claims), `aggregation_lists_every_uri` |
| §9.3 | REQUIRED: [Aggregation] status_lists: REQUIRED. | Met | `GET {base}/status-lists` returns `{"status_lists":[<uri>, ...]}` in creation order. Test: `aggregation_lists_every_uri` |
| §9.3 | MUST: This aggregation is in JSON and the returned media type MUST be application/json. | Met | The `Content-Type` is `application/json`. Test: `aggregation_lists_every_uri` |
| §11.1 | SHOULD: Implementations SHOULD verify correctness using the test vectors given by this specification. | Met | The tests decode the vectors of Appendix C for 1, 2, 4 and 8 bits and encode them again. Tests: `appendix_c_vectors_decode`, `appendix_c_vectors_round_trip` |
| §11.2 | MUST: A Status List Token in the JWT format MUST follow the security considerations of [RFC7519] and the best current practices of [RFC8725]. | Met | Only ES256 and RS256 are signed, with the key's `alg` (no `none`, no MAC, no algorithm confusion); `typ` is explicit; the Status List Token is checked with `jws::verify` and `require_typ` in the tests. Tests: `jwt_verifies_for_es256_and_rs256`, `media_types` |
| §11.2 | MUST: A Status List Token in the CWT format MUST follow the security considerations of [RFC8392]. | Met | CWT: ES256 only, tagged COSE_Sign1, protected `alg` and type (16). Tests: `cwt_verifies_and_has_claims`, `cwt_rejects_rs256` |
| §11.4 | MUST: HTTP clients that follow 3xx (Redirection) status codes MUST be aware of the possible dangers of redirects, such as infinite redirection loops, since they can be used for denial-of-service attacks on clients. | Not applicable | Client side: komainu has no HTTP client for Status List Tokens |
| §11.4 | MUST: HTTP clients MUST follow the guidance provided in Section 15.4 of [RFC9110] for handling redirects. | Not applicable | Client side: komainu has no HTTP client for Status List Tokens |
| §11.5 | SHOULD: Clients SHOULD check that both values are within reasonable ranges before requesting new Status List Tokens based on these values to prevent accidentally creating unreasonable amounts of requests for a specific URL. | Not applicable | Client side: komainu has no HTTP client for Status List Tokens. The router publishes `ttl` and `exp` for them |
| §11.6 | SHOULD: We expect most deployments to use digital signatures for the protection of Status List Tokens and implementers SHOULD default to digital signatures if they are unsure. | Met | `StatusListSigner` signs with a private key; MAC is not offered. Test: `jwt_verifies_for_es256_and_rs256` |
| §12.5.1 | RECOMMENDED: To avoid privacy risks of this possible collusion, it is RECOMMENDED that Issuers provide the ability to issue batches of one-time-use Referenced Tokens, enabling Holders to use them in a single interaction with a Relying Party before discarding. | Met | The Credential Endpoint (`komainu-vci`, `batch_size`) gives each Credential of a batch its own Status List entry, so a Holder can use them one-time. Tests: `a_batch_gets_one_entry_per_credential` |
| §12.5.1 | RECOMMENDED: See Section 13.2 to avoid further correlatable information by the values of uri and idx, Status Issuers are RECOMMENDED to: | Partially met | Indexes are random and spread over several open lists (default 4; no sequential numbers; test: `default_allocation_is_spread_and_random`). Decoy entries are not made; the list holds real entries only |
| §12.7 | RECOMMENDED: Support for this functionality is optional and Implementers are RECOMMENDED to not support historic requests unless there are strong reasons to do so and after carefully considering the privacy implications. | Met | Historic requests (`time`) are not supported (501). Test: `time_query_is_not_implemented_before_accept` |
| §13.2 | MUST: In this case, every re-issued Referenced Token MUST have a fresh Status List entry in order to prevent the index value from becoming a possible source of correlation. | Met | Every issuance calls `allocate`, which never returns the same (list, index) twice, so a re-issued Credential gets a new entry. Tests: `issues_a_status_reference_and_records_the_context`, `concurrent_allocation_has_no_duplicates` |
| §13.2 | MUST and MAY: In this case, every Referenced Token MUST have a dedicated Status List entry and MAY be spread across multiple Status List Tokens. | Met | Each Credential of a batch gets its own entry, spread over the open lists. Tests: `a_batch_gets_one_entry_per_credential`, `default_allocation_is_spread_and_random` |
| §13.3 | RECOMMENDED: The Status Issuer is RECOMMENDED to initialize the Status List byte array with a default value provided as an initialization parameter by the Issuer of the Referenced Token. | Partially met | New lists start with every status `VALID` (0x00); the initial value cannot be chosen |
| §13.3 | RECOMMENDED: The Issuer is RECOMMENDED to use a default value that represents the most common value for its Referenced Tokens to avoid an update during issuance (usually 0x00, VALID). | Met | The default is `Status::VALID` (0x00), so issuance needs no update. Test: `token_reflects_status_and_claims` |
| §13.3 | RECOMMENDED: The Status Issuer is RECOMMENDED to prevent double allocation, i.e. re-using the same uri and idx for multiple Referenced Tokens (since uri and idx form a unique identifier that might be used for tracking, see Section 12 for more details). | Met | `StatusListStore::try_allocate` marks the (list, index) as taken once, and indexes are never reused. Tests: `memory_store_conforms`, `postgres_store_conforms` (`crates/vc-postgres`), `allocation_fails_when_every_index_is_taken` |
| §13.3 | MUST: The Status Issuer MUST prevent any unintended double allocation. | Met | Allocation is atomic in the store (a mutex in `MemoryStore`, `INSERT ... ON CONFLICT DO NOTHING` on the primary key (list_id, idx) in `PostgresStatusListStore`). Tests: `concurrent_allocation_has_no_duplicates`, `memory_store_conforms`, `postgres_store_conforms` |
| §13.4 | RECOMMENDED: It is RECOMMENDED that the size of a Status List in bits is divisible in bytes (8 bits) without a remainder, i.e. size-in-bits % 8 = 0. | Met | `StatusList::new` and `StatusListConfig` require `size * bits` to be divisible by 8 (`InvalidLength` / `ConfigError`). Tests: `new_checks_the_length`, `config_errors` |
| §13.7 | MUST NOT: the exp claim specifies an absolute timestamp, marking the point in time when the Status List expires and MUST NOT be relied upon any longer | Not applicable | Client side: komainu has no HTTP client for Status List Tokens |
| §13.7 | RECOMMENDED: Both ttl and exp are RECOMMENDED to be used by the Status Issuer. | Met | `exp` and `ttl` are always both written (see the §5 rows). Test: `token_reflects_status_and_claims` |
| §13.7 | RECOMMENDED: This method is RECOMMENDED to distribute the load for the Status Provider. | Not applicable | Client side: komainu has no HTTP client for Status List Tokens |
| §13.7 | SHOULD: If no ttl is given, then Relying Party SHOULD check for updates latest after the time of exp. | Not applicable | Client side: komainu has no HTTP client for Status List Tokens |
| §13.8 | RECOMMENDED: If the Relying Party does not require the Referenced Token or the Status List Token for further processing, it is RECOMMENDED to delete correlatable information, in particular: | Not applicable | Client side: komainu has no HTTP client for Status List Tokens |

## Compressing the response (§8.2)

The router does not compress its answer, because `komainu-vc-http` does not depend on a
compression crate. A Status List can be large (2^20 entries at 1 bit are about 128 KiB before ZLIB),
and the draft says a JWT response SHOULD use `Content-Encoding`. Put a compression layer over the
router in your own application. This example uses `tower-http` (your application adds it with the
`compression-gzip` feature; komainu does not depend on it):

```rust
use komainu_status_list::StatusListManager;
use tower_http::compression::CompressionLayer;

fn status_routes(manager: &StatusListManager) -> axum::Router {
    // Answers with `Content-Encoding: gzip` when the client sends `Accept-Encoding: gzip`.
    komainu_vc_http::status_list_router(manager).layer(CompressionLayer::new())
}
```

`CompressionLayer` follows the `Accept-Encoding` header (RFC 9110), so a client that does not ask for
gzip gets the plain body. The encoding is only on the wire: the signature covers the JWT or the
COSE_Sign1 inside, so it is not affected.

## Notes

- The router answers a `time` query with `501` on purpose (§8.4, §12.7). The draft recommends that
  an implementation does not support historical requests without strong reasons.
- Entries are allocated at random from several open lists and are never reused. A list is closed
  when its usage is above `close_threshold_percent` (default 50) and a new one is opened. This is for
  the unlinkability that §12 and §13.2 ask for.
- A change of status in one process shows in another process after the token's `ttl`: the cache is
  per process (see the design notes).
