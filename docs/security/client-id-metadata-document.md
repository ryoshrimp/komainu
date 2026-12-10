# OAuth Client ID Metadata Document checklist

[OAuth Client ID Metadata Document](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03)
(CIMD, an Internet-Draft) lets a client use an `https` URL as its `client_id`. The authorization
server fetches the JSON document at that URL to learn the client's metadata (redirect URIs,
authentication method, keys), so the client needs no registration. komainu implements this as an
opt-in feature. This page lists the requirements of the draft that concern an authorization
server, and says whether komainu meets them.

- Checks: `draft-ietf-oauth-client-id-metadata-document-03` (2026-11-02). The draft is not an RFC
  yet and may change; this page is for that version only.
- Checked on: 2026-11-30, against the code at the commit that adds this file. The rows marked Gap, Partially met, Not implemented and Met when configured, and all links, were re-checked on 2026-12-01.
- Keep it current: a pull request that adds or changes a security feature updates the matching
  row in the same pull request.
- Design notes: [Client ID Metadata Document design](../design/clients/README.md#46-client-id-metadata-document).
- See also: the [RFC 7591 checklist](rfc7591.md) (dynamic registration, whose validation and
  unverified-client screens komainu reuses) and the [RFC 9700 checklist](rfc9700.md).

`Status` is one of:

- `Met`: komainu does it. `Notes` points to the code or a test.
- `Partially met`: komainu does it with a limit named in `Notes`.
- `Met when configured`: komainu does it only when the operator sets the option named in `Notes`.
- `Not implemented`: komainu does not do it. The requirement is optional.
- `Not applicable`: the requirement is for a client or an operator, or for a feature komainu does
  not have (for example Pushed Authorization Requests, or logo display).
- `Gap (#n)`: komainu does not do it. Issue #n tracks it.

The feature is off by default (`[client_metadata_document] enabled = false`). Every row below
describes the behaviour when it is enabled. Tests are in
[client_metadata.rs](../../crates/application/tests/client_metadata.rs) (the resolver),
[client_metadata_flow.rs](../../crates/application/tests/client_metadata_flow.rs) (authorize and
token endpoints), [client_metadata_admin.rs](../../crates/application/tests/client_metadata_admin.rs)
(admin and cleanup), [client_metadata.rs](../../crates/http/tests/client_metadata.rs) (HTTP) and
[e2e_cimd.rs](../../crates/server/tests/e2e_cimd.rs) (end to end).

| Section | Requirement | Status | Notes |
|---|---|---|---|
| §3 | MUST: the Client Identifier URL uses `https`; MUST NOT have userinfo; MUST have a path other than `/`; MUST NOT have single-dot or double-dot path segments, or a fragment | Met | `ClientId::try_new` ([client_id.rs](../../crates/domain/src/shared/client_id.rs), `validate_metadata_document_url`) refuses `http`, userinfo, a fragment, an empty or `/` path, and `.` / `..` segments (also `%2e`), and URLs of 256 bytes or more. Test `metadata_document_url_rules`; the resolver test `invalid_documents_are_rejected_without_a_row` |
| §3 | MAY: the URL has a port | Met | A port is accepted and kept in the string |
| §3 | SHOULD NOT: the URL has a query | Partially met | A query is accepted (the draft does not make it a MUST NOT), so the operator can use `allowed_hosts` to narrow the URLs. The rest is tracked by #126. |
| §3 | MUST: compare Client Identifier URLs with simple string comparison; the server MUST NOT normalize | Met | `ClientId` keeps the string as given and compares it byte for byte. `https://A.example/c` and `https://a.example/c` are different clients. Test `metadata_document_ids_compare_exactly` |
| §3 | A short URL and a stable URL are RECOMMENDED | Not applicable | Advice to the client. komainu accepts up to 255 bytes |
| §3 | MUST: a Client Identifier URL is associated with a set of client metadata | Met | The fetched document becomes a client row (`origin = metadata_document`, table `clients`, migration `0013`). Test `valid_document_registers_the_client_once` |
| §4 | MUST: the document has a `client_id` that matches the URL (simple string comparison) | Met | `interpret` ([document.rs](../../crates/application/src/client_metadata/document.rs)) ends with `ClientIdMismatch` when it differs. Test `mismatching_client_id_on_refetch_is_reported` |
| §4 | MUST: the document is served with `200 OK`; MAY: more specific content types | Met | Any other status is an error (§6). The `Content-Type` MIME type must be `application/json` (parameters ignored), else `NotJson` ([metadata_document.rs](../../crates/adapter-reqwest/src/metadata_document.rs); tests `maps_errors`, `returns_body_max_age_and_sends_accept`) |
| §4 | Other specifications MAY add restrictions | Not applicable | komainu adds its own restrictions (see the [`client_id` rules](../design/clients/README.md#有効化と-client_id) and [document validation](../design/clients/README.md#文書の検証)) and lists them in the rows below |
| §4.1 | MUST NOT: `client_secret` and `client_secret_expires_at` | Met | `interpret` returns `InvalidDocument`. Test `invalid_documents_are_rejected_without_a_row` |
| §4.1 | MUST NOT: the authentication method is `client_secret_post`, `client_secret_basic` or `client_secret_jwt` | Met | A shared-secret method is never selected (§5), and a document that offers only those is `InvalidDocument`. Test `authentication_method_selection` |
| §4.1 | MUST NOT: private key material in the document | Met | A `jwks` that has a private member (`d`, `p`, `q`, `dp`, `dq`, `qi`, `k`) is `InvalidDocument` |
| §4.1 | MUST NOT: `jwks_uri` and `jwks` both present | Met | `InvalidDocument` |
| §4.2 | MUST: require registration of redirect URLs and match them exactly | Met | `redirect_uris` is required and checked by `Client::check_redirect_uris`; `/authorize` compares exactly as for any client (loopback port rule as in RFC 8252, same as other clients). Tests `valid_document_registers_the_client_once`, `public_cimd_client_runs_the_code_flow_and_refreshes` |
| §4.3 | MAY: `software_statement` together with a Client Identifier URL | Not implemented | A `software_statement` in the document is ignored (always `None`). The draft makes it optional |
| §4.4 | MAY: restrict functional URIs; MUST NOT require `client_uri` to be on the same origin | Met | The display URIs follow the same rules as dynamic registration (`display_metadata` ([validate.rs](../../crates/application/src/registration/validate.rs), `HttpsUrl::try_new`)) and `client_uri` is not compared with `client_id`. Test `valid_document_registers_the_client_once` |
| §4.5 | Clients MUST NOT derive the document from untrusted input | Not applicable | A rule for the client that serves the document |
| §5 | SHOULD: the client uses `token_endpoint_auth_methods_supported` | Not applicable | A rule for the client. komainu reads it first |
| §5 | MAY: read `token_endpoint_auth_method`; NOT RECOMMENDED; its value MUST be in the plural list when both exist | Met | The singular form is read when the plural is absent; when both are present and the singular is not in the list, the document is `InvalidDocument`. Test `authentication_method_selection` |
| §5 | MUST: assume `none` when no method is given; MUST NOT apply the RFC 7591 default `client_secret_basic` | Met | No member means `["none"]`. Test `authentication_method_selection`. A document that sets komainu's own member `security_profile = "fapi2"` and names no method is assumed to mean `none` too, and FAPI mode does not allow `none`, so it is an invalid document: a FAPI document names `private_key_jwt` itself. Test `invalid_fapi2_documents_are_rejected` in [client_metadata.rs](../../crates/application/tests/client_metadata.rs) |
| §5 | MUST: recognise `token_endpoint_auth_methods_supported`; SHOULD: pick one supported value and not treat the others as an error | Met | Candidates the server supports are chosen in the order `private_key_jwt`, `none`; unknown ones are ignored. With `security_profile = "fapi2"` the order does not apply: `private_key_jwt` is chosen when it is a candidate, and a document without it (`none` only, or no method) is an invalid document. Tests `fapi2_with_a_public_candidate_picks_private_key_jwt`, `invalid_fapi2_documents_are_rejected` in [client_metadata.rs](../../crates/application/tests/client_metadata.rs) |
| §5 | MUST: abort the authorization and token requests with `invalid_client` when no method can be used | Met | `InvalidDocument` is a terminal failure: `/authorize` shows an error screen (`InvalidClientMetadataDocument`, no redirect), `/token` answers `invalid_client`. Tests `start_reports_temporary_and_terminal_failures_without_redirecting`, `authorize_failures_are_error_screens_without_a_redirect` |
| §5 | MUST: when the method is `none` but the client authenticates anyway, the request is `invalid_client` | Met | A public CIMD client that sends a secret or an assertion gets `invalid_client`. Tests `public_cimd_client_sending_a_secret_is_rejected` (a secret by Basic or POST) and `wrong_auth_method_is_invalid_client` ([token.rs](../../crates/application/tests/token.rs), the same rule for admin clients). There is no CIMD-specific test for the assertion case |
| §5 | MAY: restrict the methods; SHOULD: advertise them | Met | `none` only when `allow_public_clients` is true; the AS metadata `token_endpoint_auth_methods_supported` lists what the token endpoint accepts ([metadata.rs](../../crates/http/src/metadata.rs)) |
| §5 | SHOULD: follow RFC 8725; MUST: an algorithm allow-list | Met | Client assertions go through the existing `private_key_jwt` verifier (`verify_assertion`, [verify.rs](../../crates/application/src/assertion/verify.rs)), the same as for any `private_key_jwt` client ([JWT assertion design](../design/clients/README.md#411-jwt-アサーション)). Only the algorithms of [algorithm.rs](../../crates/jose/src/algorithm.rs) (RS256, ES256) are accepted. Test `private_key_jwt_cimd_client_authenticates_with_the_documents_key` |
| §5 | SHOULD: validate JWT types (`typ`) | Partially met | `verify_assertion` does not check the `typ` header of a client assertion (no `require_typ`). The algorithm allow-list, `iss`, `sub`, `aud`, expiry and replay checks apply. The rest is tracked by #89. |
| §5 | MUST: `jwks` or `jwks_uri` is in the document when the method is `private_key_jwt` | Met | A document that selects `private_key_jwt` without keys is `InvalidDocument`. A `jwks_uri` is fetched by the existing `JwksResolver`, with the same SSRF rules |
| §5 | SHOULD: clients that can keep a private key use it | Not applicable | A rule for the client |
| §5 | MUST: client authentication per RFC 7523 §2.2 | Met | `iss`, `sub` and `client_id` must be the URL; the key is the one in the document. Test `private_key_jwt_cimd_client_authenticates_with_the_documents_key`; a public client that sends a secret gets `invalid_client` (`public_cimd_client_sending_a_secret_is_rejected`) |
| §6 | SHOULD: fetch the document automatically | Met | `ClientMetadataDocumentResolver::prepare` ([mod.rs](../../crates/application/src/client_metadata/mod.rs)) on the first `/authorize` and again when the cached document has expired. Tests `valid_document_registers_the_client_once`, `token_endpoint_refreshes_an_expired_client` |
| §6 | MUST: filter `grant_types` and `response_types`; MUST: reject with `invalid_client` when the result is empty | Met | Only `authorization_code`, `refresh_token` and (for `private_key_jwt`) `client_credentials`, and `code`, are kept; unknown values are ignored; an empty result or no `authorization_code` is `InvalidDocument`. Tests `unknown_members_and_grants_are_ignored`, `private_key_jwt_client_may_use_client_credentials` |
| §6 | SHOULD: send `Accept: application/json` | Met | Test `returns_body_max_age_and_sends_accept` |
| §6 | SHOULD: re-fetch periodically | Met | The row stores `metadata_expires_at`; the next `/authorize` or token request after it fetches again, and the grants stay if nothing changed. Tests `identical_refetch_only_extends_the_expiry`, `ttl_follows_max_age_within_bounds` |
| §6 | MAY: associate a URL with metadata by other means | Not implemented | There is no pre-registration of a URL (see §9.2) |
| §6 | MUST: `200 OK`; MUST treat other statuses as an error; MUST NOT follow redirects | Met | The fetcher uses `redirect::Policy::none()` and treats a non-200 status as an error ([safe_client.rs](../../crates/adapter-reqwest/src/safe_client.rs), tests `maps_errors`, `forbids_unsafe_destinations`). `408`, `429` and `5xx` are transient, all others terminal (`http_errors_of_the_document_are_invalid_documents`) |
| §6.1 | SHOULD: abort the authorization request on a fetch error | Met | Test `start_reports_temporary_and_terminal_failures_without_redirecting` |
| §6.1 | SHOULD NOT: a transient failure invalidates the trust or discards the cached metadata | Met | A timeout or `503` leaves the row and the grants as they are; the same refresh token works once the fetch is back. Tests `transient_failure_keeps_everything`, `transient_failure_after_expiry_keeps_the_refresh_token_usable` |
| §6.1 | SHOULD: a terminal `client_id` mismatch revokes the refresh tokens; MAY: a policy failure does | Met | Every terminal failure (mismatch, invalid document, a host removed from `allowed_hosts`) revokes the client's active grants (`client_metadata_invalidated`). The row is kept. Tests `invalid_refetch_revokes_grants_but_keeps_the_row`, `not_allowed_revokes_the_grants_of_a_stored_client`, `terminal_failure_after_expiry_kills_the_old_refresh_token` |
| §6.1 | MUST NOT: redirect the user agent to the client on an error; SHOULD: tell the user | Met | An error screen with no link and no redirect. Test `authorize_failures_are_error_screens_without_a_redirect` |
| §6.1 | MUST: the token endpoint returns `invalid_client`, or `503` for a transient failure | Met | `/token`, `/revoke` and `/introspect` answer `503 temporarily_unavailable` ([client_metadata.rs](../../crates/http/tests/client_metadata.rs), `token_endpoints_answer_503_temporarily_unavailable`). A terminal failure is `invalid_client`. See note 6 for the audit detail |
| §6.2 | MAY: cache the metadata; SHOULD: respect HTTP cache headers; SHOULD: a maximum and a minimum cache time | Partially met | `Cache-Control` `max-age` sets the time, clamped to 5 minutes to 24 hours; the default is 1 hour. The minimum is intentional: `no-store`, `no-cache` and a `max-age` under 5 minutes are still cached for 5 minutes ([mod.rs](../../crates/application/src/client_metadata/mod.rs), `clamp(MIN_TTL, MAX_TTL)`). Tests `parses_cache_control`, `ttl_follows_max_age_within_bounds`. The rest is tracked by #127. |
| §6.2 | MUST NOT: cache error responses or invalid documents | Met | A failed or invalid fetch does not change the stored document or its expiry. The server remembers only the failure kind for 10 seconds (`FAILURE_BACKOFF`) to limit load, not the content. Tests `invalid_refetch_revokes_grants_but_keeps_the_row`, `failures_are_remembered_for_ten_seconds` |
| §6.2 | MAY: rate-limit fetches | Met | One fetch per URL at a time (a second request does not wait and gets a transient failure), and a failure is not retried within 10 seconds. Tests `a_concurrent_request_does_not_wait`, `a_dropped_request_leaves_no_state`, `expired_failures_of_other_urls_are_swept` |
| §7 | MUST: the authorization response includes `iss` | Met | The issuer is added to every authorization response (`error_location` and `issue_code` in [authorization/mod.rs](../../crates/application/src/authorization/mod.rs), RFC 9207) |
| §8 | `client_id_metadata_document_supported` in the AS metadata | Met | `true` only when `[client_metadata_document] enabled = true`; left out otherwise. Test `the_metadata_advertises_support_only_when_enabled`. `KomainuBuilder::build` refuses to build when it is enabled and there is no fetcher (`BuildError::MissingMetadataDocumentFetcher`, note 2), so a `KomainuBuilder` build never advertises it without a fetcher. Test `enabled_without_a_fetcher_is_a_build_error` |
| §9.1 | SHOULD: generated `client_id` strings do not start with `https://` | Met | komainu generates UUID v7 identifiers |
| §9.2 | MAY: pre-register Client Identifier URLs; SHOULD: fetch at that time | Gap (#129) | No pre-registration. A URL becomes a client at its first `/authorize` |
| §10.1 | SHOULD: reject a URL equal to the server's own `issuer` | Met | The issuer, the ID of a registered trusted issuer and the configured `access_token_audiences` (both the CIMD and the registration list) are refused. Tests `urls_of_this_server_are_not_allowed`, `trusted_issuer_urls_are_not_allowed`. Comparison is a raw string comparison (note 8) |
| §10.2 to §10.5 | Relationship of `redirect_uris` and `client_id`, keys, changes in URL or metadata | Met | Redirect URIs are exact-match from the stored document. A change of the authentication method (`none` to `private_key_jwt` or back) revokes the grants; other changes (redirect URIs, keys) update the row and are audited as `client.updated` (`reason = metadata_refreshed`). Tests `auth_family_change_updates_and_revokes`, `changed_metadata_is_audited_as_updated` |
| §10.6 | SHOULD: fetch the document; SHOULD: show the user as much information as possible, and the host name of the `client_id` | Partially met | The consent and login screens show "Unverified application", the `client_id` host and the redirect host. The `client_id` host has no port (`metadata_document_host`), while the redirect host has one, so URLs that differ only in the port look the same (note 1). When the redirect URI of the request is on loopback, both screens show an extra warning. Tests `consent_and_login_views_carry_the_client_id_host` and `metadata_document_loopback_redirect_is_flagged`. The rest is tracked by #90. |
| §10.7 | MUST NOT: fetch a URL that resolves to a special-use address | Met | `GlobalOnlyResolver` refuses non-global addresses at DNS time; IP-literal hosts are refused before the fetch. Tests `forbids_unsafe_destinations`, `ip_literal_hosts_are_not_allowed` |
| §10.7 | MAY: relax the rule for loopback in development; MUST NOT in production | Met | The server configuration has no such switch. `allow_non_global_for_testing` exists only in the adapter's test constructor |
| §10.7 | SHOULD: follow OWASP SSRF; SHOULD: network policies; SHOULD: only known URI schemes | Partially met | `https` only, no redirects, no proxy, a 5 second timeout, a body limit. Network policies (egress filtering) are the operator's job. Tests `non_url_client_id_is_forbidden`, `forbids_unsafe_destinations`. The rest is tracked by #128. |
| §10.8 | Client ID domain trust | Met when configured | `allowed_hosts` limits which hosts are accepted; empty accepts every host. Test `allowed_hosts_restrict_the_urls`, `trailing_dot_host_matches_no_allowed_host_entry` |
| §10.9 | MUST: prefetch the logo and serve it from a trusted server; MUST: verify it is an image | Not applicable | komainu does not display `logo_uri` or fetch it. Same as for dynamic registration ([RFC 7591 checklist](rfc7591.md)) |
| §10.10 | MAY: own policies for presenting the client | Met | The client is always shown as unverified and `client_name` as self-asserted. `skip_consent` is always `false`; a recorded consent that covers the request still skips the screen, for confidential (`private_key_jwt`) CIMD clients only and never for public ones (`authorization/mod.rs`) |
| §10.11 | SHOULD: limit the data read | Met | The body limit is `max_document_bytes` (default 5120, range 1 to 65536). Test `rejects_out_of_range_max_body_bytes` |
| §10.12 | MUST: a persisted authorization decision is scoped at least to the pair of Client Identifier URL and `resource` | Met | A consent is recorded per user and `client_id` with the granted `resources`, and a request is covered only when its resources are among them (`Consent::covers`, [consent.rs](../../crates/domain/src/authorization/consent.rs)); the URL differs in the string, so a different path is a different client |
| §10.13 | CIMD services | Not applicable | Information for operators of CIMD services |
| §11.1 | SHOULD: respect cache headers; SHOULD: avoid cookies, user-specific information and unnecessary headers | Met | The only headers are `Accept: application/json` and `User-Agent: komainu/<version>`; the HTTP client has no cookie store and sends no user data |
| §11.2 | URLs in the document | Met | Display URIs are not fetched. `jwks_uri` is fetched by `JwksResolver` with the SSRF rules above |
| §12 | IANA registration of `client_id_metadata_document_supported` | Not applicable | Done by the draft |
| App. A | RECOMMENDED: an AS that restricts domains provides at least one CIMD service outside the restriction | Gap (#80) | komainu offers no such service |
| App. A | CIMD services for development | Not applicable | komainu is not a CIMD service |
| - | Pushed Authorization Requests (PAR) | Met | komainu supports PAR ([RFC 9126 checklist](rfc9126.md)). A CIMD client that is not yet stored has its document fetched by its first `POST /par`, as at `/authorize` |

## Notes

### Configuration

```toml
[client_metadata_document]
enabled = true
allowed_hosts = ["*.example.com"]
```

- `enabled` (default `false`) turns the feature on. `allowed_hosts` is a list of `host` or
  `*.suffix` patterns; empty accepts every host. Matching is case-insensitive, `*.example.com`
  does not match `example.com` itself, and a trailing dot never matches.
- `allowed_scopes` (default `[]`) and `access_token_audiences` (default `[]`) set the scopes and
  audiences of every CIMD client. `allowed_scopes = []` means every scope defined in `scopes`.
- `access_token_format` (`opaque` by default, or `jwt`) and `access_token_signing_alg` (`ES256` by
  default, or `RS256`; used only for `jwt`) set the access tokens of every CIMD client. `jwt`
  needs `access_token_audiences` and `[signing]`, and the algorithm must be in
  `signing.algorithms`, or komainu does not start. A new fetch applies the current setting and
  keeps the grants. A document with `security_profile = "fapi2"` always gets `ES256`, whatever the policy says, and a `jwt` format then needs `ES256` in `signing.algorithms` (`fapi2_needs_es256_signing_for_jwt_access_tokens` in [client_metadata.rs](../../crates/application/tests/client_metadata.rs)).
- `max_document_bytes` is 5120 by default, range 1 to 65536. `unused_client_ttl_secs` is 86400 by
  default; `0` never deletes, any other value must be at least 3600.
- The feature needs a fetcher. The server binary builds one. The `komainu` crate builds one with
  its `reqwest` feature (on by default). Without the feature, pass one with
  `KomainuBuilder::with_metadata_document_fetcher`; otherwise `KomainuBuilder::build` returns
  `BuildError::MissingMetadataDocumentFetcher`.

### Admin: delete and disable

`komainu client disable` stops the client, revokes its grants, and keeps the row, so a re-fetch
does not bring it back (test `disable_revokes_grants_and_stays_disabled_after_a_refetch_then_enable_restores`).
`komainu client delete` is a soft delete that frees the URL only after the cleanup job purges the
row, so the client cannot be created again until then (tests
`deleted_metadata_document_client_cannot_be_used_until_purged`,
`deleted_metadata_document_client_is_recreated_after_the_deleted_client_purge`). To block a URL,
use `disable`.

### Known limits

1. `client_id_host` on the consent and login screens is the host without the port; the redirect
   host has the port. Two URLs that differ only in the port look the same.
2. A program that embeds komainu without the `reqwest` feature must pass a fetcher to turn the
   feature on; otherwise `KomainuBuilder::build` returns
   `BuildError::MissingMetadataDocumentFetcher`. A program that builds `komainu_http::AppState`
   itself decides the advertisement with `AppState::with_client_metadata_document`, and must pass
   `true` only when its resolver has a fetcher.
3. `allowed_scopes = []` in `[client_metadata_document]` means all defined scopes; in
   `[registration]` leaving the key out means all.
4. Access tokens that were already issued to a CIMD client stay valid until they expire after the
   feature is turned off.
5. Turning the feature off makes stored CIMD clients unknown. Nothing is revoked or deleted (test
   `stored_clients_are_unusable_when_the_policy_is_disabled`). A `ClientMetadataDocumentResolver`
   with no fetcher behaves the same (test `stored_clients_are_unusable_without_a_fetcher`);
   `KomainuBuilder` refuses an enabled policy without a fetcher (note 2).
6. At `/token`, when credentials are presented and the document fails for good, the failure is
   audited as `client.authentication_failed` without a reason, like an unknown client. On the
   assertion path (`private_key_jwt`) the reason is `metadata_document_rejected` (test
   `assertion_path_terminal_failure_audits_metadata_document_rejected`).
7. A client that is outside `allowed_hosts` after it was stored writes a
   `client.metadata_invalidated` audit event on every request, even when it has no grants.
8. The checks against the issuer, the trusted issuer IDs and the audiences compare raw strings
   with no normalization, as the draft's simple string comparison says.
9. The resolver writes no `tracing` log (the application crate has no `tracing` dependency).
   Observability is the audit log and the cleanup metric `komainu_cleanup_deleted_total`
   (`kind="unused_metadata_document_clients"`).
