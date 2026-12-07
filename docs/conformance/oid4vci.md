# OpenID4VCI conformance tests

`komainu-server` can be tested with the OpenID Foundation conformance suite, plan
`oid4vci-1_0-issuer-haip-test-plan` (OpenID4VCI 1.0 issuer with the HAIP profile). The suite plays
the wallet: it registers as a client, authenticates with a Wallet Attestation, uses DPoP and
requests Credentials.

## What can be tested

| Plan (`run.sh` argument) | Format | Flow |
|---|---|---|
| `haip-sdjwt-wallet` | SD-JWT VC (`dc+sd-jwt`) | wallet initiated |
| `haip-sdjwt-issuer` | SD-JWT VC | issuer initiated (Credential Offer, `issuer_state`) |
| `haip-mdoc-wallet` | mdoc (`mso_mdoc`) | wallet initiated |
| `haip-mdoc-issuer` | mdoc | issuer initiated |

Fixed variants: `fapi_profile=vci_haip`, `client_auth_type=client_attestation`,
`vci_grant_type=authorization_code`, DPoP. The plan itself runs its modules with plain and with
encrypted Credential Requests and Responses, so komainu is configured with both.

## Run it locally

You need Docker (with Compose), `python3`, `openssl`, `git`, `curl` and a built komainu
(`cargo build --release -p komainu-server`; `run.sh` builds it when it is missing).

```sh
conformance/vci/run.sh haip-sdjwt-wallet      # or haip-sdjwt-issuer, haip-mdoc-wallet, haip-mdoc-issuer, all
```

`run.sh` starts the suite (pinned in `conformance/vci/versions.env`), Postgres, komainu and a TLS
proxy for `https://komainu.test` in Docker, creates a test PKI under `conformance/vci/.work/pki`
(keys never leave this ignored directory), prepares komainu with its own CLI (user, clients, issuer
keys, claims) and runs the plan with the suite's `run-test-plan.py`. The komainu binary comes from
`KOMAINU_BIN` (default `target/release/komainu`) and runs in `RUNTIME_IMAGE` (default
`ubuntu:24.04`; its glibc must be as new as the build host's). Exit status: `0` no unexpected failure, warning or skip,
`1` `run-test-plan.py` reported a failure, warning or skip that the expected files do not list (or
an expected entry that did not happen), `2` the environment failed.

`run.sh` passes two expected files to `run-test-plan.py`: `conformance/vci/expected-skips.json`
(`--expected-skips-file`) and `conformance/vci/expected-failures.json` (`--expected-failures-file`,
for failures and warnings). Both are JSON arrays; each entry selects a module with `test-name`,
`variant` and `configuration-filename` and carries a `comment` that says why the result is expected.
An entry for a failure or warning also has `current-block`, `condition` (the condition's class name)
and `expected-result` (`failure` or `warning`).
Set `EXPECTED_FAILURES` or `EXPECTED_SKIPS` to another file to use it, or to an empty string to pass
none. The first two lines of `<plan>.log` show what was passed. Add an entry only for a result that
is komainu's intended behavior and happens in all four plans; leave real failures out so that they
stay visible.

The test PKI sets the `notBefore` of the issuing CA and of the leaf certificates (document signer,
SD-JWT VC signer, status list signer) two days back. komainu moves the issuance time of a Credential
back by up to 24 hours at random but never before the `notBefore` of the signing certificate, so a
certificate made at the start of the run would squeeze that window to a few minutes or less.

The test clients show the consent screen (`run.sh` does not pass `--skip-consent`). komainu
remembers a consent per user and client, so the consent screen for alice appears only the first time
alice requests, for a client, a scope not yet consented to. The database is kept between the plans of
one `run.sh all`, so the screen appears only in the first plan of each format. `run.sh` also creates the user
`bob`, who denies consent in `fapi2-security-profile-final-user-rejects-authentication`. The
`override` in `conformance/vci/plans/haip.json` replaces the scripted browser per module: it denies
consent with `bob`, it captures komainu's `request_uri` error page in the modules that expect one,
and in `fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`
it only opens the login page on the first visit without signing in.
A module that captured an error page ends with `REVIEW`, which `run-test-plan.py` does not count as
unexpected.

Results are in `conformance/vci/.work/results/`: `<plan>.log` (the summary list), the
exported logs of each module, and `compose.log` (komainu, suite and proxy logs). Use `--keep` to
leave the containers running and `conformance/vci/run.sh --down` to remove them.

`run.sh` also builds the CRL of the test PKI's issuing CA on every run, and Caddy serves it at
`http://komainu.test/crl/iaca.crl` (the CRL distribution point of the document signer and other
certificates). To count the results, run `python3 -I conformance/vci/lib/conditions.py <zip>...` on
the exported log zips; it prints the number of FAILURE and WARNING conditions per `(result, src)`.

For the issuer-initiated plans, `lib/deliver_offers.py` waits for a test module to ask for a
Credential Offer, runs `komainu credential-offer create` and sends the offer to the module.
Set `OFFER_BY_REFERENCE=1` to hand over `credential_offer_uri` offers.

## Run it against the public suite

1. Run komainu at a public HTTPS URL with the same settings as `conformance/vci/komainu.toml`
   (`[credential_issuer]` with the configurations, `[wallet_attestation]`, `[dpop]`).
2. Register the wallet client with the redirect URI
   `https://www.certification.openid.net/test/a/<alias>/callback` and also with
   `https://www.certification.openid.net/test/a/<alias>/callback?dummy1=lorem&dummy2=ipsum` (the
   suite adds a query to the redirect URI it sends in the pushed authorization request),
   `attest_jwt_client_auth`, `--dpop-bound-access-tokens true`, the grants
   `--grant-type authorization_code --grant-type refresh_token` (the suite's refresh token module
   needs a refresh token) and `--access-token-audience <public_base_url>/credential`.
3. Write the suite configuration like `conformance/vci/plans/haip.json` (the `@name@` marks are
   filled by `lib/render.py`), with your client IDs and keys.
4. If you issue mdoc, serve the issuing CA's CRL at the CRL distribution point of the document
   signer certificate: a DER CRL (`application/pkix-crl`, ISO/IEC 18013-5 Table B.10) whose
   `nextUpdate` is at most 90 days ahead. Give the signing certificates a `notBefore` at least the
   randomization window of the issuance time (24 hours by default) before the issuance, and give the mDL all mandatory
   data elements of ISO/IEC 18013-5 Table 20 (`conformance/vci/claims/mdoc.json`).
5. For issuer-initiated plans, make an offer with `komainu credential-offer create` when the module
   waits and open it at the module's `credential_offer` URL.
6. The public suite calls your server from `35.196.44.185`; allow it.
7. Register the clients so that it shows the consent screen (no `--skip-consent`) and prepare a user
   who has not consented to any client yet. Some modules need manual steps in the public suite,
   because its scripted browser is not used there:
   - `fapi2-security-profile-final-user-rejects-authentication`: clear komainu's cookies (this ends
     the login session), sign in as that user and deny consent for both clients. For the second
     client, only the consent screen appears, not the login page.
   - `fapi2-security-profile-final-par-attempt-reuse-request_uri` (second visit),
     `fapi2-security-profile-final-par-attempt-to-use-expired-request_uri` and
     `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client`: komainu
     shows an error page; upload its screenshot from the log screen.
   - `fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`:
     clear komainu's cookies first. On the first visit only open the login page and do not sign in;
     sign in on the second visit. Until [#202](https://github.com/ryoshrimp/komainu/issues/202) is
     fixed, the second visit shows the error page; upload its screenshot (the suite asks for it: "The
     login page should be shown, if not upload a screenshot of the error page."). Until then this
     module does not pass in the public suite either, so it cannot meet the certification condition
     below.
8. Certification requires that no module ends with result `FAILED` or status `INTERRUPTED` (PASSED,
   REVIEW, WARNING and SKIPPED are accepted). The `REVIEW` of a local run is a page that the script
   captured; for certification, upload the real screens in the public suite.

## CI

`.github/workflows/conformance-vci.yml` runs `run.sh` from the Actions tab ("Run workflow", pick a
plan, `all` by default) and every Monday at 03:00 UTC (all four plans). Each plan runs as its own job
(`fail-fast: false`). It is not a required check. The results are uploaded as one artifact per plan.
A job fails only for results that `expected-skips.json` and `expected-failures.json` do not list.
`fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`
fails until [#202](https://github.com/ryoshrimp/komainu/issues/202) is fixed, so every job is red.

## Known failures

Suite `release-v5.3.5`, all four plans, 63 modules each.

Before the scripted browser was changed (CI run
[47740920605](https://github.com/ryoshrimp/komainu/actions/runs/47740920605), `develop` at `2d183a4`,
2026-12-07 UTC): 57 passed (including `fapi2-security-profile-final-refresh-token`, which confirms the
fix of [#200](https://github.com/ryoshrimp/komainu/issues/200)), 1 skipped as expected
(`oid4vci-1_0-issuer-metadata-test-signed`, because komainu serves unsigned issuer metadata:
`signed_metadata` is optional and not implemented), 5 failed in all four plans:

- `fapi2-security-profile-final-user-rejects-authentication`: the script could not deny consent, so a
  code came back (`EnsureErrorFromAuthorizationEndpointResponse` and
  `ExpectAccessDeniedErrorFromAuthorizationEndpointDueToUserRejectingRequest` failed,
  `CheckForUnexpectedParametersInErrorResponseFromAuthorizationEndpoint` warned, for two clients).
- `fapi2-security-profile-final-par-attempt-reuse-request_uri`,
  `fapi2-security-profile-final-par-attempt-to-use-expired-request_uri` and
  `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client`: komainu's error
  page never reaches the callback, so the module timed out in `Verify Complete` (`INTERRUPTED`).
- `fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`: the
  script signed in on the first visit ("The user was authenticated on the initial visit", `INTERRUPTED`).

After the change (local run of `conformance/vci/run.sh all` on 2026-12-07 UTC, this branch, exit
status 1):

| Plan | PASSED | REVIEW | SKIPPED | FAILED |
|---|---|---|---|---|
| `haip-sdjwt-wallet` | 58 | 3 | 1 | 1 |
| `haip-sdjwt-issuer` | 58 | 3 | 1 | 1 |
| `haip-mdoc-wallet` | 58 | 3 | 1 | 1 |
| `haip-mdoc-issuer` | 58 | 3 | 1 | 1 |

- `fapi2-security-profile-final-user-rejects-authentication` passes (`bob` denies consent for both
  clients).
- `REVIEW` (the script captured komainu's `request_uri` error page):
  `fapi2-security-profile-final-par-attempt-reuse-request_uri`,
  `fapi2-security-profile-final-par-attempt-to-use-expired-request_uri`,
  `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client`.
- `SKIPPED` as expected: `oid4vci-1_0-issuer-metadata-test-signed`.
- `FAILED` (status `INTERRUPTED`):
  `fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds`.
  The module opens the authorization URL again after the first visit and expects it to work, but
  komainu consumes the `request_uri` when `/authorize` loads, so the second visit shows the error
  page and the script's `Allow` task finds no approve button. FAPI 2.0 Security Profile 5.3.2.2
  Note 3 recommends that an authorization server that enforces one-time use of `request_uri` values
  does so at the point of authorization, not when the authorization page loads; komainu deviates,
  tracked in
  [#202](https://github.com/ryoshrimp/komainu/issues/202). It is not in `expected-failures.json` on
  purpose, so it stays visible.
