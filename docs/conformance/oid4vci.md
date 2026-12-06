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
`ubuntu:24.04`; its glibc must be as new as the build host's). Exit status: `0` no module failed,
`1` `run-test-plan.py` reported failures (unexpected failures, warnings or skips), `2` the
environment failed.

Results are in `conformance/vci/.work/results/`: `<plan>.log` (the summary list), the
exported logs of each module, and `compose.log` (komainu, suite and proxy logs). Use `--keep` to
leave the containers running and `conformance/vci/run.sh --down` to remove them.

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
   `attest_jwt_client_auth`, `--dpop-bound-access-tokens true` and
   `--access-token-audience <public_base_url>/credential`.
3. Write the suite configuration like `conformance/vci/plans/haip.json` (the `@name@` marks are
   filled by `lib/render.py`), with your client IDs and keys.
4. For issuer-initiated plans, make an offer with `komainu credential-offer create` when the module
   waits and open it at the module's `credential_offer` URL.
5. The public suite calls your server from `35.196.44.185`; allow it.

## CI

`.github/workflows/conformance-vci.yml` runs `run.sh` from the Actions tab ("Run workflow", pick a
plan, `all` by default) and every Monday at 03:00 UTC (all four plans). Each plan runs as its own job
(`fail-fast: false`). It is not a required check. The results are uploaded as one artifact per plan.

## Known failures

First local runs against suite `release-v5.3.5`. None of these are filed as issues yet; they are
listed here until they are.

### `haip-sdjwt-wallet` (63 modules: 53 passed, 2 skipped, 8 failed)

Likely komainu behavior to review:

- `oid4vci-1_0-issuer-batch-issuance`: the credentials of a batch share an identical, precise `iat`,
  so the suite's time-claim linkability check fails.
- `oid4vci-1_0-issuer-happy-flow` (encrypted variant): the suite adds `zip=DEF` to
  `credential_response_encryption` and komainu answers `invalid_encryption_parameters`.
- `fapi2-security-profile-final-ensure-pkce-code-verifier-required`: the token endpoint returns
  `invalid_request` where the suite expects `invalid_grant`. Fixed since this run: komainu now returns
  `invalid_grant` (not re-run yet).

Limits of the scripted browser (not expected to pass unattended):

- `fapi2-security-profile-final-user-rejects-authentication` needs a user who denies consent.
- The four `fapi2-security-profile-final-par-*request_uri*` modules need login only on the second
  visit, or error pages that never reach the callback.

Skipped or warning, harmless:

- `oid4vci-1_0-issuer-metadata-test-signed` is skipped because komainu serves unsigned issuer
  metadata.
- `fapi2-security-profile-final-refresh-token` warns that no refresh token was issued.

### `haip-sdjwt-issuer`

The plan runs to the end with every offer delivered. It shows the same batch-issuance failure and
linkability warning.

### `haip-mdoc-wallet` and `haip-mdoc-issuer`

The plans run to the end, but nearly every credential-issuing module fails at
`FetchMdocDsCertificateCrl` and `ValidateMdocRevocationListCwtFormat`. This comes from the test
environment, not from komainu: the document signer certificate that `lib/pki.sh` issues names
`http://example.com/komainu-conformance.crl` as its CRL distribution point, which nothing serves, so
the suite cannot fetch a revocation list. The suite wants a CWT identifier list there (ISO/IEC 18013-5
12.3.6.4) signed by the issuing CA. Serving one from the test PKI is not done yet. Whether komainu
should publish such a list itself is a separate question. The other failures are the same as for
SD-JWT VC.
