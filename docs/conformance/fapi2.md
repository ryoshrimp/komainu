# FAPI 2.0 conformance tests

`komainu-server` can be tested with the OpenID Foundation conformance suite, with two plans for an
authorization server: `fapi2-security-profile-final-test-plan` (FAPI 2.0 Security Profile) and
`fapi2-message-signing-final-test-plan` (FAPI 2.0 Message Signing). The suite plays the FAPI client:
it pushes authorization requests, signs in, exchanges the code with a DPoP proof and calls a
protected resource. komainu-server is the authorization server, and the `fapi_resource_server`
example of `komainu-resource-server` is the resource server.

## What can be tested

Both plans use these variants: `openid=plain_oauth`, `client_auth_type=private_key_jwt`,
`sender_constrain=dpop`, `fapi_profile=plain_fapi`.

| Name for `run.sh` | Plan | Other variants |
|---|---|---|
| `security-profile` | `fapi2-security-profile-final-test-plan` | `fapi_request_method=unsigned` and `fapi_response_mode=plain_response` (fixed by the plan) |
| `message-signing` | `fapi2-message-signing-final-test-plan` | `fapi_request_method=signed_non_repudiation` (signed Request Objects, JAR) and `fapi_response_mode=jarm` (signed authorization responses) |

The Message Signing plan runs JAR and JARM together in one plan, so one run checks both. It does not
check signed introspection responses (RFC 9701); the suite has no module for them in this plan.

These variants are not run:

- `sender_constrain=mtls`: komainu does not support certificate-bound access tokens yet (#40).
- `client_auth_type=mtls`: komainu supports it, but the TLS proxy and the test PKI of this
  environment do not handle client certificates.
- `openid_connect`: komainu does not support OpenID Connect.
- `authorization_request_type=rar` and `grant_management=enabled`.

Certification with the public suite is out of scope; the environment runs locally and in CI only.

## Run it locally

You need Docker (with Compose), `python3`, `openssl`, `git`, `curl` and a Rust toolchain. `run.sh`
builds komainu (`cargo build --release -p komainu-server`) and the resource server
(`cargo build --release -p komainu-resource-server --features introspection,dpop --example fapi_resource_server`)
when they are missing.

```sh
conformance/fapi2/run.sh                   # both plans, security-profile first
conformance/fapi2/run.sh message-signing   # one plan (security-profile, message-signing or all)
```

`run.sh [security-profile|message-signing|all]... [--keep|--down]`: `--keep` leaves the containers
running, `--down` removes them (and ignores the plan names). You can give several plan names.
Without a plan name it runs `all`. An unknown name prints the usage and exits with `2`. `run.sh`
runs the selected plans one after the other, always in the order above. A failed plan does not
stop the next one.

`run.sh` starts the suite (pinned in `conformance/common/versions.env`, the same version as the
[OpenID4VCI environment](oid4vci.md)), Postgres, komainu, the resource server and a TLS proxy for
`https://komainu.test` in Docker. It creates a test PKI under `conformance/fapi2/.work/pki` (keys
never leave this ignored directory), prepares komainu with its own CLI and runs the selected plans
with the suite's `run-test-plan.py`. Environment variables: `KOMAINU_BIN` (default
`target/release/komainu`), `RS_BIN` (default `target/release/examples/fapi_resource_server`),
`RUNTIME_IMAGE` (default `ubuntu:24.04`; its glibc must be as new as the build host's), and
`EXPECTED_FAILURES` and `EXPECTED_SKIPS` to use other expected files (an empty string passes none).
A file that you set is used for every plan that runs. The suite fails on an entry that no module
used, so if the file has an entry for only one of the plans, select that plan. Exit status: `0` no
unexpected failure, warning or skip in any plan, `1` `run-test-plan.py` reported a result that the
expected files do not list (or an expected entry that did not happen) in at least one plan, `2` the
environment failed or the argument is unknown.

The proxy sends `https://komainu.test/resource` to the resource server and everything else to
komainu. The resource server asks komainu to introspect the access token on every request and
requires DPoP. The resource server shares the network namespace of the komainu container, so it
reaches komainu at the loopback address `http://127.0.0.1:8080/introspect`.

Each plan has its own pair of test clients (the suite's `client` and `client2`); `run.sh` creates all
four whichever plan you select. They have `security_profile = "fapi2"`: confidential,
`private_key_jwt` with ES256, DPoP-bound tokens and PAR required. They show the consent screen. The
keys and the suite alias are shared, because the plans do not run at the same time.

| Plan | Clients | Extra settings |
|---|---|---|
| `security-profile` | `komainu-fapi2-1`, `komainu-fapi2-2` | none |
| `message-signing` | `komainu-fapi2-ms-1`, `komainu-fapi2-ms-2` | `--require-signed-request-object --response-mode jwt` |

The Message Signing clients need signed Request Objects and take only signed responses, so they
cannot be used for the Security Profile plan, which sends unsigned requests and takes plain
responses.

`run.sh` also creates the users `alice` and `bob`; `bob` denies consent in
`fapi2-security-profile-final-user-rejects-authentication`. The `override` in
`conformance/fapi2/plans/fapi2.json` (the one template for both plans) replaces the scripted
browser for five modules (the same ones as in the OpenID4VCI plans; the module names are the same
in both plans). A module that captured komainu's error page ends with `REVIEW`, which
`run-test-plan.py` does not count as unexpected.

Results are in `conformance/fapi2/.work/results/`: for each plan `<plan>.log` (the summary list) and
`<plan>/` (the export of the plan, one zip with the logs of all modules), and `compose-up.log`
(the start of the containers) and `compose.log` (their logs). To count the failures and warnings
per condition, run `python3 -I conformance/common/lib/conditions.py <zip>...` on the exported zips.

`run.sh` passes `conformance/fapi2/expected-skips.<plan>.json` (`--expected-skips-file`) and
`conformance/fapi2/expected-failures.json` (`--expected-failures-file`). The format is the same as
described in [oid4vci.md](oid4vci.md#run-it-locally). Add an entry only for a result that is
komainu's intended behavior; leave real failures out so that they stay visible. The skips are in one
file per plan, because the suite fails on an entry that no module used.

## CI

`.github/workflows/conformance-fapi2.yml` runs `run.sh` from the Actions tab ("Run workflow") and
every Monday at 04:00 UTC. It has one job per plan (a matrix over `security-profile` and
`message-signing`, with `fail-fast: false`, so a failure in one plan does not stop the other). Each
job builds komainu and the example, runs its plan, and uploads `conformance/fapi2/.work/results` as
the artifact `conformance-fapi2-<plan>` (also when the run fails). It is not a required check and
does not run on pull requests. A job fails only for results that the expected files do not list. The
Security Profile plan ran in GitHub Actions (the earlier one-job workflow, on 2026-12-14, and it
passed). The Message Signing plan and the one-job-per-plan workflow have not run there yet.

## Known failures

None. Suite `release-v5.3.5`, local run of `conformance/fapi2/run.sh all` on 2026-12-19 (12:53 to
12:59 UTC, exit status 0). No Issue was needed for either plan.

| Plan | Modules | `PASSED` | `REVIEW` | `SKIPPED` as expected | `FAILED` and `WARNING` |
|---|---|---|---|---|---|
| `security-profile` | 47 | 42 | 3 | 2 | 0 |
| `message-signing` | 61 | 55 | 3 | 3 | 0 |

In both plans the suite's summary line counts one module more than ran ("ran 48 test modules" for
`security-profile`, "ran 62 test modules" for `message-signing`).

`SKIPPED` as expected (`expected-skips.<plan>.json`, with the reasons in its `comment`). The first
two are in both files; the third is only in `expected-skips.message-signing.json`:

- `fapi2-security-profile-final-ensure-holder-of-key-required-at-non-alias-token-endpoint`: this
  variant never uses a TLS client certificate at the token endpoint, so the suite skips it. The skip
  does not depend on komainu's mutual TLS support.
- `fapi2-security-profile-final-ensure-signed-client-assertion-with-RS256-fails`: the suite runs it
  only when the client key is PS256. komainu supports ES256 only for FAPI clients, so the test
  clients use ES256. The refusal of RS256 is covered by the test `a_fapi_client_cannot_present_an_rs256_assertion`
  (`crates/application/tests/token.rs`); see
  [the checklist](../security/fapi2-security-profile.md).
- `fapi2-security-profile-final-ensure-signed-request-object-with-RS256-fails` (Message Signing
  only): the suite runs it only when the client key is PS256, for the same reason. The refusal of
  an RS256 Request Object is covered by `fapi2_clients_take_es256_only_and_no_key_is_fetched`
  (`crates/application/tests/pushed_authorization.rs`) and `row_3_alg_none_and_fapi2_rs256`
  (`crates/application/src/authorization/request_object.rs`); see
  [the checklist](../security/fapi2-message-signing.md).

`REVIEW` (the script captured komainu's error page for the `request_uri`), the same three modules in
both plans:

- `fapi2-security-profile-final-par-attempt-reuse-request_uri`
- `fapi2-security-profile-final-par-attempt-to-use-expired-request_uri`
- `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client`
