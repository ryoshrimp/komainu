# FAPI 2.0 Security Profile conformance tests

`komainu-server` can be tested with the OpenID Foundation conformance suite, plan
`fapi2-security-profile-final-test-plan` (FAPI 2.0 Security Profile, authorization server). The
suite plays the FAPI client: it pushes authorization requests, signs in, exchanges the code with a
DPoP proof and calls a protected resource. komainu-server is the authorization server, and the
`fapi_resource_server` example of `komainu-resource-server` is the resource server.

## What can be tested

One plan, with these variants: `openid=plain_oauth`, `client_auth_type=private_key_jwt`,
`sender_constrain=dpop`, `fapi_profile=plain_fapi`. The plan fixes `fapi_request_method=unsigned`
and `fapi_response_mode=plain_response`. komainu does not support mutual TLS or OpenID Connect, so
the `mtls` and `openid_connect` variants are not run. The Message Signing plans (JAR and JARM) are
not run yet either.

Certification with the public suite is out of scope; the environment runs locally and in CI only.

## Run it locally

You need Docker (with Compose), `python3`, `openssl`, `git`, `curl` and a Rust toolchain. `run.sh`
builds komainu (`cargo build --release -p komainu-server`) and the resource server
(`cargo build --release -p komainu-resource-server --features introspection,dpop --example fapi_resource_server`)
when they are missing.

```sh
conformance/fapi2/run.sh          # --keep leaves the containers running, --down removes them
```

`run.sh` starts the suite (pinned in `conformance/common/versions.env`, the same version as the
[OpenID4VCI environment](oid4vci.md)), Postgres, komainu, the resource server and a TLS proxy for
`https://komainu.test` in Docker. It creates a test PKI under `conformance/fapi2/.work/pki` (keys
never leave this ignored directory), prepares komainu with its own CLI and runs the plan with the
suite's `run-test-plan.py`. Environment variables: `KOMAINU_BIN` (default `target/release/komainu`),
`RS_BIN` (default `target/release/examples/fapi_resource_server`), `RUNTIME_IMAGE` (default
`ubuntu:24.04`; its glibc must be as new as the build host's), and `EXPECTED_FAILURES` and
`EXPECTED_SKIPS` to use other expected files (an empty string passes none). Exit status: `0` no
unexpected failure, warning or skip, `1` `run-test-plan.py` reported a result that the expected
files do not list (or an expected entry that did not happen), `2` the environment failed.

The proxy sends `https://komainu.test/resource` to the resource server and everything else to
komainu. The resource server asks komainu to introspect the access token on every request and
requires DPoP. The resource server shares the network namespace of the komainu container, so it
reaches komainu at the loopback address `http://127.0.0.1:8080/introspect`.

The test clients (`komainu-fapi2-1` and `komainu-fapi2-2`, for the suite's `client` and `client2`)
have `security_profile = "fapi2"`: confidential, `private_key_jwt` with ES256, DPoP-bound tokens and
PAR required. They show the consent screen. `run.sh` also creates the users `alice` and `bob`; `bob`
denies consent in `fapi2-security-profile-final-user-rejects-authentication`. The `override` in
`conformance/fapi2/plans/fapi2.json` replaces the scripted browser for five modules (the same ones
as in the OpenID4VCI plans). A module that captured komainu's error page ends with `REVIEW`, which
`run-test-plan.py` does not count as unexpected.

Results are in `conformance/fapi2/.work/results/`: `fapi2.log` (the summary list), the export of the
plan in `fapi2/` (one zip with the logs of all modules), `compose-up.log` (the start of the containers)
and `compose.log` (their logs). To count the failures and warnings per
condition, run `python3 -I conformance/common/lib/conditions.py <zip>...` on the exported zips.

`run.sh` passes `conformance/fapi2/expected-skips.json` (`--expected-skips-file`) and
`conformance/fapi2/expected-failures.json` (`--expected-failures-file`). The format is the same as
described in [oid4vci.md](oid4vci.md#run-it-locally). Add an entry only for a result that is
komainu's intended behavior; leave real failures out so that they stay visible.

## CI

`.github/workflows/conformance-fapi2.yml` runs `run.sh` from the Actions tab ("Run workflow") and
every Monday at 04:00 UTC. It builds komainu and the example, runs the plan, and uploads
`conformance/fapi2/.work/results` as the artifact `conformance-fapi2` (also when the run fails). It
is not a required check and does not run on pull requests. A job fails only for results that the
expected files do not list.

## Known failures

None. Suite `release-v5.3.5`, local run of `conformance/fapi2/run.sh` on 2026-12-11 UTC (exit status 0): 47 modules
(the suite's summary line says "ran 48 test modules"), 42 `PASSED`, 3 `REVIEW`, 2 `SKIPPED` as
expected, no `FAILED` or `WARNING`. No Issue was needed.

`SKIPPED` as expected (`expected-skips.json`, with the reasons in its `comment`):

- `fapi2-security-profile-final-ensure-holder-of-key-required-at-non-alias-token-endpoint`: this
  variant never uses a TLS client certificate at the token endpoint, so the suite skips it. The skip
  stays after komainu supports mutual TLS.
- `fapi2-security-profile-final-ensure-signed-client-assertion-with-RS256-fails`: the suite runs it
  only when the client key is PS256. komainu supports ES256 only for FAPI clients, so the test
  clients use ES256. The refusal of RS256 is covered by the test `a_fapi_client_cannot_present_an_rs256_assertion`
  (`crates/application/tests/token.rs`); see
  [the checklist](../security/fapi2-security-profile.md).

`REVIEW` (the script captured komainu's error page for the `request_uri`):

- `fapi2-security-profile-final-par-attempt-reuse-request_uri`
- `fapi2-security-profile-final-par-attempt-to-use-expired-request_uri`
- `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client`
