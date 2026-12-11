# FAPI 2.0 conformance environment

Scripts and configuration that run the OpenID Foundation `fapi2-security-profile-final-test-plan` against `komainu serve` and the `fapi_resource_server` example in Docker.
Run `conformance/fapi2/run.sh`. Generated files (keys, certificates, results) go to `.work/`, which is ignored by git.
See [docs/conformance/fapi2.md](../../docs/conformance/fapi2.md) for the full procedure.
`expected-skips.json` and `expected-failures.json` list the skips, failures and warnings that are expected; `run.sh` passes them to the suite's `run-test-plan.py` by default (`EXPECTED_SKIPS`, `EXPECTED_FAILURES`).
