# OpenID4VCI conformance environment

Scripts and configuration that run the OpenID Foundation `oid4vci-1_0-issuer-haip-test-plan` against `komainu serve` in Docker.
Run `conformance/vci/run.sh <plan>` (for example `haip-sdjwt-wallet`). Generated files (keys, certificates, results) go to `.work/`, which is ignored by git.
See [docs/conformance/oid4vci.md](../../docs/conformance/oid4vci.md) for the full procedure.
`expected-skips.json` and `expected-failures.json` list the skips, failures and warnings that are expected; `run.sh` passes them to the suite's `run-test-plan.py` by default (`EXPECTED_SKIPS`, `EXPECTED_FAILURES`).
