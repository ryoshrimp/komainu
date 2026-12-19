# FAPI 2.0 conformance environment

Scripts and configuration that run two OpenID Foundation test plans against `komainu serve` and the `fapi_resource_server` example in Docker:

- `security-profile`: `fapi2-security-profile-final-test-plan` (private_key_jwt, DPoP, plain OAuth, plain FAPI).
- `message-signing`: `fapi2-message-signing-final-test-plan` (the same variants, with signed Request Objects (JAR) and signed responses (JARM)).

Run `conformance/fapi2/run.sh [security-profile|message-signing|all]`; without an argument it runs both, always in that order. A failed plan does not stop the next one, and the exit status is 1 if any plan failed.
Generated files (keys, certificates, results) go to `.work/`, which is ignored by git; each plan writes `.work/results/<plan>.log` and `.work/results/<plan>/`.
`plans/fapi2.json` is the one suite configuration template; `run.sh` fills in the client ids (`komainu-fapi2-{1,2}` and `komainu-fapi2-ms-{1,2}`) and the description for each plan.
See [docs/conformance/fapi2.md](../../docs/conformance/fapi2.md) for the full procedure.

`expected-skips.security-profile.json`, `expected-skips.message-signing.json` and `expected-failures.json` list the skips, failures and warnings that are expected; `run.sh` passes them to the suite's `run-test-plan.py` by default (`EXPECTED_SKIPS`, `EXPECTED_FAILURES`).
The skips are per plan because the suite fails on an entry that no module used. If you set `EXPECTED_SKIPS`, the same file is used for every plan that runs, so select one plan then.
