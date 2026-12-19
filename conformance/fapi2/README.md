# FAPI 2.0 conformance environment

Scripts and configuration that run five OpenID Foundation test plans against `komainu serve` and the `fapi_resource_server` example in Docker. All use plain OAuth and plain FAPI:

| Plan | Suite plan | Client authentication | Sender constraint |
|---|---|---|---|
| `security-profile` | `fapi2-security-profile-final-test-plan` | `private_key_jwt` | DPoP |
| `security-profile-mtls` | `fapi2-security-profile-final-test-plan` | `mtls` (`tls_client_auth`) | mTLS |
| `security-profile-private-key-jwt-mtls` | `fapi2-security-profile-final-test-plan` | `private_key_jwt` | mTLS |
| `security-profile-mtls-dpop` | `fapi2-security-profile-final-test-plan` | `mtls` (`self_signed_tls_client_auth`) | DPoP |
| `message-signing` | `fapi2-message-signing-final-test-plan` | `private_key_jwt` | DPoP, with signed Request Objects (JAR) and signed responses (JARM) |

Run `conformance/fapi2/run.sh [PLAN|all]...`; without an argument it runs all five, always in the order of the table. A failed plan does not stop the next one, and the exit status is 1 if any plan failed. Stop a run left by `--keep` with `run.sh --down`.
Generated files (keys, certificates, results) go to `.work/`, which is ignored by git; each plan writes `.work/results/<plan>.log` and `.work/results/<plan>/`.
Caddy serves two hosts: `komainu.test` never asks for a client certificate, and `mtls.komainu.test` does (the suite uses it for the mTLS endpoints and, with `sender_constrain=mtls`, for the resource). Caddy passes the certificate to komainu and the resource server in `Client-Cert`.
`plans/fapi2.json` is the one suite configuration template; `run.sh` fills in the client ids (`komainu-fapi2-{1,2}`, `komainu-fapi2-mtls-{1,2}`, `komainu-fapi2-pkjwt-mtls-{1,2}`, `komainu-fapi2-mtls-dpop-{1,2}` and `komainu-fapi2-ms-{1,2}`), the resource URL, the client certificates and the description for each plan.
See [docs/conformance/fapi2.md](../../docs/conformance/fapi2.md) for the full procedure.

`expected-skips.<plan>.json` (one per plan) and `expected-failures.json` list the skips, failures and warnings that are expected; `run.sh` passes them to the suite's `run-test-plan.py` by default (`EXPECTED_SKIPS`, `EXPECTED_FAILURES`).
The skips are per plan because the suite fails on an entry that no module used. If you set `EXPECTED_SKIPS`, the same file is used for every plan that runs, so select one plan then.
