# FAPI 2.0 conformance tests

`komainu-server` can be tested with the OpenID Foundation conformance suite, with two plans for an
authorization server: `fapi2-security-profile-final-test-plan` (FAPI 2.0 Security Profile) and
`fapi2-message-signing-final-test-plan` (FAPI 2.0 Message Signing). The Security Profile plan runs
with four combinations of client authentication and sender constraint, so there are five runs in all.
The suite plays the FAPI client: it pushes authorization requests, signs in, exchanges the code (with
a DPoP proof, or over mutual TLS) and calls a protected resource. komainu-server is the authorization
server, and the `fapi_resource_server` example of `komainu-resource-server` is the resource server.

## What can be tested

All five runs use `openid=plain_oauth` and `fapi_profile=plain_fapi`. They differ in
`client_auth_type` and `sender_constrain`:

| Name for `run.sh` | Plan | `client_auth_type` | `sender_constrain` | Other variants |
|---|---|---|---|---|
| `security-profile` | `fapi2-security-profile-final-test-plan` | `private_key_jwt` | `dpop` | `fapi_request_method=unsigned` and `fapi_response_mode=plain_response` (fixed by the plan) |
| `security-profile-mtls` | `fapi2-security-profile-final-test-plan` | `mtls` (komainu: `tls_client_auth`) | `mtls` | the same |
| `security-profile-private-key-jwt-mtls` | `fapi2-security-profile-final-test-plan` | `private_key_jwt` | `mtls` | the same |
| `security-profile-mtls-dpop` | `fapi2-security-profile-final-test-plan` | `mtls` (komainu: `self_signed_tls_client_auth`) | `dpop` | the same |
| `message-signing` | `fapi2-message-signing-final-test-plan` | `private_key_jwt` | `dpop` | `fapi_request_method=signed_non_repudiation` (signed Request Objects, JAR) and `fapi_response_mode=jarm` (signed authorization responses) |

The suite does not tell the two mutual TLS authentication methods apart, so the plans share them out:
the CA-issued certificate (`tls_client_auth`) in `security-profile-mtls`, and the registered
self-signed certificate (`self_signed_tls_client_auth`) in `security-profile-mtls-dpop`.

The Message Signing plan runs JAR and JARM together in one plan, so one run checks both. It does not
check signed introspection responses (RFC 9701); the suite has no module for them in this plan. The resource server of this plan asks for them anyway (see below).

These variants are not run:

- Message Signing with `client_auth_type=mtls` or `sender_constrain=mtls`: the JAR and JARM checks do
  not depend on either, and the three Security Profile runs with mutual TLS already cover them.
- The same combination twice, once with `tls_client_auth` and once with `self_signed_tls_client_auth`.
- `openid_connect`: komainu does not support OpenID Connect.
- `authorization_request_type=rar` and `grant_management=enabled`.

Certification with the public suite is out of scope; the environment runs locally and in CI only.

## Run it locally

You need Docker (with Compose), `python3`, `openssl`, `git`, `curl` and a Rust toolchain. `run.sh`
builds komainu (`cargo build --release -p komainu-server`) and the resource server
(`cargo build --release -p komainu-resource-server --features introspection-jwt,dpop,mtls,http-signatures --example fapi_resource_server`)
when they are missing. `run.sh` uses the binaries that exist and does not rebuild them. After you
update the source, build both again (or delete `target/release/komainu` and
`target/release/examples/fapi_resource_server`); an example built without the feature `mtls` does not
work with the mTLS plans, and one built before `introspection-jwt` ignores the settings for signed answers (the `message-signing` plan then runs with JSON).

The example can also verify HTTP message signatures (RFC 9421) when `RS_SIGNATURE_CLIENTS` and
`RS_SIGNATURE_KEY` are set. The conformance environment sets neither, so no plan uses HTTP signatures
(the feature `http-signatures` is only needed to build the example).

```sh
conformance/fapi2/run.sh                   # all five plans, about 14 minutes
conformance/fapi2/run.sh message-signing   # one plan, about 2.5 minutes
```

`run.sh [security-profile|security-profile-mtls|security-profile-private-key-jwt-mtls|security-profile-mtls-dpop|message-signing|all]... [--keep|--down]`: `--keep` leaves the containers
running, `--down` removes them (and ignores the plan names). You can give several plan names.
Without a plan name it runs `all`. An unknown name prints the usage and exits with `2`. `run.sh`
runs the selected plans one after the other, always in the order above. A failed plan does not
stop the next one.

`run.sh` starts the suite (pinned in `conformance/common/versions.env`, the same version as the
[OpenID4VCI environment](oid4vci.md)), Postgres, komainu, the resource server and a TLS proxy for
`https://komainu.test` and `https://mtls.komainu.test` in Docker. It creates a test PKI under `conformance/fapi2/.work/pki` (keys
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

The proxy serves two hosts with the same paths. It sends `/resource*` to the resource server and
everything else to komainu.

| Host | Client certificate | What the proxy sends in `Client-Cert` |
|---|---|---|
| `https://komainu.test` | never asked for | removed (and `Client-Cert-Chain`) |
| `https://mtls.komainu.test` | asked for, not verified (`client_auth { mode request }`; komainu verifies it) | overwritten with the certificate of the connection, `::` when the client sent none (and `Client-Cert-Chain` removed) |

The suite uses `mtls.komainu.test` where it needs a certificate: komainu publishes it as
`mtls_endpoint_aliases` (`[proxy] mtls_base_url` in `komainu.toml`), and the resource URL of the two plans with
`sender_constrain=mtls` is `https://mtls.komainu.test/resource`. The access token
audience stays `https://komainu.test/resource`. Keeping the certificate request off `komainu.test`
(the host of `/authorize`) is the setup that the [operations notes](../getting-started.md#operations-notes)
recommend, and it makes the suite run the module for the token endpoint that is not an alias. One
`komainu.toml` serves all plans, with the CA of the client certificates in
`tls_client_auth_trust_anchors`. The `Client-Cert` headers are trusted only from the private address
ranges of the compose network.

The resource server asks komainu to introspect the access token on every request. It requires DPoP,
unless `RS_TRUSTED_PROXIES` is set (the compose file sets it to the same private ranges); then it
accepts a DPoP-bound token or a certificate-bound token, with the certificate from `Client-Cert`.
Without the variable it keeps requiring DPoP. The resource server shares the network namespace of the
komainu container, so it reaches komainu at the loopback address `http://127.0.0.1:8080/introspect`.

The four `security-profile*` plans use JSON introspection answers. In `message-signing` the resource
server asks for signed JWT answers (RFC 9701; FAPI 2.0 Message Signing §5.5.2) and accepts `ES256` only.
`RS_INTROSPECTION_JWT_ISSUER` (`https://komainu.test`) and `RS_JWKS_URL` turn this on. It takes the keys
from the loopback address `http://127.0.0.1:8080/jwks`, because the CA of `https://komainu.test` is
not trusted inside the resource server container. Before a plan whose format differs from the running
one, `run.sh` recreates only the `resource` container, and saves the log of the old one as
`.work/results/resource-json.log`. The suite does not check the format of the
introspection answers, but a JWT answer that fails verification, or a JSON answer, makes the resource
answer `500`, so the plan fails. The start line of the resource server says `introspection jwt` or
`introspection json`. The log of the last resource server is in `compose.log` (written only without
`--keep`); the log from before the switch to JWT is `resource-json.log`.

Each plan has its own pair of test clients (the suite's `client` and `client2`); `run.sh` creates all
ten whichever plan you select. They have `security_profile = "fapi2"`: confidential, ES256 keys
and PAR required, and they show the consent screen. The keys and the suite alias are shared, because
the plans do not run at the same time. The default binding of the `fapi2` profile follows the
authentication method: certificate-bound tokens for `tls_client_auth` and `self_signed_tls_client_auth`, DPoP-bound
tokens for `private_key_jwt`. Only the clients of `security-profile-private-key-jwt-mtls` and
`security-profile-mtls-dpop` need the other binding, so they set it explicitly.

| Plan | Clients | Extra settings |
|---|---|---|
| `security-profile` | `komainu-fapi2-1`, `komainu-fapi2-2` | `private_key_jwt`, DPoP-bound tokens |
| `security-profile-mtls` | `komainu-fapi2-mtls-1`, `komainu-fapi2-mtls-2` | `tls_client_auth` with the SAN `client<N>.komainu.test`, certificate-bound tokens |
| `security-profile-private-key-jwt-mtls` | `komainu-fapi2-pkjwt-mtls-1`, `komainu-fapi2-pkjwt-mtls-2` | `private_key_jwt`, `--tls-client-certificate-bound-access-tokens true` |
| `security-profile-mtls-dpop` | `komainu-fapi2-mtls-dpop-1`, `komainu-fapi2-mtls-dpop-2` | `self_signed_tls_client_auth` with a registered self-signed certificate, `--dpop-bound-access-tokens true` |
| `message-signing` | `komainu-fapi2-ms-1`, `komainu-fapi2-ms-2` | `private_key_jwt`, DPoP-bound tokens, `--require-signed-request-object --response-mode jwt` |

The Message Signing clients need signed Request Objects and take only signed responses, so they
cannot be used for the Security Profile plans, which send unsigned requests and take plain
responses.

The test PKI has a CA for the client certificates (`.work/pki/client-ca`), two leaves that it issues
(`suite/tls{1,2}`) and two self-signed certificates (`suite/self{1,2}`), all ES256, besides the TLS
certificate of the two hosts. The plan's suite configuration gets the pair that its method needs as
`mtls` and `mtls2`.

`run.sh` also creates the users `alice` and `bob`; `bob` denies consent in
`fapi2-security-profile-final-user-rejects-authentication`. The `override` in
`conformance/fapi2/plans/fapi2.json` (the one template for all plans) replaces the scripted
browser for five modules (the same ones as in the OpenID4VCI plans; the module names are the same
in every plan). A module that captured komainu's error page ends with `REVIEW`, which
`run-test-plan.py` does not count as unexpected.

Results are in `conformance/fapi2/.work/results/`: for each plan `<plan>.log` (the summary list) and
`<plan>/` (the export of the plan, one zip with the logs of all modules), `compose-up.log`
(the start of the containers), `compose.log` (their logs) and `resource-json.log` (the log of the resource
server before it was recreated for `message-signing`). To count the failures and warnings
per condition, run `python3 -I conformance/common/lib/conditions.py <zip>...` on the exported zips.

`run.sh` passes `conformance/fapi2/expected-skips.<plan>.json` (`--expected-skips-file`) and
`conformance/fapi2/expected-failures.json` (`--expected-failures-file`). The format is the same as
described in [oid4vci.md](oid4vci.md#run-it-locally). Add an entry only for a result that is
komainu's intended behavior; leave real failures out so that they stay visible. The skips are in one
file per plan, because the suite fails on an entry that no module used.

## CI

`.github/workflows/conformance-fapi2.yml` runs `run.sh` from the Actions tab ("Run workflow") and
every Monday at 04:00 UTC. It has one job per plan (a matrix over the five plans, with
`fail-fast: false`, so a failure in one plan does not stop the others). Each
job builds komainu and the example, runs its plan, and uploads `conformance/fapi2/.work/results` as
the artifact `conformance-fapi2-<plan>` (also when the run fails). It is not a required check and
does not run on pull requests. A job fails only for results that the expected files do not list. The
five-job workflow was started manually (`workflow_dispatch`) on 2026-12-21 from `develop` (commit `d64be6f`,
[run 50763792822](https://github.com/ryoshrimp/komainu/actions/runs/50763792822)): all five jobs
succeeded, in about five and a half minutes (08:50 to 08:55 UTC). The logs in its artifacts give the same
counts as the table below (modules, `PASSED`, `REVIEW`, `SKIPPED`, no failure and no warning in any plan). The
`message-signing` plan ran against a resource server with `introspection jwt`, and the other four plans
ran against one with `introspection json`.

## Known failures

None. Suite `release-v5.3.5`, local run of `conformance/fapi2/run.sh all` on 2026-12-19 (15:45 to
15:58 UTC, exit status 0, about 14 minutes in all and about 2.5 minutes per plan). No Issue was
needed for any plan.

| Plan | Modules | `PASSED` | `REVIEW` | `SKIPPED` as expected | `FAILED` and `WARNING` |
|---|---|---|---|---|---|
| `security-profile` | 47 | 42 | 3 | 2 | 0 |
| `security-profile-mtls` | 32 | 29 | 3 | 0 | 0 |
| `security-profile-private-key-jwt-mtls` | 38 | 34 | 3 | 1 | 0 |
| `security-profile-mtls-dpop` | 41 | 38 | 3 | 0 | 0 |
| `message-signing` | 61 | 55 | 3 | 3 | 0 |

In every plan the suite's summary line counts one module more than ran ("ran 48 test modules" for
`security-profile`, then 33, 39, 42 and 62).

On 2026-12-19 (18:17 to 18:24 UTC), `security-profile` and `message-signing` ran again, with the resource server asking for signed introspection answers in `message-signing`. The counts are the same (47 and 61 modules). The three mutual TLS plans were not run again locally; they ran in CI on 2026-12-21 (see [CI](#ci)).

A request with a forged `Client-Cert` header, sent without a client certificate, was checked once by
hand: it gets `401 invalid_client` on both hosts.

`SKIPPED` as expected (`expected-skips.<plan>.json`, with the reasons in its `comment`). The first
is in the files of `security-profile` and `message-signing`; the second is in those two and in the
file of `security-profile-private-key-jwt-mtls` (the plans with `client_auth_type=mtls` do not
contain the module); the third is only in the file of `message-signing`. `security-profile-mtls` and
`security-profile-mtls-dpop` skip nothing:

- `fapi2-security-profile-final-ensure-holder-of-key-required-at-non-alias-token-endpoint`: with
  DPoP and `private_key_jwt` the client never presents a TLS client certificate at the token
  endpoint, so the suite skips it. The skip does not depend on komainu's mutual TLS support. The
  three mTLS plans run it, and it passes: komainu publishes `mtls_endpoint_aliases`, and the suite checks that
  `https://komainu.test/token` (not an alias) refuses a request without a certificate.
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
every plan:

- `fapi2-security-profile-final-par-attempt-reuse-request_uri`
- `fapi2-security-profile-final-par-attempt-to-use-expired-request_uri`
- `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client`
