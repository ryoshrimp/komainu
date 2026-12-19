#!/usr/bin/env bash
# Runs the OpenID Foundation FAPI 2.0 test plans (Security Profile and Message Signing) against komainu and the
# fapi_resource_server example. See docs/conformance/fapi2.md.
#
#   conformance/fapi2/run.sh [security-profile|message-signing|all]... [--keep|--down]
#     plans: the plans to run (default: all). They always run in the order security-profile, message-signing,
#            whatever the order of the arguments; a plan named twice runs once. --down ignores them.
#     --keep: leave the containers running (to look around; stop them with `run.sh --down`)
#     --down: stop and remove the containers and volumes of an earlier run
#   Environment:
#     KOMAINU_BIN      komainu binary (default: target/release/komainu, built when missing)
#     RS_BIN           resource server (default: target/release/examples/fapi_resource_server, built when missing)
#     RUNTIME_IMAGE    image that runs the binaries (default ubuntu:24.04; its glibc must match the build host)
#     EXPECTED_FAILURES=FILE  run-test-plan.py --expected-failures-file (default: conformance/fapi2/expected-failures.json;
#                             set to an empty string to pass none)
#     EXPECTED_SKIPS=FILE     run-test-plan.py --expected-skips-file (default: conformance/fapi2/expected-skips.<plan>.json;
#                             set to an empty string to pass none). When set, the same file is used for every plan that
#                             runs. The suite fails on an entry no module used, so a file with entries for one plan
#                             only works when you select that plan alone.
# Each plan writes .work/results/<plan>.log (summary) and .work/results/<plan>/ (the suite's export).
# A failed plan does not stop the next one.
# Exit status: 0 no unexpected failure, warning or skip, 1 run-test-plan.py reported failures in any plan, 2 the
# environment failed (any step before or around the plans: images, PKI, komainu preparation, rendering) or a bad argument.
set -Eeuo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
WORK="$HERE/.work"
export WORK

# shellcheck source=../common/versions.env
. "$HERE/../common/versions.env"
# shellcheck source=lib/pki.sh
. "$HERE/lib/pki.sh"

KOMAINU_BIN="${KOMAINU_BIN:-$REPO/target/release/komainu}"
RS_BIN="${RS_BIN:-$REPO/target/release/examples/fapi_resource_server}"
RUNTIME_IMAGE="${RUNTIME_IMAGE:-ubuntu:24.04}"
BASE_VARIANTS="[openid=plain_oauth][client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_profile=plain_fapi]"
KEEP=0
DOWN=0
WANT_SP=0
WANT_MS=0
USAGE="usage: run.sh [security-profile|message-signing|all]... [--keep|--down]"

for arg in "$@"; do
  case "$arg" in
    --keep) KEEP=1 ;;
    --down) DOWN=1 ;;
    security-profile) WANT_SP=1 ;;
    message-signing) WANT_MS=1 ;;
    all) WANT_SP=1; WANT_MS=1 ;;
    *) echo "$USAGE" >&2; exit 2 ;;
  esac
done
if [ "$WANT_SP" = 0 ] && [ "$WANT_MS" = 0 ]; then WANT_SP=1; WANT_MS=1; fi
PLANS=()
if [ "$WANT_SP" = 1 ]; then PLANS+=(security-profile); fi
if [ "$WANT_MS" = 1 ]; then PLANS+=(message-signing); fi

compose() {
  KOMAINU_BIN="$KOMAINU_BIN" RS_BIN="$RS_BIN" RUNTIME_IMAGE="$RUNTIME_IMAGE" WORK_DIR="$WORK" \
    SUITE_IMAGE_TAG="$SUITE_IMAGE_TAG" MONGO_IMAGE="$MONGO_IMAGE" POSTGRES_IMAGE="$POSTGRES_IMAGE" CADDY_IMAGE="$CADDY_IMAGE" \
    docker compose -f "$HERE/compose.yml" "$@"
}

# komainu CLI inside the compose network (the database is the compose postgres).
kcli() { compose run --rm -T --no-deps --quiet-pull komainu komainu --config /etc/komainu/komainu.toml "$@"; }

stage=start
env_fail() { echo "run.sh: environment failure at stage '$stage'" >&2; exit 2; }
cleanup() {
  local status=$?
  if [ "$KEEP" = 0 ] && [ "$DOWN" = 0 ]; then
    compose logs --no-color > "$WORK/results/compose.log" 2>&1 || true
    compose down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  exit "$status"
}

if [ "$DOWN" = 1 ]; then
  # compose reads the env_file of every service, even to stop them.
  mkdir -p "$WORK/pki"; : > "$WORK/komainu.env"; : > "$WORK/resource.env"
  compose down -v --remove-orphans
  exit 0
fi
trap env_fail ERR
trap cleanup EXIT

stage=prerequisites
for tool in docker python3 openssl git curl; do command -v "$tool" >/dev/null || { echo "run.sh: $tool is required" >&2; exit 2; }; done
mkdir -p "$WORK/results" "$WORK/plans"
for p in "${PLANS[@]}"; do mkdir -p "$WORK/results/$p"; done
if [ ! -x "$KOMAINU_BIN" ]; then
  (cd "$REPO" && cargo build --release -p komainu-server)
fi
if [ ! -x "$RS_BIN" ]; then
  (cd "$REPO" && cargo build --release -p komainu-resource-server --features introspection,dpop --example fapi_resource_server)
fi
KOMAINU_BIN="$(cd "$(dirname "$KOMAINU_BIN")" && pwd)/$(basename "$KOMAINU_BIN")"
RS_BIN="$(cd "$(dirname "$RS_BIN")" && pwd)/$(basename "$RS_BIN")"

stage="suite scripts"
if [ ! -f "$WORK/suite/.commit" ] || [ "$(cat "$WORK/suite/.commit")" != "$SUITE_COMMIT" ]; then
  rm -rf "$WORK/suite"
  mkdir -p "$WORK/suite"
  git -C "$WORK/suite" init -q
  git -C "$WORK/suite" remote add origin https://gitlab.com/openid/conformance-suite.git
  git -C "$WORK/suite" sparse-checkout set scripts
  git -C "$WORK/suite" fetch -q --depth 1 origin "$SUITE_COMMIT"
  git -C "$WORK/suite" checkout -q FETCH_HEAD
  echo "$SUITE_COMMIT" > "$WORK/suite/.commit"
fi

stage=pki
pki_init
if [ ! -f "$PKI/tls/truststore.jks" ]; then
  # The suite image's default trust store plus the test CA (the suite's browser must trust https://komainu.test).
  docker run --rm --user "$(id -u):$(id -g)" -v "$PKI/tls:/out" --entrypoint sh \
    "registry.gitlab.com/openid/conformance-suite:$SUITE_IMAGE_TAG" -c \
    'cp "$JAVA_HOME/lib/security/cacerts" /out/truststore.jks && chmod u+w /out/truststore.jks &&
     keytool -importcert -noprompt -alias komainu-test-ca -file /out/ca.crt -keystore /out/truststore.jks -storepass changeit >/dev/null'
fi

stage=secrets
b64() { openssl rand -base64 32; }
cat > "$WORK/komainu.env" <<ENV
KOMAINU_DATABASE__URL=postgres://komainu:komainu@postgres:5432/komainu
KOMAINU_SIGNING__ENCRYPTION_KEY=$(b64)
KOMAINU_DPOP__NONCE_SECRET=$(b64)
ENV
chmod 600 "$WORK/komainu.env"
# compose reads the env_file of every service when it loads the project; RS_CLIENT_ID and RS_CLIENT_SECRET come later.
: > "$WORK/resource.env"
chmod 600 "$WORK/resource.env"

stage="build the runtime image"
compose build -q komainu

stage="start the suite and the database"
compose down -v --remove-orphans >/dev/null 2>&1 || true
compose up -d --wait mongodb server suite-nginx postgres > "$WORK/results/compose-up.log" 2>&1 || { cat "$WORK/results/compose-up.log" >&2; exit 2; }

stage="prepare komainu"
kcli migrate
printf 'alice-password\n' | kcli user create alice
printf 'bob-password\n' | kcli user create bob
# Four clients, two per plan, whichever plans run. The Message Signing clients require a signed Request Object and
# a JARM response, which the Security Profile plan (unsigned requests, plain responses) could not use.
# Both pairs share the keys (.work/pki/suite/client{1,2}) and the suite alias komainu-fapi2.
for n in 1 2; do
  kcli client create --name "fapi2 conformance client $n" --type confidential --client-id "komainu-fapi2-$n" \
    --security-profile fapi2 --auth-method private_key_jwt --jwks-file "/pki/suite/client$n.public.jwks" \
    --grant-type authorization_code --grant-type refresh_token \
    --redirect-uri "https://localhost.emobix.co.uk:8443/test/a/komainu-fapi2/callback" \
    --redirect-uri "https://localhost.emobix.co.uk:8443/test/a/komainu-fapi2/callback?dummy1=lorem&dummy2=ipsum" \
    --access-token-audience https://komainu.test/resource --scope fapi >/dev/null
  kcli client create --name "fapi2 message signing conformance client $n" --type confidential --client-id "komainu-fapi2-ms-$n" \
    --security-profile fapi2 --auth-method private_key_jwt --jwks-file "/pki/suite/client$n.public.jwks" \
    --grant-type authorization_code --grant-type refresh_token \
    --redirect-uri "https://localhost.emobix.co.uk:8443/test/a/komainu-fapi2/callback" \
    --redirect-uri "https://localhost.emobix.co.uk:8443/test/a/komainu-fapi2/callback?dummy1=lorem&dummy2=ipsum" \
    --access-token-audience https://komainu.test/resource --scope fapi \
    --require-signed-request-object --response-mode jwt >/dev/null
done
# The client of the resource server (introspection). Its id and secret go to resource.env.
# (umask 077 and a pipe: the secret never sits in a world-readable or temporary file)
( umask 077
  kcli client create --name "fapi2 conformance resource server" --type confidential --grant-type client_credentials \
    --introspection-allowed --introspection-resource https://komainu.test/resource --output json |
    python3 -I -c 'import json,sys; d=json.load(sys.stdin); print("RS_CLIENT_ID=" + d["client_id"]); print("RS_CLIENT_SECRET=" + d["client_secret"])' \
    > "$WORK/resource.env" )
chmod 600 "$WORK/resource.env"

stage="start komainu"
compose up -d --wait komainu resource caddy > "$WORK/results/compose-up.log" 2>&1 || { cat "$WORK/results/compose-up.log" >&2; exit 2; }
wait_komainu() {
  for _ in $(seq 1 120); do
    if compose exec -T caddy wget -q --no-check-certificate -O /dev/null http://komainu:8080/.well-known/oauth-authorization-server 2>/dev/null; then return 0; fi
    sleep 2
  done
  return 1
}
# busybox wget exits non-zero on a 401, so look for the status line instead of the exit status.
wait_resource() {
  local out
  for _ in $(seq 1 120); do
    # (capture the output first: with pipefail, `grep -q` closing the pipe early would fail the pipeline)
    out="$(compose exec -T caddy wget -S -O /dev/null http://komainu:8090/resource 2>&1 || true)"
    if grep -q ' 401 ' <<<"$out"; then return 0; fi
    sleep 2
  done
  return 1
}
runner() { compose run --rm -T --no-deps runner "$@"; }
wait_komainu
wait_resource
stage="wait for the suite"
for _ in $(seq 1 120); do
  if runner python3 -I -c 'import ssl,sys,urllib.request as u; c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE; u.urlopen("https://localhost.emobix.co.uk:8443/api/runner/available", context=c, timeout=5)' 2>/dev/null; then break; fi
  sleep 3
done
runner python3 -I -c 'import ssl,sys,urllib.request as u; c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE; u.urlopen("https://localhost.emobix.co.uk:8443/api/runner/available", context=c, timeout=5)'

failed=0
run_plan() { # plan
  local plan="$1" variants prefix profile_name
  case "$plan" in
    security-profile)
      variants="$BASE_VARIANTS"
      prefix=komainu-fapi2; profile_name="Security Profile" ;;
    message-signing)
      variants="$BASE_VARIANTS[fapi_request_method=signed_non_repudiation][fapi_response_mode=jarm]"
      prefix=komainu-fapi2-ms; profile_name="Message Signing with JAR and JARM" ;;
  esac
  echo "== $plan"
  python3 -I "$HERE/../common/lib/render.py" "$HERE/plans/fapi2.json" "$WORK/plans/$plan.json" \
    "client_prefix=$prefix" "profile_name=$profile_name" \
    "client1_jwk=@$PKI/suite/client1.jwk" "client2_jwk=@$PKI/suite/client2.jwk"
  python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))' "$WORK/plans/$plan.json"
  local extra=() ef="${EXPECTED_FAILURES-$HERE/expected-failures.json}" es="${EXPECTED_SKIPS-$HERE/expected-skips.$plan.json}"
  if [ -n "$ef" ]; then
    cp "$ef" "$WORK/plans/expected-failures.json"
    extra+=(--expected-failures-file /plans/expected-failures.json)
  fi
  if [ -n "$es" ]; then
    cp "$es" "$WORK/plans/expected-skips.json"
    extra+=(--expected-skips-file /plans/expected-skips.json)
  fi
  printf 'expected failures: %s\nexpected skips: %s\n' "${ef:-none}" "${es:-none}" | tee "$WORK/results/$plan.log"
  if runner python3 run-test-plan.py --no-parallel --verbose --export-dir "/results/$plan" ${extra[@]+"${extra[@]}"} \
       "fapi2-$plan-final-test-plan$variants" "/plans/$plan.json" 2>&1 | tee -a "$WORK/results/$plan.log"; then :; else failed=1; fi
}

stage=plans
for plan in "${PLANS[@]}"; do
  run_plan "$plan"
done
echo "results: $WORK/results"
exit "$failed"
