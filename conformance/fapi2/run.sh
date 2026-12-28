#!/usr/bin/env bash
# Runs the OpenID Foundation FAPI 2.0 test plans (Security Profile with four combinations of client authentication
# and sender constraint, and Message Signing) against komainu and the fapi_resource_server example.
# See docs/conformance/fapi2.md.
#
#   conformance/fapi2/run.sh [PLAN|all]... [--keep|--down]
#     PLAN: security-profile (private_key_jwt, DPoP), security-profile-mtls (mtls, mTLS),
#           security-profile-private-key-jwt-mtls (private_key_jwt, mTLS), security-profile-mtls-dpop (mtls, DPoP)
#           or message-signing (private_key_jwt, DPoP). The pairs are the client authentication and the sender
#           constraint. Without a plan, or with `all`, every plan runs. They always run in the order above,
#           whatever the order of the arguments; a plan named twice runs once. --down ignores them.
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
# The resource server asks komainu for JSON introspection answers, except in message-signing, where it asks for signed
# JWT answers (RFC 9701). Before a plan whose format differs from the running one, run.sh recreates only the resource
# container and saves the log of the old one as .work/results/resource-<old format>.log. The log of the last one is in
# .work/results/compose.log (written only without --keep). A failed recreation is an environment failure.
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
KEEP=0
DOWN=0
ALL_PLANS=(security-profile security-profile-mtls security-profile-private-key-jwt-mtls security-profile-mtls-dpop message-signing)
WANTED=" "
USAGE="usage: run.sh [$(IFS='|'; echo "${ALL_PLANS[*]}")|all]... [--keep|--down]"

for arg in "$@"; do
  case "$arg" in
    --keep) KEEP=1 ;;
    --down) DOWN=1 ;;
    all) WANTED=" ${ALL_PLANS[*]} " ;;
    *)
      case " ${ALL_PLANS[*]} " in
        *" $arg "*) WANTED="$WANTED$arg " ;;
        *) echo "$USAGE" >&2; exit 2 ;;
      esac ;;
  esac
done
if [ "$WANTED" = " " ]; then WANTED=" ${ALL_PLANS[*]} "; fi
PLANS=()
for p in "${ALL_PLANS[@]}"; do
  case "$WANTED" in *" $p "*) PLANS+=("$p") ;; esac
done

# Introspection answer format of the resource server (json or jwt) and its settings; set per plan, never inherited.
RS_FORMAT=json
RS_INTROSPECTION_JWT_ISSUER=
RS_JWKS_URL=
compose() {
  RS_INTROSPECTION_JWT_ISSUER="$RS_INTROSPECTION_JWT_ISSUER" RS_JWKS_URL="$RS_JWKS_URL" \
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
  (cd "$REPO" && cargo build --release -p komainu-resource-server --features introspection-jwt,dpop,mtls,http-signatures --example fapi_resource_server)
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
# Ten clients, two per plan, whichever plans run. They differ in how they authenticate and how their access tokens
# are bound (see docs/conformance/fapi2.md); the Message Signing clients require a signed Request Object and a JARM
# response, which the Security Profile plans (unsigned requests, plain responses) could not use.
# The suite alias is komainu-fapi2 in every plan, so the redirect URIs are the same.
# client_create <client id> <name> <client options>...
client_create() {
  local id="$1" name="$2"
  shift 2
  kcli client create --name "$name" --type confidential --client-id "$id" --security-profile fapi2 \
    --grant-type authorization_code --grant-type refresh_token \
    --redirect-uri "https://localhost.emobix.co.uk:8443/test/a/komainu-fapi2/callback" \
    --redirect-uri "https://localhost.emobix.co.uk:8443/test/a/komainu-fapi2/callback?dummy1=lorem&dummy2=ipsum" \
    --access-token-audience https://komainu.test/resource --scope fapi "$@" >/dev/null
}
# Keys: client{N} (private_key_jwt), tls{N} (issued by client-ca), self{N} (self-signed) in .work/pki/suite.
for n in 1 2; do
  client_create "komainu-fapi2-$n" "fapi2 conformance client $n" \
    --auth-method private_key_jwt --jwks-file "/pki/suite/client$n.public.jwks"
  client_create "komainu-fapi2-mtls-$n" "fapi2 mtls conformance client $n" \
    --auth-method tls_client_auth --tls-client-auth-san-dns "client$n.komainu.test"
  client_create "komainu-fapi2-pkjwt-mtls-$n" "fapi2 private_key_jwt mtls conformance client $n" \
    --auth-method private_key_jwt --jwks-file "/pki/suite/client$n.public.jwks" --tls-client-certificate-bound-access-tokens true
  client_create "komainu-fapi2-mtls-dpop-$n" "fapi2 mtls dpop conformance client $n" \
    --auth-method self_signed_tls_client_auth --jwks-file "/pki/suite/self$n.public.jwks" --dpop-bound-access-tokens true
  client_create "komainu-fapi2-ms-$n" "fapi2 message signing conformance client $n" \
    --auth-method private_key_jwt --jwks-file "/pki/suite/client$n.public.jwks" \
    --require-signed-request-object --response-mode jwt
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
# Make the resource server answer in the format of the plan (json or jwt); recreate it only when the format changes.
set_resource_format() { # format
  [ "$1" != "$RS_FORMAT" ] || return 0
  stage="switch the resource server to $1"
  compose logs --no-color resource > "$WORK/results/resource-$RS_FORMAT.log" 2>&1
  if [ "$1" = jwt ]; then
    RS_INTROSPECTION_JWT_ISSUER=https://komainu.test
    RS_JWKS_URL=http://127.0.0.1:8080/jwks
  else
    RS_INTROSPECTION_JWT_ISSUER=
    RS_JWKS_URL=
  fi
  RS_FORMAT="$1"
  compose up -d --no-deps resource > "$WORK/results/compose-up.log" 2>&1 || { cat "$WORK/results/compose-up.log" >&2; exit 2; }
  wait_resource
  stage=plans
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
  local plan="$1" suite_plan=security-profile prefix profile_name="Security Profile" auth sender variant_name extra_variants=""
  local resource_url=https://komainu.test/resource cert=tls
  case "$plan" in
    security-profile)
      prefix=komainu-fapi2; auth=private_key_jwt; sender=dpop; variant_name="private_key_jwt, DPoP" ;;
    security-profile-mtls)
      prefix=komainu-fapi2-mtls; auth=mtls; sender=mtls; variant_name="tls_client_auth, mTLS"
      resource_url=https://mtls.komainu.test/resource ;;
    security-profile-private-key-jwt-mtls)
      prefix=komainu-fapi2-pkjwt-mtls; auth=private_key_jwt; sender=mtls; variant_name="private_key_jwt, mTLS"
      resource_url=https://mtls.komainu.test/resource ;;
    security-profile-mtls-dpop)
      prefix=komainu-fapi2-mtls-dpop; auth=mtls; sender=dpop; variant_name="self_signed_tls_client_auth, DPoP"
      cert=self ;;
    message-signing)
      suite_plan=message-signing; prefix=komainu-fapi2-ms; profile_name="Message Signing with JAR and JARM"
      auth=private_key_jwt; sender=dpop; variant_name="private_key_jwt, DPoP"
      extra_variants="[fapi_request_method=signed_non_repudiation][fapi_response_mode=jarm]" ;;
  esac
  local variants="[openid=plain_oauth][client_auth_type=$auth][sender_constrain=$sender][fapi_profile=plain_fapi]$extra_variants"
  set_resource_format "$([ "$plan" = message-signing ] && echo jwt || echo json)"
  echo "== $plan"
  python3 -I "$HERE/../common/lib/render.py" "$HERE/plans/fapi2.json" "$WORK/plans/$plan.json" \
    "client_prefix=$prefix" "profile_name=$profile_name" "variant_name=$variant_name" "resource_url=$resource_url" \
    "mtls1_cert=@@$PKI/suite/${cert}1.crt" "mtls1_key=@@$PKI/suite/${cert}1.key" \
    "mtls2_cert=@@$PKI/suite/${cert}2.crt" "mtls2_key=@@$PKI/suite/${cert}2.key" \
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
       "fapi2-$suite_plan-final-test-plan$variants" "/plans/$plan.json" 2>&1 | tee -a "$WORK/results/$plan.log"; then :; else failed=1; fi
}

stage=plans
for plan in "${PLANS[@]}"; do
  run_plan "$plan"
done
echo "results: $WORK/results"
exit "$failed"
