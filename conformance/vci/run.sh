#!/usr/bin/env bash
# Runs the OpenID Foundation OID4VCI HAIP issuer test plan against komainu. See
# docs/conformance/oid4vci.md.
#
#   conformance/vci/run.sh <plan> [--keep]
#     plan: haip-sdjwt-wallet | haip-sdjwt-issuer | haip-mdoc-wallet | haip-mdoc-issuer | all
#     --keep: leave the containers running (to look around; stop them with `run.sh --down`)
#     --down: stop and remove the containers and volumes of an earlier run
#   Environment:
#     KOMAINU_BIN      komainu binary (default: target/release/komainu, built when missing)
#     RUNTIME_IMAGE    image that runs the binary (default ubuntu:24.04; its glibc must match the build host)
#     OFFER_BY_REFERENCE=1  issuer_initiated plans: hand over credential_offer_uri offers
#     EXPECTED_FAILURES=FILE  run-test-plan.py --expected-failures-file (default: conformance/vci/expected-failures.json;
#                             set to an empty string to pass none)
#     EXPECTED_SKIPS=FILE     run-test-plan.py --expected-skips-file (default: conformance/vci/expected-skips.json;
#                             set to an empty string to pass none)
# Exit status: 0 no unexpected failure, warning or skip, 1 run-test-plan.py reported failures, 2 the environment failed
# (any step before or around the plans: images, PKI, komainu preparation, rendering).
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
RUNTIME_IMAGE="${RUNTIME_IMAGE:-ubuntu:24.04}"
SUITE_URL="https://localhost.emobix.co.uk:8443/"
KEEP=0
PLANS=()
DOWN=0

for arg in "$@"; do
  case "$arg" in
    --keep) KEEP=1 ;;
    --down) DOWN=1 ;;
    all) PLANS=(haip-sdjwt-wallet haip-sdjwt-issuer haip-mdoc-wallet haip-mdoc-issuer) ;;
    haip-sdjwt-wallet | haip-sdjwt-issuer | haip-mdoc-wallet | haip-mdoc-issuer) PLANS+=("$arg") ;;
    *) echo "usage: run.sh <haip-sdjwt-wallet|haip-sdjwt-issuer|haip-mdoc-wallet|haip-mdoc-issuer|all> [--keep|--down]" >&2; exit 2 ;;
  esac
done

compose() {
  KOMAINU_BIN="$KOMAINU_BIN" RUNTIME_IMAGE="$RUNTIME_IMAGE" WORK_DIR="$WORK" \
    SUITE_IMAGE_TAG="$SUITE_IMAGE_TAG" MONGO_IMAGE="$MONGO_IMAGE" POSTGRES_IMAGE="$POSTGRES_IMAGE" CADDY_IMAGE="$CADDY_IMAGE" \
    docker compose -f "$HERE/compose.yml" "$@"
}

# komainu CLI inside the compose network (the database is the compose postgres).
kcli() { compose run --rm -T --no-deps --quiet-pull komainu komainu --config /etc/komainu/komainu.toml "$@"; }

stage=start
stop_offers() {
  if [ -n "${OFFER_PID:-}" ]; then
    kill "$OFFER_PID" 2>/dev/null || true
    docker rm -f komainu-vci-deliver >/dev/null 2>&1 || true
  fi
  return 0
}
env_fail() { echo "run.sh: environment failure at stage '$stage'" >&2; exit 2; }
cleanup() {
  local status=$?
  if [ "$KEEP" = 0 ] && [ "$DOWN" = 0 ]; then
    stop_offers
    compose logs --no-color > "$WORK/results/compose.log" 2>&1 || true
    compose down -v --remove-orphans >/dev/null 2>&1 || true
  fi
  exit "$status"
}

if [ "$DOWN" = 1 ]; then
  mkdir -p "$WORK/pki"; : > "$WORK/komainu.env"
  compose down -v --remove-orphans
  exit 0
fi
[ "${#PLANS[@]}" -gt 0 ] || { echo "usage: run.sh <plan> [--keep]" >&2; exit 2; }
trap env_fail ERR
trap cleanup EXIT

stage=prerequisites
for tool in docker python3 openssl git curl; do command -v "$tool" >/dev/null || { echo "run.sh: $tool is required" >&2; exit 2; }; done
mkdir -p "$WORK/results" "$WORK/plans"
for p in haip-sdjwt-wallet haip-sdjwt-issuer haip-mdoc-wallet haip-mdoc-issuer; do mkdir -p "$WORK/results/$p"; done
if [ ! -x "$KOMAINU_BIN" ]; then
  (cd "$REPO" && cargo build --release -p komainu-server)
fi
KOMAINU_BIN="$(cd "$(dirname "$KOMAINU_BIN")" && pwd)/$(basename "$KOMAINU_BIN")"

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
pki_crl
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
KOMAINU_CREDENTIAL_ISSUER__NONCE_SECRET=$(b64)
KOMAINU_CREDENTIAL_ISSUER__ISSUER_STATE_SECRET=$(b64)
ENV
chmod 600 "$WORK/komainu.env"

stage="build the runtime image"
compose build -q komainu

stage="start the suite and the database"
compose down -v --remove-orphans >/dev/null 2>&1 || true
compose up -d --wait mongodb server suite-nginx postgres > "$WORK/results/compose-up.log" 2>&1 || { cat "$WORK/results/compose-up.log" >&2; exit 2; }

stage="prepare komainu"
kcli migrate
printf 'alice-password\n' | kcli user create alice
printf 'bob-password\n' | kcli user create bob
for n in 1 2; do
  kcli client create --name "conformance client $n" --type confidential --auth-method attest_jwt_client_auth \
    --client-id "komainu-conformance-$n" \
    --grant-type authorization_code --grant-type refresh_token \
    --redirect-uri "https://localhost.emobix.co.uk:8443/test/a/komainu-vci-sdjwt/callback" \
    --redirect-uri "https://localhost.emobix.co.uk:8443/test/a/komainu-vci-mdoc/callback" \
    --redirect-uri "https://localhost.emobix.co.uk:8443/test/a/komainu-vci-sdjwt/callback?dummy1=lorem&dummy2=ipsum" \
    --redirect-uri "https://localhost.emobix.co.uk:8443/test/a/komainu-vci-mdoc/callback?dummy1=lorem&dummy2=ipsum" \
    --access-token-audience https://komainu.test/credential \
    --scope "eu.europa.ec.eudi.pid.1 org.iso.18013.5.1.mDL" --dpop-bound-access-tokens true \
    --require-pushed-authorization-requests >/dev/null
done
make_key() { # usage subject
  local csr="$WORK/key.csr" chain="$WORK/key.chain"
  kcli credential-key create --usage "$1" --subject "$2" --format json > "$WORK/key.json"
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["csr"] if "csr" in d else d["certificate_signing_request"])' "$WORK/key.json" > "$csr"
  pki_sign_csr "$csr" "$chain" "$1"
  mkdir -p "$PKI/issued"
  cp "$chain" "$PKI/issued/$1.pem"
  local kid
  kid="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["kid"])' "$WORK/key.json")"
  kcli credential-key attach-cert "$kid" --chain - < "$chain" >/dev/null
}
make_key sd-jwt-vc "CN=komainu conformance SD-JWT VC,O=komainu conformance,C=DE"
make_key mdoc "CN=komainu conformance DS,O=komainu conformance,C=DE"
make_key status-list "CN=komainu conformance Status List,O=komainu conformance,C=DE"
kcli credential-data set --user alice --configuration eu.europa.ec.eudi.pid.1 < "$HERE/claims/sdjwt.json"
kcli credential-data set --user alice --configuration org.iso.18013.5.1.mDL < "$HERE/claims/mdoc.json"

stage="start komainu"
compose up -d --wait komainu caddy > "$WORK/results/compose-up.log" 2>&1 || { cat "$WORK/results/compose-up.log" >&2; exit 2; }
wait_http() { # service URL
  for _ in $(seq 1 120); do
    if compose exec -T "$1" wget -q --no-check-certificate -O /dev/null "$2" 2>/dev/null; then return 0; fi
    sleep 2
  done
  return 1
}
runner() { compose run --rm -T --no-deps runner "$@"; }
wait_http caddy http://komainu:8080/.well-known/openid-credential-issuer
stage="wait for the suite"
for _ in $(seq 1 120); do
  if runner python3 -I -c 'import ssl,sys,urllib.request as u; c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE; u.urlopen("https://localhost.emobix.co.uk:8443/api/runner/available", context=c, timeout=5)' 2>/dev/null; then break; fi
  sleep 3
done
runner python3 -I -c 'import ssl,sys,urllib.request as u; c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE; u.urlopen("https://localhost.emobix.co.uk:8443/api/runner/available", context=c, timeout=5)'

failed=0
OFFER_PID=
run_plan() { # plan
  local plan="$1" format flow cfg alias tag
  case "$plan" in
    haip-sdjwt-*) format=sd_jwt_vc; cfg=eu.europa.ec.eudi.pid.1; alias=komainu-vci-sdjwt ;;
    haip-mdoc-*) format=mdoc; cfg=org.iso.18013.5.1.mDL; alias=komainu-vci-mdoc ;;
  esac
  case "$plan" in *-wallet) flow=wallet_initiated ;; *-issuer) flow=issuer_initiated ;; esac
  tag="$plan"
  python3 -I "$HERE/../common/lib/render.py" "$HERE/plans/haip.json" "$WORK/plans/$tag.json" \
    "alias=$alias" "configuration=$cfg" "format_name=$format" \
    "client1_jwk=@$PKI/suite/client1.jwk" "client2_jwk=@$PKI/suite/client2.jwk" \
    "attester_jwk=@$PKI/wallet/attester.jwk" "key_attestation_jwk=@$PKI/wallet/key-attestation.jwk" \
    "issuer_ca=@@$PKI/issuer/ca.crt"
  local variants="[credential_format=$format][vci_authorization_code_flow_variant=$flow]"
  local offer_args=()
  if [ "${OFFER_BY_REFERENCE:-0}" = 1 ]; then offer_args+=(--by-reference); fi
  if [ "$flow" = issuer_initiated ]; then
    ( trap - ERR; compose run --rm -T --no-deps --name komainu-vci-deliver runner python3 -I /lib-vci/deliver_offers.py --suite https://localhost.emobix.co.uk:8443/ --configuration "$cfg" \
      --offer-cmd "komainu --config /etc/komainu/komainu.toml" ${offer_args[@]+"${offer_args[@]}"} > "$WORK/results/$tag.offers.log" 2>&1) &
    OFFER_PID=$!
  fi
  echo "== $plan"
  local extra=() ef="${EXPECTED_FAILURES-$HERE/expected-failures.json}" es="${EXPECTED_SKIPS-$HERE/expected-skips.json}"
  if [ -n "$ef" ]; then
    cp "$ef" "$WORK/plans/expected-failures.json"
    extra+=(--expected-failures-file /plans/expected-failures.json)
  fi
  if [ -n "$es" ]; then
    cp "$es" "$WORK/plans/expected-skips.json"
    extra+=(--expected-skips-file /plans/expected-skips.json)
  fi
  printf 'expected failures: %s\nexpected skips: %s\n' "${ef:-none}" "${es:-none}" | tee "$WORK/results/$tag.log"
  if runner python3 run-test-plan.py --no-parallel --verbose --export-dir "/results/$tag" ${extra[@]+"${extra[@]}"} \
       "oid4vci-1_0-issuer-haip-test-plan$variants" "/plans/$tag.json" 2>&1 | tee -a "$WORK/results/$tag.log"; then :; else failed=1; fi
  stop_offers
  OFFER_PID=
}

stage=plans
for plan in "${PLANS[@]}"; do
  run_plan "$plan"
done
echo "results: $WORK/results"
exit "$failed"
