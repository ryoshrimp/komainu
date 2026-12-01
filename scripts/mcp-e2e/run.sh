#!/usr/bin/env bash
# End-to-end check: komainu + an MCP server example + an MCP client (TypeScript SDK).
# Usage: run.sh [opaque|jwt|all]   (default: all)
# See README.md and docs/design/mcp-authorization/README.md.
set -euo pipefail

usage() {
  echo "usage: ${0##*/} [opaque|jwt|all]" >&2
  exit 2
}
[ "$#" -le 1 ] || usage
MODE="${1:-all}"
case "$MODE" in opaque | jwt | all) ;; *) usage ;; esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

: "${KOMAINU_DATABASE__URL:?KOMAINU_DATABASE__URL is required (an empty database or a komainu database)}"
export KOMAINU_DATABASE__URL

AS=http://127.0.0.1:8080
RESOURCE=http://127.0.0.1:8090/mcp

TMP="$(mktemp -d)"
PIDS=()

# The encryption key of the signing keys in the jwt scenario. It is for this e2e only and is
# fixed so that a re-run on the same database can open the keys saved by the previous run.
# Never use it anywhere else.
E2E_ENCRYPTION_KEY='l1OFe2xvoffaoLt1TMbbfHWVfReC8HY/iYMQKv4D2bQ='

stop_all() {
  local pid
  for pid in "${PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
  for pid in "${PIDS[@]}"; do
    wait "$pid" 2>/dev/null || true
  done
  PIDS=()
}

cleanup() {
  local status=$?
  trap - EXIT
  stop_all
  if [ "$status" -ne 0 ]; then
    for log in "$TMP"/*.log; do
      if [ -f "$log" ]; then
        echo "--- ${log##*/} (last 50 lines) ---"
        tail -n 50 "$log"
      fi
    done
  fi
  if [ "${MCP_E2E_KEEP_LOGS:-}" = 1 ]; then
    echo "mcp-e2e: files kept in $TMP"
  else
    rm -rf "$TMP"
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

step() { echo "==> $*"; }

wait_for() { # url
  for _ in $(seq 1 60); do
    if curl -fsS --max-time 2 -o /dev/null "$1" 2>/dev/null; then return 0; fi
    sleep 0.5
  done
  echo "mcp-e2e: timed out waiting for $1" >&2
  return 1
}

json_field() { # field, reads JSON on stdin
  python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}

step "install node dependencies"
if [ ! -d scripts/mcp-e2e/node_modules ]; then
  (cd scripts/mcp-e2e && npm ci)
fi

step "build"
cargo build -p komainu-server --bin komainu
cargo build -p komainu-resource-server --features introspection --example mcp_server
cargo build -p komainu-resource-server --features jwt --example jwt_mcp_server
TARGET="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
KOMAINU="$TARGET/debug/komainu"

scenario() { # opaque | jwt
  local name="$1" fmt_args=() example signing="" reg_extra="" rs=""
  step "scenario: $name"
  if [ "$name" = jwt ]; then
    fmt_args=(--access-token-format jwt --access-token-signing-alg ES256)
    example="$TARGET/debug/examples/jwt_mcp_server"
    signing="[signing]
encryption_key = \"$E2E_ENCRYPTION_KEY\"
algorithms = [\"ES256\"]
"
    reg_extra='access_token_format = "jwt"'
  else
    example="$TARGET/debug/examples/mcp_server"
  fi

  step "write the komainu configuration"
  cat >"$TMP/$name.toml" <<TOML
[server]
listen = "127.0.0.1:8080"
public_base_url = "$AS"
allow_insecure_http = true

[session]
cookie_secure = false

$signing
[clients]
allow_public = true

[registration]
mode = "open"
allowed_scopes = ["mcp"]
access_token_audiences = ["$RESOURCE"]
$reg_extra

[[scopes]]
name = "mcp"
description = "Use the MCP tools"

[[scopes]]
name = "other"
description = "Not accepted by the MCP server (used to check 403)"
TOML
  local K=("$KOMAINU" --config "$TMP/$name.toml")

  step "migrate and create users and clients"
  "${K[@]}" migrate
  local rand username password
  rand="$(openssl rand -hex 4)"
  username="alice-$name-$rand"
  password="$(openssl rand -hex 12)"
  printf '%s\n' "$password" | "${K[@]}" user create "$username" >/dev/null

  local other second
  if [ "$name" = opaque ]; then
    rs="$("${K[@]}" client create --name mcp-rs --grant-type client_credentials \
      --introspection-allowed --introspection-resource "$RESOURCE" --output json)"
  fi
  other="$("${K[@]}" client create --name other --grant-type client_credentials \
    --scope other --default-scope other --access-token-audience "$RESOURCE" \
    ${fmt_args[@]+"${fmt_args[@]}"} --output json)"
  second="$("${K[@]}" client create --name second --grant-type client_credentials \
    --scope mcp --default-scope mcp --access-token-audience "$RESOURCE" \
    ${fmt_args[@]+"${fmt_args[@]}"} --output json)"

  step "start komainu"
  "${K[@]}" serve >"$TMP/$name-komainu.log" 2>&1 &
  PIDS+=("$!")
  wait_for "$AS/.well-known/oauth-authorization-server"

  step "start the MCP server example"
  if [ "$name" = opaque ]; then
    MCP_CLIENT_ID="$(json_field client_id <<<"$rs")" \
    MCP_CLIENT_SECRET="$(json_field client_secret <<<"$rs")" \
    MCP_AS_ISSUER="$AS" MCP_RESOURCE="$RESOURCE" \
      "$example" >"$TMP/$name-example.log" 2>&1 &
  else
    MCP_AS_ISSUER="$AS" MCP_RESOURCE="$RESOURCE" \
      "$example" >"$TMP/$name-example.log" 2>&1 &
  fi
  PIDS+=("$!")
  wait_for "http://127.0.0.1:8090/.well-known/oauth-protected-resource/mcp"

  step "run the MCP client"
  MCP_URL="$RESOURCE" MCP_AS_ISSUER="$AS" MCP_E2E_TOKEN_FORMAT="$name" \
  MCP_E2E_USERNAME="$username" MCP_E2E_PASSWORD="$password" \
  MCP_E2E_OTHER_CLIENT_ID="$(json_field client_id <<<"$other")" \
  MCP_E2E_OTHER_CLIENT_SECRET="$(json_field client_secret <<<"$other")" \
  MCP_E2E_SECOND_CLIENT_ID="$(json_field client_id <<<"$second")" \
  MCP_E2E_SECOND_CLIENT_SECRET="$(json_field client_secret <<<"$second")" \
    node scripts/mcp-e2e/client.mjs

  # Free the ports for the next scenario.
  stop_all
}

case "$MODE" in
  all)
    scenario opaque
    scenario jwt
    ;;
  *) scenario "$MODE" ;;
esac
