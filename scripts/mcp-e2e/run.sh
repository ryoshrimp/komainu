#!/usr/bin/env bash
# End-to-end check: komainu + the mcp_server example + an MCP client (TypeScript SDK).
# See README.md and docs/design/mcp-authorization/README.md.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

: "${KOMAINU_DATABASE__URL:?KOMAINU_DATABASE__URL is required (an empty database or a komainu database)}"
export KOMAINU_DATABASE__URL

AS=http://127.0.0.1:8080
RESOURCE=http://127.0.0.1:8090/mcp

TMP="$(mktemp -d)"
PIDS=()

cleanup() {
  local status=$?
  trap - EXIT
  for pid in "${PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
  for pid in "${PIDS[@]}"; do
    wait "$pid" 2>/dev/null || true
  done
  if [ "$status" -ne 0 ]; then
    for log in komainu example; do
      if [ -f "$TMP/$log.log" ]; then
        echo "--- $log.log (last 50 lines) ---"
        tail -n 50 "$TMP/$log.log"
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

step "write the komainu configuration"
cat >"$TMP/komainu.toml" <<TOML
[server]
listen = "127.0.0.1:8080"
public_base_url = "$AS"
allow_insecure_http = true

[session]
cookie_secure = false

[clients]
allow_public = true

[registration]
mode = "open"
allowed_scopes = ["mcp"]
access_token_audiences = ["$RESOURCE"]

[[scopes]]
name = "mcp"
description = "Use the MCP tools"

[[scopes]]
name = "other"
description = "Not accepted by the MCP server (used to check 403)"
TOML

step "build"
cargo build -p komainu-server --bin komainu
cargo build -p komainu-bearer-introspection --example mcp_server
TARGET="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
KOMAINU="$TARGET/debug/komainu"
EXAMPLE="$TARGET/debug/examples/mcp_server"
K=("$KOMAINU" --config "$TMP/komainu.toml")

step "migrate and create users and clients"
"${K[@]}" migrate
RAND="$(openssl rand -hex 4)"
USERNAME="alice-$RAND"
PASSWORD="$(openssl rand -hex 12)"
printf '%s\n' "$PASSWORD" | "${K[@]}" user create "$USERNAME" >/dev/null

RS="$("${K[@]}" client create --name mcp-rs --grant-type client_credentials \
  --introspection-allowed --introspection-resource "$RESOURCE" --output json)"
OTHER="$("${K[@]}" client create --name other --grant-type client_credentials \
  --scope other --default-scope other --access-token-audience "$RESOURCE" --output json)"
SECOND="$("${K[@]}" client create --name second --grant-type client_credentials \
  --scope mcp --default-scope mcp --access-token-audience "$RESOURCE" --output json)"

step "start komainu"
"${K[@]}" serve >"$TMP/komainu.log" 2>&1 &
PIDS+=("$!")
wait_for "$AS/.well-known/oauth-authorization-server"

step "start the MCP server example"
MCP_CLIENT_ID="$(json_field client_id <<<"$RS")" \
MCP_CLIENT_SECRET="$(json_field client_secret <<<"$RS")" \
MCP_AS_ISSUER="$AS" MCP_RESOURCE="$RESOURCE" \
  "$EXAMPLE" >"$TMP/example.log" 2>&1 &
PIDS+=("$!")
wait_for "http://127.0.0.1:8090/.well-known/oauth-protected-resource/mcp"

step "run the MCP client"
MCP_URL="$RESOURCE" MCP_AS_ISSUER="$AS" \
MCP_E2E_USERNAME="$USERNAME" MCP_E2E_PASSWORD="$PASSWORD" \
MCP_E2E_OTHER_CLIENT_ID="$(json_field client_id <<<"$OTHER")" \
MCP_E2E_OTHER_CLIENT_SECRET="$(json_field client_secret <<<"$OTHER")" \
MCP_E2E_SECOND_CLIENT_ID="$(json_field client_id <<<"$SECOND")" \
MCP_E2E_SECOND_CLIENT_SECRET="$(json_field client_secret <<<"$SECOND")" \
  node scripts/mcp-e2e/client.mjs
