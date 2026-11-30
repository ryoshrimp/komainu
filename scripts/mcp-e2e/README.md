# mcp-e2e

End-to-end check of komainu as the authorization server of an MCP server. `run.sh` starts komainu
and an MCP server example, then runs `client.mjs`, which uses the MCP TypeScript SDK
(`@modelcontextprotocol/sdk` 1.32.2) to discover, register (RFC 7591), sign in with PKCE, call the
`whoami` tool, and check the scope and session rules.
It exits with 0 and prints `mcp-e2e: ok` when every check passes.

`run.sh [opaque|jwt|all]` picks the scenario (default `all`: `opaque`, then `jwt`; any other
argument prints the usage and exits with 2):

| Scenario | MCP server example | Access token of the DCR client |
|---|---|---|
| `opaque` | `crates/bearer-introspection/examples/mcp_server.rs` (introspection) | opaque |
| `jwt` | `crates/bearer-jwt/examples/jwt_mcp_server.rs` | JWT (`[signing]` on) |

Check 11 confirms the format of the access token the SDK received. The jwt scenario uses a fixed
`signing.encryption_key` that is written in `run.sh` and is for this e2e only; never use it
elsewhere.

Needs `cargo`, `node` 22 or later, `npm`, `curl`, `python3`, `openssl` and a PostgreSQL database.
Ports 8080, 8090 and 9090 must be free. The database must be empty, or one this e2e has used
(it must not hold signing keys made with another encryption key). The scenarios share the
database.

```sh
docker run -d --rm --name komainu-mcp-e2e-pg -p 5432:5432 \
  -e POSTGRES_USER=komainu -e POSTGRES_PASSWORD=komainu -e POSTGRES_DB=komainu postgres:17
KOMAINU_DATABASE__URL=postgres://komainu:komainu@localhost:5432/komainu scripts/mcp-e2e/run.sh
```

`MCP_E2E_KEEP_LOGS=1` keeps the temporary directory (configurations and the logs
`<scenario>-komainu.log` and `<scenario>-example.log`) and prints its path.
Run `npm ci` in this directory first if you want to install the dependencies yourself; `run.sh` does
it when `node_modules` is missing.
