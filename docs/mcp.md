# Protecting an MCP server with komainu

A guide for running komainu as the authorization server of a [Model Context Protocol](https://modelcontextprotocol.io/)
(MCP) server. It shows what to configure in komainu and how to write the MCP server so that it
accepts komainu's tokens.

## 1. Overview

The [MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
(version 2026-07-28) makes an MCP server an OAuth 2.1 **resource server** and asks for a separate
**authorization server** that issues the tokens. With komainu:

- komainu is the authorization server. An MCP client finds it through the protected resource
  metadata of your MCP server ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)), reads its
  metadata ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414)), registers (or uses a client ID
  metadata document), and gets an access token with PKCE.
- Your MCP server is the resource server. It uses `komainu-resource-server` and one of its verifiers
  (the `introspection` or the `jwt` feature) to check the token on every request.
  The [example](../crates/resource-server/examples/mcp_server.rs) is a complete MCP server
  built with [`rmcp`](https://crates.io/crates/rmcp) that does this.

[docs/security/mcp-authorization.md](security/mcp-authorization.md) lists each requirement of the
specification and says whether komainu meets it, with the gaps that are still open (see
[Known gaps](#6-known-gaps)).

## 2. Configure komainu for MCP clients

An MCP client is usually a public client (it cannot keep a secret), so allow public clients, and
define the scope your MCP server asks for. The example uses the scope `mcp`:

```toml
[server]
listen = "127.0.0.1:8080"
public_base_url = "http://127.0.0.1:8080"
allow_insecure_http = true   # local trial only; use an https public_base_url in production

[session]
cookie_secure = false        # local trial only; keep it true in production

[clients]
allow_public = true

[[scopes]]
name = "mcp"
description = "Use the MCP tools"
```

Redirect URIs with a private-use scheme (`com.example.app:/cb`) are rejected by default, and MCP
allows only `localhost` and HTTPS, so do not set `allow_private_use_redirect_schemes = true` in
`[clients]` for MCP.

The database is given by `KOMAINU_DATABASE__URL` or `[database] url` (see [Getting
started](getting-started.md#2-configure)).

The `allow_insecure_http` and `cookie_secure = false` lines are only for a trial on `127.0.0.1`.
The MCP specification requires HTTPS for every authorization server endpoint, so in production
set `server.public_base_url` to an `https` URL and terminate TLS in a reverse proxy
(see [Operations notes](getting-started.md#operations-notes)).

An MCP client has three ways to get a `client_id`. Pick the ones you want to support:

| Way | Use it when | Configuration |
|---|---|---|
| Client ID metadata document (CIMD) | Recommended by the specification. The client uses an `https` URL as its `client_id`. komainu implements draft 03 and the MCP specification cites draft 00 (see [Client ID metadata documents](../README.md#client-id-metadata-documents)); the draft is not final. | `[client_metadata_document]` with `enabled = true`, `allowed_hosts`, `allowed_scopes` and `access_token_audiences` |
| Dynamic client registration (DCR, [RFC 7591](https://www.rfc-editor.org/rfc/rfc7591)) | The specification deprecates it, but many MCP clients still use it. | `[registration]` with `mode` (`open` or `initial_access_token`), `allowed_scopes` and `access_token_audiences` |
| Pre-registered client | You control the client. | `komainu client create ...` with `--access-token-audience <Resource URI>` (below) |

For a pre-registered public client (a native app, for example), create it with the scope and the
audience:

```sh
komainu client create --name <name> --type public --redirect-uri <uri> --scope mcp \
  --access-token-audience <Resource URI>
```

For DCR, which the example and `scripts/mcp-e2e/run.sh` use:

```toml
[registration]
mode = "open"
allowed_scopes = ["mcp"]
access_token_audiences = ["http://127.0.0.1:8090/mcp"]
# access_token_format = "jwt"   # JWT access tokens for a JWT-verifying server (needs [signing])
```

For CIMD:

```toml
[client_metadata_document]
enabled = true
allowed_hosts = ["*.example.com"]   # empty accepts every host; use a list in production
allowed_scopes = ["mcp"]
access_token_audiences = ["https://mcp.example.com/mcp"]
# access_token_format = "jwt"   # see above
```

**Put the Resource URI of your MCP server in `access_token_audiences` of the configuration file
(DCR, CIMD) or in `--access-token-audience` (a pre-registered client).** A client sends the Resource
URI as `resource` ([RFC 8707](https://www.rfc-editor.org/rfc/rfc8707)), and komainu accepts only a
`resource` that is in the client's list. Without it the client cannot get a token for your server (a
token requested without `resource` has no audience, so `/introspect` answers `active: false`).
`mode = "open"` lets anyone register a client, and komainu has no rate limit for `POST /register`, so
limit it in the reverse proxy. See the [README](../README.md#dynamic-client-registration) for DCR
and [Client ID metadata documents](../README.md#client-id-metadata-documents) for CIMD.

## 3. Protect your MCP server

Start from the example, [`mcp_server.rs`](../crates/resource-server/examples/mcp_server.rs).
It is an `rmcp` Streamable HTTP server with one tool (`whoami`).

**Register the MCP server in komainu** as a confidential client that may introspect tokens issued
for its Resource URI:

```sh
komainu client create --name mcp-rs --grant-type client_credentials \
  --introspection-allowed --introspection-resource http://127.0.0.1:8090/mcp --output json
```

The JSON has the `client_id` and the `client_secret` that the example needs.

**Choose the Resource URI.** It is the URL of the MCP endpoint itself (`http://127.0.0.1:8090/mcp`
in the example), with a lowercase scheme and host and no trailing `/`. The same value goes in
`BearerConfig::new`, the `resource` of the protected resource metadata,
`--introspection-resource`, and the `access_token_audiences` of komainu. komainu compares them
byte for byte (see [#104](https://github.com/ryoshrimp/komainu/issues/104)).

For a JWT-verifying server, start from
[`jwt_mcp_server.rs`](../crates/resource-server/examples/jwt_mcp_server.rs) instead. It needs no client
in komainu and no secret, only `MCP_AS_ISSUER`, `MCP_RESOURCE` and `MCP_LISTEN`:
`cargo run -p komainu-resource-server --features jwt --example jwt_mcp_server`.

**Run the example:**

```sh
MCP_CLIENT_ID=<client_id> MCP_CLIENT_SECRET=<client_secret> \
  cargo run -p komainu-resource-server --features introspection --example mcp_server
```

| Variable | Required | Default |
|---|---|---|
| `MCP_CLIENT_ID` | yes | |
| `MCP_CLIENT_SECRET` | yes | |
| `MCP_AS_ISSUER` | no | `http://127.0.0.1:8080` |
| `MCP_RESOURCE` | no | `http://127.0.0.1:8090/mcp` |
| `MCP_LISTEN` | no | `127.0.0.1:8090` |

`MCP_AS_ISSUER` is komainu's `server.public_base_url` without a trailing `/`.

What the example does:

- **Protected resource metadata.** `ProtectedResourceMetadata::new(&resource)` with
  `with_authorization_server(&issuer)` and `with_scopes_supported(["mcp"])` is served at
  `/.well-known/oauth-protected-resource/mcp`, outside the layer. A request without a token gets
  `401` with `WWW-Authenticate: Bearer scope="mcp", resource_metadata="..."`, where
  `resource_metadata` points at it, which is how an MCP client finds komainu. The `scope` comes from
  `Challenge::with_scope(["mcp"])` (see `BearerLayer` below); the MCP specification has the client
  use it for its first authorization request.
- **`BearerLayer`.** `BearerLayer::new(config, verifier)` checks the token of every request to
  `/mcp` (`POST`, `GET` and `DELETE`). A token that is missing or not valid gets `401`. The example
  passes `Challenge::new().with_scope(["mcp"])?` to `BearerConfig::with_challenge`, so every `401`
  carries `scope="mcp"` (and `resource_metadata`) in `WWW-Authenticate`; the MCP specification has
  the client use this `scope` for its first authorization request.
- **Scope check.** A middleware calls `require_scopes(&["mcp"])`; a token without the scope gets
  `403` with `error="insufficient_scope"`.
- **`allowed_hosts`.** `rmcp` rejects a `Host` header that is not loopback by default. The example
  adds the host of `MCP_RESOURCE`; when you serve under another name, put that host name in
  `StreamableHttpServerConfig::with_allowed_hosts`, or every request is refused.
- **Sessions are bound to the user.** The [MCP security best
  practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices.md)
  say a server must not use the session ID as authentication and should bind a session to the user.
  The layer still checks the token on every request, and `bind_session` remembers the `client_id`
  and `sub` of the token that created the session. A request with that `Mcp-Session-Id` and a token
  of someone else gets `404`.

Two limits of the example to know before you copy it:

- `bind_session` only helps for the sessions that start with `initialize`, which is how protocol
  versions before 2026-07-28 work. `rmcp` 3.12 handles the requests of the 2026-07-28 protocol
  without a session (SEP-2567), so there is nothing to bind and the token check of
  `BearerLayer` is the only protection.
- The table of sessions is not cleaned up when `rmcp` closes an idle session, so it grows. In
  production, also remove the entries of expired sessions.

## 4. Choosing a verifier

| | Introspection (`introspection` feature of `komainu-resource-server`) | JWT (`jwt` feature of `komainu-resource-server`) |
|---|---|---|
| How | Asks komainu's `POST /introspect` about every token | Checks the signature and claims of an [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) JWT with the keys at `GET /jwks` |
| Revocation | Seen on the next request | Not seen before `exp` |
| Cost | One round trip to komainu per request | None after the keys are cached |
| Tokens | Works for every client | Only for a client with a JWT access token format (`--access-token-format jwt`, or `access_token_format = "jwt"` for DCR and CIMD) |
| Setup | `--introspection-allowed --introspection-resource` on the MCP server's client | `[signing]` on, and `--access-token-format jwt --access-token-audience <Resource URI>` on the client (DCR and CIMD: `access_token_format = "jwt"` and `access_token_audiences` in the configuration) |

Clients that register through DCR or CIMD get opaque access tokens unless you set
`access_token_format = "jwt"` in `[registration]` or `[client_metadata_document]` (this needs
`access_token_audiences` and `[signing]`; `access_token_signing_alg` is `ES256` by default). Use
the JWT verifier for clients that get JWTs and prefer to save the round trip; otherwise use
introspection. The two verifiers are described in
their module documentation: [`introspection`](../crates/resource-server/src/introspection/mod.rs) and
[`jwt`](../crates/resource-server/src/jwt/mod.rs).

## 5. Try it locally

`scripts/mcp-e2e/run.sh [opaque|jwt|all]` starts komainu and the example (`mcp_server` with
introspection for `opaque`, `jwt_mcp_server` with JWT access tokens for `jwt`; `all` is the
default), then runs a client built with the MCP TypeScript SDK through the whole flow: discovery,
registration, sign-in with PKCE, the `whoami` tool, and the scope and session checks. It
needs `cargo`, `node` 22 or later, `npm`, `curl`, `python3`, `openssl` and PostgreSQL, and ports
8080, 8090 and 9090 must be free.

```sh
docker run -d --rm --name komainu-mcp-e2e-pg -p 5432:5432 \
  -e POSTGRES_USER=komainu -e POSTGRES_PASSWORD=komainu -e POSTGRES_DB=komainu postgres:17
KOMAINU_DATABASE__URL=postgres://komainu:komainu@localhost:5432/komainu scripts/mcp-e2e/run.sh
```

It prints `mcp-e2e: ok` and exits with 0 when every check passes. `MCP_E2E_KEEP_LOGS=1` keeps the
configuration and the logs. See [scripts/mcp-e2e/README.md](../scripts/mcp-e2e/README.md). CI runs
the same script in the `mcp-e2e` job.

## 6. Known gaps

Where komainu does not yet meet the MCP specification, or MCP clients may be affected:

- [#104](https://github.com/ryoshrimp/komainu/issues/104): an uppercase scheme or host in `resource` is a different resource, because the audience is compared byte for byte.
- [#105](https://github.com/ryoshrimp/komainu/issues/105): the consent screen shows the host of the redirect URI only for unverified clients, not for pre-registered ones.
