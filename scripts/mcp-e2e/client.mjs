// End-to-end check of komainu as the authorization server of an MCP server, with the MCP
// TypeScript SDK as the client. Run by run.sh; see README.md. Prints no token or secret.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { UnauthorizedError } from "@modelcontextprotocol/sdk/client/auth.js";

const env = (name) => {
  const v = process.env[name];
  if (!v) {
    console.error(`mcp-e2e: ${name} is required`);
    process.exit(2);
  }
  return v;
};
const MCP_URL = env("MCP_URL");
const ISSUER = env("MCP_AS_ISSUER");
const USERNAME = env("MCP_E2E_USERNAME");
const PASSWORD = env("MCP_E2E_PASSWORD");
const TOKEN_FORMAT = env("MCP_E2E_TOKEN_FORMAT");
if (TOKEN_FORMAT !== "opaque" && TOKEN_FORMAT !== "jwt") {
  console.error("mcp-e2e: MCP_E2E_TOKEN_FORMAT must be opaque or jwt");
  process.exit(2);
}
const REDIRECT_URL = "http://127.0.0.1:53682/callback";

const passed = [];
function check(name, ok) {
  if (!ok) {
    console.error(`mcp-e2e: FAILED: ${name}`);
    process.exit(1);
  }
  passed.push(name);
}

// What the SDK did, seen through the `fetch` it is given.
const seen = { first: null, registered: false, tokenBodies: [] };
let tokenEndpoint;
let registrationEndpoint;
async function observingFetch(input, init) {
  const url = String(input instanceof Request ? input.url : input);
  const method = (init?.method ?? (input instanceof Request ? input.method : "GET")).toUpperCase();
  const res = await fetch(input, init);
  if (url === MCP_URL && seen.first === null) {
    seen.first = { status: res.status, challenge: res.headers.get("www-authenticate") ?? "" };
  }
  if (method === "POST" && url === registrationEndpoint && res.ok) seen.registered = true;
  if (method === "POST" && tokenEndpoint && url === tokenEndpoint) {
    seen.tokenBodies.push(String(init?.body ?? ""));
  }
  return res;
}

class Provider {
  #info;
  #tokens;
  #verifier;
  authorizationUrl;
  saved = false;
  get redirectUrl() {
    return REDIRECT_URL;
  }
  get clientMetadata() {
    return {
      client_name: "komainu mcp-e2e",
      redirect_uris: [REDIRECT_URL],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      scope: "mcp",
    };
  }
  clientInformation() {
    return this.#info;
  }
  saveClientInformation(info) {
    this.#info = info;
    this.saved = true;
  }
  tokens() {
    return this.#tokens;
  }
  saveTokens(tokens) {
    this.#tokens = tokens;
  }
  redirectToAuthorization(url) {
    this.authorizationUrl = url;
  }
  saveCodeVerifier(v) {
    this.#verifier = v;
  }
  codeVerifier() {
    return this.#verifier;
  }
}

// --- the user's side: log in, approve, and take the code from the last redirect ---
const cookies = new Map();
async function browse(url, init = {}) {
  const headers = { ...(init.headers ?? {}) };
  if (cookies.size) headers.cookie = [...cookies].map(([k, v]) => `${k}=${v}`).join("; ");
  const res = await fetch(url, { ...init, headers, redirect: "manual" });
  for (const line of res.headers.getSetCookie()) {
    const [pair] = line.split(";");
    const i = pair.indexOf("=");
    cookies.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
  }
  return res;
}

function unescapeHtml(v) {
  const named = { amp: "&", quot: '"', lt: "<", gt: ">" };
  return v.replace(/&(#x[0-9a-fA-F]+|#[0-9]+|amp|quot|lt|gt);/g, (m, e) =>
    e[0] === "#"
      ? String.fromCodePoint(e[1] === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10))
      : named[e],
  );
}

function form(html, actionSuffix) {
  for (const m of html.matchAll(/<form\b[^>]*>([\s\S]*?)<\/form>/g)) {
    const action = /action="([^"]*)"/.exec(m[0])?.[1];
    if (!action?.endsWith(actionSuffix)) continue;
    const fields = {};
    for (const i of m[1].matchAll(/<input\b[^>]*>/g)) {
      const name = /name="([^"]*)"/.exec(i[0])?.[1];
      const value = /value="([^"]*)"/.exec(i[0])?.[1];
      if (name && value !== undefined) fields[name] = unescapeHtml(value);
    }
    return { action, fields };
  }
  return null;
}

async function authorize(authorizationUrl) {
  let url = authorizationUrl.href;
  let init = {};
  for (let step = 0; step < 15; step++) {
    const res = await browse(url, init);
    init = {};
    if (res.status === 302 || res.status === 303) {
      url = new URL(res.headers.get("location"), url).href;
      if (url.startsWith(REDIRECT_URL)) return new URL(url);
      continue;
    }
    if (res.status !== 200) throw new Error(`authorization flow: HTTP ${res.status} at step ${step}`);
    const html = await res.text();
    const login = form(html, "/login");
    const decision = form(html, "/authorize/decision");
    const post = (f, extra) => ({
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ ...f.fields, ...extra }).toString(),
    });
    if (login) {
      init = post(login, { username: USERNAME, password: PASSWORD });
      url = new URL(login.action, url).href;
    } else if (decision) {
      init = post(decision, { decision: "approve" });
      url = new URL(decision.action, url).href;
    } else {
      throw new Error(`authorization flow: unknown page at step ${step}`);
    }
  }
  throw new Error("authorization flow: too many steps");
}

// --- client_credentials tokens for the checks that do not use the SDK ---
async function clientCredentialsToken(id, secret) {
  const meta = await (await fetch(`${ISSUER}/.well-known/oauth-authorization-server`)).json();
  const res = await fetch(meta.token_endpoint, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: `Basic ${Buffer.from(`${encodeURIComponent(id)}:${encodeURIComponent(secret)}`).toString("base64")}`,
    },
    body: new URLSearchParams({ grant_type: "client_credentials", resource: MCP_URL }),
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(`client_credentials token request: HTTP ${res.status} ${body.error ?? ""}`);
  }
  return (await res.json()).access_token;
}

const mcpHeaders = (token, extra = {}) => ({
  accept: "application/json, text/event-stream",
  "content-type": "application/json",
  authorization: `Bearer ${token}`,
  ...extra,
});
const rpc = (id, method, params) => JSON.stringify({ jsonrpc: "2.0", id, method, params });

async function main() {
  const meta = await (await fetch(`${ISSUER}/.well-known/oauth-authorization-server`)).json();
  tokenEndpoint = meta.token_endpoint;
  registrationEndpoint = meta.registration_endpoint;

  const provider = new Provider();
  const connect = async () => {
    const client = new Client({ name: "mcp-e2e", version: "0.0.0" });
    const transport = new StreamableHTTPClientTransport(new URL(MCP_URL), {
      authProvider: provider,
      fetch: observingFetch,
    });
    await client.connect(transport);
    return { client, transport };
  };

  // Discovery, registration and the redirect to the authorization endpoint.
  const first = await connect().then(
    () => null,
    (e) => e,
  );
  if (!(first instanceof UnauthorizedError)) throw first ?? new Error("connected without a token");

  check(
    "1 first request: 401 with scope mcp and resource_metadata",
    seen.first?.status === 401 &&
      seen.first.challenge.includes('scope="mcp"') &&
      /resource_metadata="[^"]+"/.test(seen.first.challenge),
  );
  const prmUrl = /resource_metadata="([^"]+)"/.exec(seen.first.challenge)[1];
  const prm = await (await fetch(prmUrl)).json();
  check("2 PRM lists the komainu issuer", prm.authorization_servers?.includes(ISSUER));
  check("3 dynamic registration happened", seen.registered && provider.saved && !!provider.clientInformation()?.client_id);
  const authz = provider.authorizationUrl;
  check(
    "4 authorization URL has S256 and resource",
    authz?.searchParams.get("code_challenge_method") === "S256" &&
      authz.searchParams.get("resource") === MCP_URL,
  );

  const redirected = await authorize(authz);
  check("5 authorization response has iss", redirected.searchParams.get("iss") === ISSUER);
  const code = redirected.searchParams.get("code");
  if (!code) throw new Error("no code in the authorization response");

  // Finish the authorization, then connect again with the token.
  const t0 = new StreamableHTTPClientTransport(new URL(MCP_URL), {
    authProvider: provider,
    fetch: observingFetch,
  });
  await t0.finishAuth(code);
  check(
    "6 token request has resource",
    seen.tokenBodies.some((b) => new URLSearchParams(b).get("resource") === MCP_URL),
  );

  const { client, transport } = await connect();
  const tools = await client.listTools();
  check("7 tools/list has whoami", tools.tools.some((t) => t.name === "whoami"));
  const who = await client.callTool({ name: "whoami", arguments: {} });
  const text = who.content?.map((c) => c.text ?? "").join("") ?? "";
  const parsed = /^client_id=(\S+) sub=(\S+) scope=(.*)$/.exec(text);
  check(
    "8 whoami shows the registered client_id and scope mcp",
    !!parsed &&
      parsed[1] === provider.clientInformation().client_id &&
      parsed[3].split(" ").includes("mcp"),
  );

  // A token without the scope mcp.
  const other = await clientCredentialsToken(env("MCP_E2E_OTHER_CLIENT_ID"), env("MCP_E2E_OTHER_CLIENT_SECRET"));
  const denied = await fetch(MCP_URL, {
    method: "POST",
    headers: mcpHeaders(other),
    body: rpc(1, "initialize", {
      protocolVersion: "2025-11-25",
      capabilities: {},
      clientInfo: { name: "mcp-e2e-other", version: "0.0.0" },
    }),
  });
  const challenge = denied.headers.get("www-authenticate") ?? "";
  check(
    "9 token without scope mcp: 403 insufficient_scope",
    denied.status === 403 && challenge.includes('error="insufficient_scope"') && challenge.includes('scope="mcp"'),
  );

  // The session of item 7 is bound to the client that created it.
  const sessionId = transport.sessionId;
  const second = await clientCredentialsToken(env("MCP_E2E_SECOND_CLIENT_ID"), env("MCP_E2E_SECOND_CLIENT_SECRET"));
  const hijack = await fetch(MCP_URL, {
    method: "POST",
    headers: mcpHeaders(second, { "mcp-session-id": sessionId ?? "" }),
    body: rpc(2, "tools/list", {}),
  });
  check("10 another client's token cannot use the session (404)", !!sessionId && hijack.status === 404);

  // The format of the access token the SDK saved. The token is never printed.
  const decodeJson = (part) => {
    try {
      return JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
    } catch {
      return null;
    }
  };
  const accessToken = String(provider.tokens()?.access_token ?? "");
  const parts = accessToken.split(".");
  const header = parts.length === 3 ? decodeJson(parts[0]) : null;
  const payload = parts.length === 3 ? decodeJson(parts[1]) : null;
  const audOk = Array.isArray(payload?.aud)
    ? payload.aud.includes(MCP_URL)
    : payload?.aud === MCP_URL;
  check(
    `11 access token format is ${TOKEN_FORMAT}`,
    TOKEN_FORMAT === "jwt"
      ? header?.typ === "at+jwt" && audOk
      : accessToken !== "" && header === null,
  );

  await client.close();
  for (const name of passed) console.log(`ok: ${name}`);
  console.log("mcp-e2e: ok");
}

main().catch((e) => {
  console.error(`mcp-e2e: error: ${e?.message ?? e}`);
  process.exit(1);
});
