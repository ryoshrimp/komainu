# FAPI 2.0 with komainu

A guide for running komainu as an authorization server for
[FAPI 2.0](https://openid.net/specs/fapi-security-profile-2_0-final.html) clients. It takes you from an empty database
to a FAPI client that gets tokens with DPoP and with mutual TLS, and then goes on to signed requests and responses and
to a resource server. It is for trying komainu on your machine: it uses plain HTTP on `localhost` and a test CA, which
are not a setup for production.

## 1. Overview

FAPI 2.0 is two specifications. The
[Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html) narrows OAuth 2.0 for APIs that
need strong security. [Message Signing](https://openid.net/specs/fapi-message-signing-2_0-final.html) adds signatures
to the requests and the responses. In komainu, FAPI is a setting of each client, and the client options below select
what the server does for it:

| What FAPI asks for | Client option | In this guide |
|---|---|---|
| Use the FAPI 2.0 Security Profile | `--security-profile fapi2` | section 3 |
| Push every authorization request (PAR, RFC 9126) | `--require-pushed-authorization-requests` (set by the profile) | section 4 |
| Authenticate with `private_key_jwt` or with mutual TLS | `--auth-method` | sections 3 and 6 |
| Bind the access token to a DPoP key or to a certificate | `--dpop-bound-access-tokens`, `--tls-client-certificate-bound-access-tokens` | sections 4 and 7 |
| Sign the authorization request (JAR, RFC 9101) | `--require-signed-request-object` | section 8 |
| Sign the authorization response (JARM) | `--response-mode jwt` | section 9 |
| Sign the introspection response (RFC 9701) | `--introspection-signed-response-alg` of the client that introspects (`ES256` by default) | section 10 |
| Check the access token at the API | `komainu-resource-server` | sections 11 and 12 |

The guide has three parts. Sections 2 to 4 register a client and get a token. Sections 5 to 7 add mutual TLS
behind a proxy. Sections 8 to 13 sign the messages, protect an API, and point to the conformance tests.

A request in this guide goes like this:

1. The client pushes its authorization request to `/par`, authenticated with a client assertion signed with its private
   key (`private_key_jwt`), and with a DPoP proof.
2. The user signs in and consents at `/authorize`, which gets only the `request_uri`.
3. The client exchanges the `code` at `/token` with a new assertion and a DPoP proof, and gets a DPoP-bound access
   token.
4. For mutual TLS, a client sends the same requests with its certificate to a proxy at `https://localhost:9443`,
   and the token is bound to the certificate.

For what komainu meets in the two specifications, see
[docs/security/fapi2-security-profile.md](security/fapi2-security-profile.md) and
[docs/security/fapi2-message-signing.md](security/fapi2-message-signing.md).

## 2. Before you start

Finish sections 1 to 4 of [Getting started](getting-started.md): a PostgreSQL database, the `komainu` binary,
a `komainu.toml`, `komainu migrate`, and the user `alice`. Run every command in this guide in the repository
root, where `komainu.toml` is, and from the same shell as in Getting started (the `PATH` has `target/release`).
You also need `curl`, `jq`, `openssl` 3 and, for the proxy in section 5, Docker.

Later sections need signing keys: the signed authorization and introspection responses, and JWT access tokens (see
[Enable signing keys](getting-started.md#7-enable-signing-keys-optional)). If you already set
`KOMAINU_SIGNING__ENCRYPTION_KEY` in section 7 of Getting started, use that value and do not make a new one: a new key
cannot decrypt the signing keys that komainu stored. In that case, skip the first line of the block below (the one that
makes a key) and keep your value. Otherwise make one. Set the key encryption key and the issuer, then stop
`komainu serve` if it is running (Ctrl-C) and start it again in this shell:

```sh
export KOMAINU_SIGNING__ENCRYPTION_KEY=$(komainu key generate-encryption-key)
export ISSUER=http://localhost:8080
komainu serve
```

`komainu serve` stays in the foreground, so run the rest in another terminal. There, put `target/release` in the
`PATH` as in Getting started, and export `ISSUER`. Only `komainu serve` and the commands that use the signing keys, such
as `komainu key list`, need the key encryption key. To use them in this terminal, export the same value here; print it
(`echo $KOMAINU_SIGNING__ENCRYPTION_KEY`) in the first terminal before you start `komainu serve` there, and keep it.
When you start `komainu serve` again in section 5, use the same value.

The client side of this guide uses `fapi_client`, a small example that makes the keys, the client assertions, the
DPoP proofs and the signatures of a client, and checks the JWTs that komainu returns. It is a helper for trying
komainu, not a client library. The API of section 11 uses `fapi_resource_server`, another example. Build both once:

```sh
cargo build --release -p komainu --example fapi_client --features http-signatures
cargo build --release -p komainu-resource-server --example fapi_resource_server \
  --features introspection-jwt,dpop,mtls,http-signatures
export PATH="$PWD/target/release/examples:$PATH"
fapi_client key | head -1
```

The last command prints `-----BEGIN PRIVATE KEY-----`.

The guide keeps its keys, certificates and client records in `fapi2-demo/`. **They include private keys and client
secrets: do not commit them, and delete the directory when you are done.**

```sh
mkdir fapi2-demo
```

The values that a later section needs (`CLIENT_ID`, `RS_ID` and so on) are shell variables. If you open a new shell,
set them again from the files in `fapi2-demo/`. komainu reads `komainu.toml` at start: after you change it, stop
`komainu serve` and start it again.

Check: `curl -s $ISSUER/jwks | jq '.keys | length'` prints `1`.

## 3. Register a FAPI client

A FAPI client signs with a private key, so it starts with a key and the public half as a JWK Set. `jwks` writes the
JWK Set that komainu stores for the client; it has the public key only, and its `kid` is the thumbprint of the key:

```sh
fapi_client key > fapi2-demo/client.pem
fapi_client jwks --key fapi2-demo/client.pem > fapi2-demo/client-jwks.json
jq . fapi2-demo/client-jwks.json
```

```json
{
  "keys": [
    {
      "alg": "ES256",
      "crv": "P-256",
      "kid": "xdtr9lr2sIqKOLbxQGTDnnu1sgeBRZ6XEb0F_6NM1o4",
      "kty": "EC",
      "use": "sig",
      "x": "zGXG_Cp98ga1bpBSMtBTDwqaeRp470pOup2qO1kxyGc",
      "y": "Av7TioP2zzMvRWIiAFVim2GRnA7VBEQYeiiyTwMvu7Q"
    }
  ]
}
```

Register the client with the profile:

```sh
komainu client create --name fapi-demo \
  --security-profile fapi2 \
  --jwks-file fapi2-demo/client-jwks.json \
  --redirect-uri https://localhost:3000/callback \
  --grant-type authorization_code --grant-type refresh_token --scope "read write" \
  --access-token-audience http://localhost:8090/resource \
  --output json > fapi2-demo/client.json
CLIENT_ID=$(jq -r .client_id fapi2-demo/client.json)
jq '{client_id, auth_method, dpop_bound_access_tokens, require_pushed_authorization_requests, access_token_signing_alg, introspection_signed_response_alg}' fapi2-demo/client.json
```

```json
{
  "client_id": "01a2972b-d9dd-7bdf-ab80-1eba8ea04bbf",
  "auth_method": "private_key_jwt",
  "dpop_bound_access_tokens": true,
  "require_pushed_authorization_requests": true,
  "access_token_signing_alg": "ES256",
  "introspection_signed_response_alg": "ES256"
}
```

`--access-token-audience` is the identifier of the API that the token is for. This guide uses
`http://localhost:8090/resource` for every client, and the resource server of section 11 serves it. A token with no
audience is `{"active":false}` at the introspection endpoint, so a client that has none cannot call such an API.

You gave the profile and a key, and the client got the rest. Without other options, the client:

- is confidential and authenticates with `private_key_jwt` (`--auth-method`);
- gets DPoP-bound access tokens (`--dpop-bound-access-tokens`), or, with `tls_client_auth` or
  `self_signed_tls_client_auth`, access tokens bound to its client certificate
  (`--tls-client-certificate-bound-access-tokens`, needs `proxy.client_cert`; see sections 5 to 7), and must push
  its authorization requests to `/par` (`--require-pushed-authorization-requests`), and `/par` requires its
  `redirect_uri`;
- has access tokens and introspection responses signed with `ES256` (`--access-token-signing-alg`
  and `--introspection-signed-response-alg`);
- has an authorization code that lives 60 seconds at most and a `request_uri` that lives 599
  seconds at most, and the `iat` of its DPoP proofs may be off by `dpop.iat_leeway_secs` held
  within 10 to 60 seconds;
- must put the issuer identifier, as a string, in the `aud` of its client assertion, and use `ES256`
  for every JWS it sends (client assertion, `jwt-bearer` assertion, DPoP proof, software statement).

A value that breaks one of these (`--auth-method client_secret_basic`, `--type public`,
`--dpop-bound-access-tokens false` for a `private_key_jwt` client, `--access-token-signing-alg RS256`)
is refused with exit code 2. A FAPI client must have `--dpop-bound-access-tokens` or
`--tls-client-certificate-bound-access-tokens`, or both. At `create`, giving one of them fills the
other (`--tls-client-certificate-bound-access-tokens true` alone gives `dpop_bound_access_tokens`
`false`). `client update` keeps an omitted value, so to move a DPoP client to certificate-bound
tokens, pass `--tls-client-certificate-bound-access-tokens true --dpop-bound-access-tokens false`.

To add the profile to a client that exists, run
`komainu client update <client_id> --security-profile fapi2`; it fills the omitted values and fails
when the client uses an authentication method other than `private_key_jwt`, `tls_client_auth` and
`self_signed_tls_client_auth`.
To remove it, run `komainu client update <client_id> --security-profile none`. The values that the
profile set stay as they are.

A client can ask for the profile with `security_profile` in its Dynamic Client Registration request
or in its Client ID Metadata Document, and the same rules apply (DCR answers
`400 invalid_client_metadata`). A document must name `private_key_jwt` itself, because an omitted
method means `none`, which the profile does not allow. DCR cannot remove the profile. A client that comes from a
Client ID Metadata Document cannot lose it at all: the operator cannot update such a client, and a document
that drops `security_profile` is refused on the next fetch. To stop using the profile for it, delete
the client. The URL is free again only after the cleanup job purges the deleted row; then the
client is created again from the document, and it is not a FAPI client if the document has no
`security_profile`.

The authorization server metadata describes the whole server, so it does not change for a FAPI
client.

### Register the resource server

The API checks an access token by asking komainu (token introspection, RFC 7662). For that it is a client of
komainu, too: a confidential client that may introspect the tokens whose audience is its own URI. It is a client
of its own, not a FAPI client, so it uses a secret. Sections 7, 10 and 11 use it:

```sh
komainu client create --name fapi-rs --grant-type client_credentials \
  --introspection-allowed --introspection-resource http://localhost:8090/resource \
  --output json > fapi2-demo/resource-server.json
RS_ID=$(jq -r .client_id fapi2-demo/resource-server.json)
RS_SECRET=$(jq -r .client_secret fapi2-demo/resource-server.json)
```

The `client_secret` is in the file, because it cannot be shown again.

Check: `komainu client list` has `fapi-demo` and `fapi-rs`, and `echo "$CLIENT_ID" "$RS_ID"` prints two ids.

## 4. Get a token

A FAPI client pushes its authorization request, so the first request goes to `/par`. It carries the client
assertion (`private_key_jwt`) and a DPoP proof, which binds the code to the DPoP key. The DPoP key is not the key of
the assertion. A client assertion has a random `jti` that komainu accepts once, so make a new one for every request.
Make a PKCE pair, the DPoP key, and push the request:

```sh
fapi_client key > fapi2-demo/dpop.pem
VERIFIER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
ASSERTION=$(fapi_client assertion --key fapi2-demo/client.pem --client-id $CLIENT_ID --aud $ISSUER)
DPOP=$(fapi_client dpop --key fapi2-demo/dpop.pem --method POST --url $ISSUER/par)
curl -s $ISSUER/par -H "DPoP: $DPOP" \
  -d client_id=$CLIENT_ID \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion=$ASSERTION \
  -d response_type=code -d scope=read -d state=xyz \
  --data-urlencode redirect_uri=https://localhost:3000/callback \
  -d code_challenge=$CHALLENGE -d code_challenge_method=S256 \
  | tee fapi2-demo/par.json | jq .
```

```json
{
  "request_uri": "urn:ietf:params:oauth:request_uri:qkD8Kzc5...",
  "expires_in": 60
}
```

The response is HTTP 201. Now the user. The browser gets only the `client_id` and the `request_uri`; the request
itself stays at komainu. Print the URL, and open it in a browser **within 60 seconds**, the life of the
`request_uri`:

```sh
echo "$ISSUER/authorize?client_id=$CLIENT_ID&request_uri=$(jq -r .request_uri fapi2-demo/par.json)"
```

Sign in as `alice` and allow the access. The browser is redirected to
`https://localhost:3000/callback?code=...&state=xyz&iss=http%3A%2F%2Flocalhost%3A8080` (nothing needs to listen
there). Copy the `code` from the address bar (it is valid for 60 seconds and works once). The `iss` is the issuer
identifier that komainu adds to every authorization response (RFC 9207); a client compares it with the issuer it
started with:

```sh
CODE=...
```

Send the code to `/token` with a new assertion and a DPoP proof for the token endpoint:

```sh
ASSERTION=$(fapi_client assertion --key fapi2-demo/client.pem --client-id $CLIENT_ID --aud $ISSUER)
DPOP=$(fapi_client dpop --key fapi2-demo/dpop.pem --method POST --url $ISSUER/token)
curl -s $ISSUER/token -H "DPoP: $DPOP" \
  -d grant_type=authorization_code -d client_id=$CLIENT_ID \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion=$ASSERTION \
  -d code=$CODE -d code_verifier=$VERIFIER \
  --data-urlencode redirect_uri=https://localhost:3000/callback \
  | tee fapi2-demo/token.json | jq .
```

```json
{
  "access_token": "qUIVtBxV...",
  "token_type": "DPoP",
  "expires_in": 3600,
  "refresh_token": "sGR63mq5...",
  "scope": "read"
}
```

`token_type` is `DPoP`: the token is bound to the key of `dpop.pem`. Use the refresh token the same way. komainu does
not rotate the refresh token of a FAPI client, so the answer has no new one, and the same refresh token works until
the grant ends. The DPoP proof has to be made with the same key:

```sh
REFRESH_TOKEN=$(jq -r .refresh_token fapi2-demo/token.json)
ASSERTION=$(fapi_client assertion --key fapi2-demo/client.pem --client-id $CLIENT_ID --aud $ISSUER)
DPOP=$(fapi_client dpop --key fapi2-demo/dpop.pem --method POST --url $ISSUER/token)
curl -s $ISSUER/token -H "DPoP: $DPOP" \
  -d grant_type=refresh_token -d refresh_token=$REFRESH_TOKEN -d client_id=$CLIENT_ID \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion=$ASSERTION | jq .
```

```json
{
  "access_token": "vitAinUe...",
  "token_type": "DPoP",
  "expires_in": 3600,
  "scope": "read"
}
```

A request that breaks a rule of the profile fails. These are what you see when you break one step:

| What you do | Response |
|---|---|
| Send the user to `/authorize` with the parameters in the URL, not a `request_uri` | The browser goes to the sign-in page, and after the user signs in, it is redirected to `https://localhost:3000/callback?error=invalid_request&error_description=pushed+authorization+request+is+required&state=xyz&iss=...` |
| Make the assertion with `--aud $ISSUER/par`, the URL of the endpoint, not the issuer | `401 {"error":"invalid_client","error_description":"Client authentication failed."}` |
| Send a request to `/token` without a `DPoP` header | `400 {"error":"invalid_dpop_proof","error_description":"The DPoP proof is invalid."}` |
| Register a client with `--security-profile fapi2 --auth-method client_secret_basic` | Exit code 2: `error: client invariant violated: fapi2 client must use private_key_jwt, tls_client_auth or self_signed_tls_client_auth` |

Check: the response of `/token` is `200` with `"token_type": "DPoP"`.

## 5. Set up the proxy for mutual TLS

komainu does not end TLS. For mutual TLS a proxy in front of it asks the client for a certificate and passes the
certificate to komainu in the `Client-Cert` header (RFC 9440). This guide runs [Caddy](https://caddyserver.com/) on
`https://localhost:9443`. Mutual TLS requests go only to that host. `http://localhost:8080` stays as it is.

First, the certificates. The server certificate is for `localhost`, and `curl` trusts it with `--cacert`. The test CA
issues the client certificates of section 6, and komainu trusts it for `tls_client_auth`:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out fapi2-demo/server.key
openssl req -x509 -new -key fapi2-demo/server.key -subj "/CN=localhost" -days 30 -sha256 \
  -out fapi2-demo/server.crt \
  -addext "subjectAltName=DNS:localhost" -addext "extendedKeyUsage=serverAuth"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out fapi2-demo/client-ca.key
openssl req -x509 -new -key fapi2-demo/client-ca.key -subj "/CN=komainu demo client CA" -days 30 -sha256 \
  -out fapi2-demo/client-ca.crt \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash"
```

**These are throwaway test certificates, valid for 30 days. For production use your own CA and its procedures.**

Write the Caddyfile. The proxy passes `/resource` to the API of section 11 and everything else to komainu, and in
both cases it puts the certificate it saw in `Client-Cert` as RFC 9440 wants it (the DER certificate in standard base64
between colons) and removes `Client-Cert-Chain`:

```sh
cat > fapi2-demo/Caddyfile <<'EOF'
{
	auto_https off
	admin off
}
https://localhost:9443 {
	tls /demo/server.crt /demo/server.key {
		client_auth {
			mode request
		}
	}
	@resource path /resource*
	reverse_proxy @resource 127.0.0.1:8090 {
		header_up Client-Cert ":{http.request.tls.client.certificate_der_base64}:"
		header_up -Client-Cert-Chain
	}
	reverse_proxy 127.0.0.1:8080 {
		header_up Client-Cert ":{http.request.tls.client.certificate_der_base64}:"
		header_up -Client-Cert-Chain
	}
}
EOF
```

`mode request` makes Caddy ask for a certificate but not verify it, and not require one: komainu checks the
certificate itself, and some clients of the same host (`/token` with a secret, for example) have none. `header_up`
sets `Client-Cert` whatever the client sent, so a client that comes through the proxy cannot forge it. A request with no
certificate gets the value `::`, which komainu reads as no certificate (it logs a warning,
`ignored the client certificate headers`). This proxy also removes `Client-Cert-Chain`, so komainu sees only the leaf
certificate, and `tls_client_auth` works only for a certificate that a trust anchor issued directly.

Start Caddy in Docker. `--network host` lets it reach komainu on `127.0.0.1`, and works on Linux. With Docker Desktop,
turn on host networking in its settings, or run Caddy directly:

```sh
docker run -d --name fapi2-caddy --network host -v "$PWD/fapi2-demo:/demo:ro" \
  caddy:2 caddy run --config /demo/Caddyfile
```

Tell komainu about the proxy. Add the following to `komainu.toml` (if it already has `[proxy]` or `[oauth]`, add the
keys to those sections):

```toml
[proxy]
trusted = ["127.0.0.1"]
client_cert = true
mtls_base_url = "https://localhost:9443"

[oauth]
tls_client_auth_trust_anchors = "fapi2-demo/client-ca.crt"
```

| Setting | Meaning |
|---|---|
| `proxy.trusted` | The proxies whose `Client-Cert` komainu believes. Caddy connects from `127.0.0.1` |
| `proxy.client_cert` | Turns on mutual TLS: `self_signed_tls_client_auth` and, with the trust anchors, `tls_client_auth` |
| `proxy.mtls_base_url` | The host where the proxy asks for a certificate. The metadata lists the endpoints on it in `mtls_endpoint_aliases` (RFC 8705 §5), and a FAPI client uses them |
| `oauth.tls_client_auth_trust_anchors` | The PEM file of the CA certificates that issue your clients' certificates |

Stop `komainu serve` (Ctrl-C) and start it again (`komainu serve`, in the shell of section 2). Then read the metadata:

```sh
curl -s $ISSUER/.well-known/oauth-authorization-server | jq .mtls_endpoint_aliases
curl -s --cacert fapi2-demo/server.crt https://localhost:9443/.well-known/oauth-authorization-server | jq .issuer
```

```json
{
  "token_endpoint": "https://localhost:9443/token",
  "revocation_endpoint": "https://localhost:9443/revoke",
  "introspection_endpoint": "https://localhost:9443/introspect",
  "pushed_authorization_request_endpoint": "https://localhost:9443/par"
}
"http://localhost:8080"
```

komainu believes `Client-Cert` from every address in `proxy.trusted`, so what the proxy does is part of the security of
mutual TLS. In this guide, a client on your machine can also call `http://localhost:8080` directly. Its address,
`127.0.0.1`, is in `proxy.trusted`, so it can put the certificate of another client, which is not a secret, in
`Client-Cert` and be taken for that client. Only a request through the proxy at 9443 cannot do this. That is fine on
your machine and wrong for production. In production, the proxy (Caddy or another) has to do these things:

- ask the client for a certificate in the TLS handshake and check that the client holds its private key, but do not
  check the certificate against a CA (komainu does that), and do not require one;
- put the leaf certificate in `Client-Cert` as the DER in standard base64 between colons (RFC 9440), and the
  intermediate CA certificates, if any, in `Client-Cert-Chain`;
- delete or overwrite any `Client-Cert` and `Client-Cert-Chain` that comes from outside, also when the client sent no
  certificate;
- be the only way to reach komainu from the addresses in `proxy.trusted`: no other host or program at those addresses
  may connect to komainu directly.

To have komainu check a chain through an intermediate CA, send the intermediate CA certificates in `Client-Cert-Chain`;
the Caddyfile of this guide removes the header, so it does not.

nginx cannot make the `Client-Cert` value with its own variables: `$ssl_client_escaped_cert` is a URL-encoded PEM, not
the DER in base64. Because of that, this guide uses only Caddy.

Check: the first `curl` lists four URLs on `https://localhost:9443`, and the second prints `"http://localhost:8080"`.

## 6. Authenticate with a certificate

A client that authenticates with mutual TLS has no key to sign an assertion with: its certificate is its credential
(RFC 8705 §2). This section registers one client for each way komainu knows the certificate, and gets a token with
`client_credentials`, which needs no browser. Send the request to `https://localhost:9443`, with the `client_id`.
In the authorization code flow, the client sends `/par` and `/token` to `https://localhost:9443` the same way,
and the browser still opens `/authorize` on `http://localhost:8080`.

### With a certificate from a CA

`tls_client_auth` trusts a certificate that a CA in `oauth.tls_client_auth_trust_anchors` issued, and compares one
attribute of it with what you registered: here a DNS name in the subject alternative names. Make a client
certificate with the test CA:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out fapi2-demo/client-tls.key
openssl req -new -key fapi2-demo/client-tls.key -subj "/CN=komainu demo client" -out fapi2-demo/client-tls.csr
printf 'subjectAltName=DNS:client.example.test\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' \
  > fapi2-demo/client-tls.ext
openssl x509 -req -in fapi2-demo/client-tls.csr -CA fapi2-demo/client-ca.crt -CAkey fapi2-demo/client-ca.key \
  -CAcreateserial -days 30 -sha256 -extfile fapi2-demo/client-tls.ext -out fapi2-demo/client-tls.crt
```

`openssl` prints `Certificate request self-signature ok` and the subject. Register the client and ask for a token:

```sh
komainu client create --name fapi-mtls --security-profile fapi2 \
  --auth-method tls_client_auth --tls-client-auth-san-dns client.example.test \
  --grant-type client_credentials --scope read \
  --access-token-audience http://localhost:8090/resource \
  --output json > fapi2-demo/client-mtls.json
TLS_ID=$(jq -r .client_id fapi2-demo/client-mtls.json)
jq '{auth_method, dpop_bound_access_tokens, tls_client_certificate_bound_access_tokens}' fapi2-demo/client-mtls.json

curl -s --cacert fapi2-demo/server.crt \
  --cert fapi2-demo/client-tls.crt --key fapi2-demo/client-tls.key \
  https://localhost:9443/token \
  -d grant_type=client_credentials -d client_id=$TLS_ID -d scope=read | tee fapi2-demo/tls-token.json | jq .
```

```json
{
  "auth_method": "tls_client_auth",
  "dpop_bound_access_tokens": false,
  "tls_client_certificate_bound_access_tokens": true
}
{
  "access_token": "3d0Ojmns...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "read"
}
```

The profile gave the client certificate-bound tokens, not DPoP-bound ones (section 3), and `token_type` stays `Bearer`:
a certificate-bound token is a Bearer token plus a check of the certificate at the API (section 7). Without a
certificate, komainu cannot know the client:

```sh
curl -s -i --cacert fapi2-demo/server.crt https://localhost:9443/token \
  -d grant_type=client_credentials -d client_id=$TLS_ID -d scope=read
```

```text
HTTP/2 401
...

{"error":"invalid_client","error_description":"Client authentication failed."}
```

The same answer comes for a certificate from another CA, and for a certificate whose DNS name is not the registered one.
The reason is in the `client_authentication.failed` audit event (`no_client_certificate`,
`untrusted_certificate`, `subject_mismatch`), not in the response.

Check: the request with the certificate is `200`, and the request without it is `401` with `invalid_client`.

### With a self-signed certificate

`self_signed_tls_client_auth` needs no CA. You register the certificate itself, in the JWK Set of the client, and the
client is authenticated when it presents that certificate. `jwks --cert` puts the certificate in the `x5c` of the
key, and fails if the certificate is not for that key:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out fapi2-demo/client-self.key
openssl req -x509 -new -key fapi2-demo/client-self.key -subj "/CN=komainu demo self-signed client" -days 30 -sha256 \
  -addext "keyUsage=critical,digitalSignature" -out fapi2-demo/client-self.crt
fapi_client jwks --key fapi2-demo/client-self.key --cert fapi2-demo/client-self.crt > fapi2-demo/client-self-jwks.json

komainu client create --name fapi-self --security-profile fapi2 \
  --auth-method self_signed_tls_client_auth --jwks-file fapi2-demo/client-self-jwks.json \
  --grant-type client_credentials --scope read \
  --access-token-audience http://localhost:8090/resource \
  --output json > fapi2-demo/client-self.json
SELF_ID=$(jq -r .client_id fapi2-demo/client-self.json)

curl -s --cacert fapi2-demo/server.crt \
  --cert fapi2-demo/client-self.crt --key fapi2-demo/client-self.key \
  https://localhost:9443/token \
  -d grant_type=client_credentials -d client_id=$SELF_ID -d scope=read | tee fapi2-demo/self-token.json | jq .
```

```json
{
  "access_token": "SZbowBEI...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "read"
}
```

Another certificate does not work for this client, even one from the trusted CA. Try the certificate of the first
client:

```sh
curl -s --cacert fapi2-demo/server.crt \
  --cert fapi2-demo/client-tls.crt --key fapi2-demo/client-tls.key \
  https://localhost:9443/token \
  -d grant_type=client_credentials -d client_id=$SELF_ID -d scope=read
```

```json
{"error":"invalid_client","error_description":"Client authentication failed."}
```

Check: the token request with `client-self.crt` is `200`, and the one with `client-tls.crt` is `401` with
`invalid_client`.

## 7. Certificate-bound access tokens

A token that is bound to a certificate carries the hash of it, `cnf` with `x5t#S256` (RFC 8705 §3). Ask komainu about
the token of the first client. The resource server of section 3 may introspect it, because its audience is the
resource server's URI:

```sh
TOKEN=$(jq -r .access_token fapi2-demo/tls-token.json)
curl -s -u "$RS_ID:$RS_SECRET" -d token="$TOKEN" $ISSUER/introspect | jq .
```

```json
{
  "active": true,
  "scope": "read",
  "client_id": "01a2972d-88d2-7ab4-bd39-07983f7921be",
  "token_type": "Bearer",
  "exp": 1797836283,
  "iat": 1797832683,
  "sub": "01a2972d-88d2-7ab4-bd39-07983f7921be",
  "aud": "http://localhost:8090/resource",
  "iss": "http://localhost:8080",
  "cnf": {
    "x5t#S256": "qgVS_xUb6BHMdMZ_JpyRxj4Lleuw5501lbAGBsQtjnI"
  }
}
```

The `x5t#S256` is the SHA-256 of the DER of the client certificate, in base64url without padding. Make it yourself:

```sh
openssl x509 -in fapi2-demo/client-tls.crt -outform der | openssl dgst -sha256 -binary \
  | openssl base64 -A | tr '+/' '-_' | tr -d '='
```

```text
qgVS_xUb6BHMdMZ_JpyRxj4Lleuw5501lbAGBsQtjnI
```

An API that gets this token must check that the caller presents the same certificate (section 11).

A client does not have to authenticate with its certificate to get such a token. A `private_key_jwt` client can ask
for certificate-bound tokens with `--tls-client-certificate-bound-access-tokens true`. It signs its assertion as
before, and sends the certificate only in the TLS handshake; the `aud` of the assertion is still the issuer, not the
mutual TLS URL. Keep `--dpop-bound-access-tokens false` for this client, or it needs a DPoP proof as in section 4:

```sh
komainu client create --name fapi-pkjwt-mtls --security-profile fapi2 \
  --jwks-file fapi2-demo/client-jwks.json \
  --tls-client-certificate-bound-access-tokens true --dpop-bound-access-tokens false \
  --grant-type client_credentials --scope read \
  --access-token-audience http://localhost:8090/resource \
  --output json > fapi2-demo/client-pkjwt-mtls.json
PK_ID=$(jq -r .client_id fapi2-demo/client-pkjwt-mtls.json)

ASSERTION=$(fapi_client assertion --key fapi2-demo/client.pem --client-id $PK_ID --aud $ISSUER)
curl -s --cacert fapi2-demo/server.crt \
  --cert fapi2-demo/client-tls.crt --key fapi2-demo/client-tls.key \
  https://localhost:9443/token \
  -d grant_type=client_credentials -d client_id=$PK_ID -d scope=read \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion=$ASSERTION | tee fapi2-demo/pk-token.json | jq .
TOKEN=$(jq -r .access_token fapi2-demo/pk-token.json)
curl -s -u "$RS_ID:$RS_SECRET" -d token="$TOKEN" $ISSUER/introspect | jq -c '{token_type, cnf}'
```

```json
{
  "access_token": "2WFh3AgK...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "read"
}
{"token_type":"Bearer","cnf":{"x5t#S256":"qgVS_xUb6BHMdMZ_JpyRxj4Lleuw5501lbAGBsQtjnI"}}
```

Here the certificate is used only to bind the token, so komainu does not check who issued it, and even a self-signed
one that komainu has never seen will do; the client is known by its assertion. The key of the certificate has to be
P-256 or RSA of 2048 to 4096 bits. A certificate with another key (P-384 or Ed25519, for example) is treated as no
certificate. Such a client must send a certificate or a DPoP proof, or the token endpoint answers `400
invalid_request`. When a request has both, the DPoP proof wins and the token is bound to the DPoP key:

```sh
ASSERTION=$(fapi_client assertion --key fapi2-demo/client.pem --client-id $PK_ID --aud $ISSUER)
DPOP=$(fapi_client dpop --key fapi2-demo/dpop.pem --method POST --url https://localhost:9443/token)
curl -s --cacert fapi2-demo/server.crt \
  --cert fapi2-demo/client-tls.crt --key fapi2-demo/client-tls.key \
  https://localhost:9443/token -H "DPoP: $DPOP" \
  -d grant_type=client_credentials -d client_id=$PK_ID -d scope=read \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion=$ASSERTION | tee fapi2-demo/pk-token.json | jq .
TOKEN=$(jq -r .access_token fapi2-demo/pk-token.json)
curl -s -u "$RS_ID:$RS_SECRET" -d token="$TOKEN" $ISSUER/introspect | jq -c '{token_type, cnf}'
```

```json
{
  "access_token": "6vL_5Tp1...",
  "token_type": "DPoP",
  "expires_in": 3600,
  "scope": "read"
}
{"token_type":"DPoP","cnf":{"jkt":"yTxZMWlUWsvxnz4oZ1KSveniETkXlWVRcdeqcgMm00E"}}
```

The `htu` of the proof is the URL that the client called, `https://localhost:9443/token`, which komainu accepts
because of `mtls_base_url`.

Check: the introspection of the first token has `cnf` with `x5t#S256` equal to the hash you made, the second
introspection has the same `cnf`, and the third has `cnf` with `jkt` and `token_type` `DPoP`.

## 8. Sign the authorization request

FAPI 2.0 Message Signing asks a client to send its authorization request as a signed JWT, a Request Object
(JAR, [RFC 9101](https://www.rfc-editor.org/rfc/rfc9101)). The server then knows that the request comes from the client
and that nobody changed it on the way. In komainu, `--require-signed-request-object` makes `/par` take only such
requests from a client. Sections 8 and 9 use one new client, which also takes signed authorization responses
(`--response-mode jwt`, section 9). It uses the key of section 3, and `fapi-demo` stays as it is:

```sh
komainu client create --name fapi-signed \
  --security-profile fapi2 \
  --jwks-file fapi2-demo/client-jwks.json \
  --redirect-uri https://localhost:3000/callback \
  --grant-type authorization_code --scope "read write" \
  --access-token-audience http://localhost:8090/resource \
  --require-signed-request-object --response-mode jwt \
  --output json > fapi2-demo/client-signed.json
SIGNED_ID=$(jq -r .client_id fapi2-demo/client-signed.json)
jq '{client_id, require_signed_request_object, response_modes, authorization_signed_response_alg}' fapi2-demo/client-signed.json
```

```json
{
  "client_id": "01a2973a-1b98-7194-90f4-a474de9fa85c",
  "require_signed_request_object": true,
  "response_modes": [
    "jwt"
  ],
  "authorization_signed_response_alg": "ES256"
}
```

`request-object` signs the request with the client key. It sets `iss`, `client_id`, `aud` (the issuer), `iat`, `nbf`,
`exp` (5 minutes) and a random `jti`, and `--param` adds the other claims. The Request Object holds the whole
authorization request, because komainu reads the parameters from its claims and ignores the ones in the body. This
client accepts only `response_mode=jwt`, so the request names it. Push the request: the body has only the
`client_id`, the client assertion and the `request`, and the `DPoP` header is the same as in section 4:

```sh
VERIFIER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
REQUEST=$(fapi_client request-object --key fapi2-demo/client.pem --client-id $SIGNED_ID --aud $ISSUER \
  --param response_type=code --param response_mode=jwt --param scope=read --param state=xyz \
  --param redirect_uri=https://localhost:3000/callback \
  --param code_challenge=$CHALLENGE --param code_challenge_method=S256)
ASSERTION=$(fapi_client assertion --key fapi2-demo/client.pem --client-id $SIGNED_ID --aud $ISSUER)
DPOP=$(fapi_client dpop --key fapi2-demo/dpop.pem --method POST --url $ISSUER/par)
curl -s -o fapi2-demo/par-signed.json -w 'HTTP %{http_code}\n' $ISSUER/par -H "DPoP: $DPOP" \
  -d client_id=$SIGNED_ID \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion=$ASSERTION \
  --data-urlencode request=$REQUEST
jq . fapi2-demo/par-signed.json
```

```text
HTTP 201
{
  "request_uri": "urn:ietf:params:oauth:request_uri:A_EMGF_p6...",
  "expires_in": 60
}
```

The same request without the signature, with the parameters in the body as in section 4, is refused:

```sh
ASSERTION=$(fapi_client assertion --key fapi2-demo/client.pem --client-id $SIGNED_ID --aud $ISSUER)
DPOP=$(fapi_client dpop --key fapi2-demo/dpop.pem --method POST --url $ISSUER/par)
curl -s -w '\nHTTP %{http_code}\n' $ISSUER/par -H "DPoP: $DPOP" \
  -d client_id=$SIGNED_ID \
  -d client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer \
  -d client_assertion=$ASSERTION \
  -d response_type=code -d response_mode=jwt -d scope=read -d state=xyz \
  --data-urlencode redirect_uri=https://localhost:3000/callback \
  -d code_challenge=$CHALLENGE -d code_challenge_method=S256
```

```text
{"error":"invalid_request","error_description":"signed request object is required"}
HTTP 400
```

A Request Object that fails a check (a wrong `aud`, a missing `nbf`, a signature of another key) is
`400 invalid_request_object`. To require a Request Object from every client, not only from the clients that have the
option, set `require_signed_request_object = true` in the `[oauth]` section of `komainu.toml` and restart
komainu. That setting also applies to `fapi-demo`, so a request like the one of section 4 stops working while it is on.

Check: the request with the Request Object is `201` and the request without it is `400`. Keep `par-signed.json`
for section 9.

## 9. Sign the authorization response

A client with `--response-mode jwt` gets the result of the authorization (JARM). It is one signed JWT, in the
`response` parameter of the redirect: the `code` and the `state` are claims of the JWT, and there are no
`code`, `state` or `iss` parameters beside it. The same holds for an error. Save the public keys of komainu, which
check the JWT, and open the authorization URL within 60 seconds of the `/par` request of section 8 (if more time
has passed, push the request again with the signed command of section 8):

```sh
curl -s $ISSUER/jwks > fapi2-demo/komainu-jwks.json
echo "$ISSUER/authorize?client_id=$SIGNED_ID&request_uri=$(jq -r .request_uri fapi2-demo/par-signed.json)"
```

Sign in as `alice` and allow the access. The browser is redirected to
`https://localhost:3000/callback?response=eyJhbGciOiJFUzI1NiIs...`. Copy the whole value after `response=`, and let
`fapi_client verify` check it: the signature (`ES256`), the issuer, the audience (the `client_id` of the client)
and `exp` (5 minutes after the response):

```sh
RESPONSE=...
fapi_client verify --jwks fapi2-demo/komainu-jwks.json --iss $ISSUER --aud $SIGNED_ID $RESPONSE
```

```json
{
  "aud": "01a2973a-1b98-7194-90f4-a474de9fa85c",
  "code": "dFXmVbaj...",
  "exp": 1797833831,
  "iss": "http://localhost:8080",
  "state": "xyz"
}
```

The `code` goes to `/token` as in section 4, with `$SIGNED_ID` in place of `$CLIENT_ID` and the `VERIFIER` of
section 8. A response with another `iss`, another `aud` or a wrong signature makes
`verify` fail (`error: aud does not match`, for example). A real client has to do the same checks before it
trusts the `code`.

Check: `fapi_client verify` prints a `code` and the `state` `xyz`, and the redirect has no `code` parameter.

## 10. Sign the introspection response

The API of section 11 asks komainu about every access token. FAPI 2.0 Message Signing (§5.5) wants that answer to be
a signed JWT too (RFC 9701), so that nobody can change it on the way. A caller asks for it with
`Accept: application/token-introspection+jwt`. The caller is the resource server of section 3, and komainu signs the
answer with the `introspection_signed_response_alg` of that client, not of the client that got the token. It is
`ES256` unless you set it, because that is the default of `komainu client create`. Ask about the access token of
section 4 (it lasts 3600 seconds; after an hour, get a new one as in section 4), and check the answer. Its `aud` is
the `client_id` of the caller, not of the client that got the token:

```sh
TOKEN=$(jq -r .access_token fapi2-demo/token.json)
INTROSPECTION=$(curl -s -u "$RS_ID:$RS_SECRET" -H 'Accept: application/token-introspection+jwt' \
  -d token="$TOKEN" $ISSUER/introspect)
fapi_client verify --jwks fapi2-demo/komainu-jwks.json --iss $ISSUER --aud $RS_ID $INTROSPECTION
```

```json
{
  "aud": "01a29738-84a5-7cb4-8818-18d2aa3844bd",
  "iat": 1797833539,
  "iss": "http://localhost:8080",
  "token_introspection": {
    "active": true,
    "aud": "http://localhost:8090/resource",
    "client_id": "01a2972b-d9dd-7bdf-ab80-1eba8ea04bbf",
    "cnf": {
      "jkt": "yTxZMWlUWsvxnz4oZ1KSveniETkXlWVRcdeqcgMm00E"
    },
    "exp": 1797837055,
    "iat": 1797833455,
    "iss": "http://localhost:8080",
    "scope": "read",
    "sub": "01a29738-29f1-7fb8-95f7-f4b8856ef38d",
    "token_type": "DPoP"
  }
}
```

Without the `Accept` header, the answer is plain JSON, as in section 7. Here the same data is the claim
`token_introspection` of a JWT that also has `iss`, `aud` and `iat`. The JWT has no `exp` (RFC 9701 does not
put one there), so `verify` checks instead that `iat` is within a minute of now.

Check: `verify` prints `token_introspection` with `"active": true`, and `iss` and `aud` as above.

## 11. Protect an API

`fapi_resource_server` is an API with one resource, `GET /resource`. It asks komainu about every token, and accepts a
token only when it is bound to the key of a DPoP proof or to the certificate of the connection. It is an example of
`komainu-resource-server`, and section 12 uses it too. It runs until you stop it, so start it in a third terminal,
in the repository root. It is the resource server of section 3 (`fapi-rs`) and asks for signed introspection
answers (section 10). `RS_TRUSTED_PROXIES` lets it believe the `Client-Cert` header of the proxy of
section 5, and `RS_RESOURCE` is the Resource URI, the audience of the tokens:

```sh
export PATH="$PWD/target/release/examples:$PATH"
export RS_CLIENT_ID=$(jq -r .client_id fapi2-demo/resource-server.json)
export RS_CLIENT_SECRET=$(jq -r .client_secret fapi2-demo/resource-server.json)
export RS_RESOURCE=http://localhost:8090/resource
export RS_TRUSTED_PROXIES=127.0.0.1
export RS_INTROSPECTION_JWT_ISSUER=http://localhost:8080
export RS_JWKS_URL=http://localhost:8080/jwks
fapi_resource_server
```

```text
FAPI resource server on http://127.0.0.1:8090 (resource http://localhost:8090/resource, introspection jwt, http signatures off)
```

It listens on `127.0.0.1:8090`. The proxy of section 5 sends `/resource*` there, and a client can also call it directly.
The checks of a DPoP proof and of a signature use the origin that the client calls, `RS_ORIGIN`, which is
`http://localhost:8090` here. Without `RS_TRUSTED_PROXIES` the server accepts DPoP-bound tokens only. Like komainu
(section 5), it believes `Client-Cert` from every program at `127.0.0.1`, so a program on this machine can send that
header to port 8090 itself. Do not set `RS_TRUSTED_PROXIES` like this in production.

### DPoP-bound tokens

Call the API with the token of section 4 (after an hour it has expired; get a new one as in section 4). The proof is
made for this request: the method `GET`, the URL, and the token (`--access-token`, which puts its hash in the proof).
Make a new proof for every request:

```sh
TOKEN=$(jq -r .access_token fapi2-demo/token.json)
DPOP=$(fapi_client dpop --key fapi2-demo/dpop.pem --method GET --url http://localhost:8090/resource --access-token $TOKEN)
curl -s -i http://localhost:8090/resource -H "Authorization: DPoP $TOKEN" -H "DPoP: $DPOP" \
  | grep -i -v '^\(date\|content-length\)'
```

```text
HTTP/1.1 200 OK
content-type: application/json
x-fapi-interaction-id: 70e3a362-5dc4-4330-b567-2a60471eff02

{"client_id":"01a2972b-d9dd-7bdf-ab80-1eba8ea04bbf","scope":"read","sub":"01a29738-29f1-7fb8-95f7-f4b8856ef38d"}
```

The resource tells the `client_id`, the `sub` (the user, or `null` for a token of the `client_credentials` grant) and
the scopes of the token. A request that has no token, or has the token without a proof (as a Bearer token), is refused:

```sh
curl -s -i http://localhost:8090/resource | grep -i '^\(HTTP\|www-authenticate\)'
curl -s -i http://localhost:8090/resource -H "Authorization: Bearer $TOKEN" | grep -i '^\(HTTP\|www-authenticate\)'
```

```text
HTTP/1.1 401 Unauthorized
www-authenticate: Bearer
www-authenticate: DPoP algs="ES256 RS256"
HTTP/1.1 401 Unauthorized
www-authenticate: Bearer error="invalid_token", error_description="The access token is invalid, expired, revoked, or not for this resource."
www-authenticate: DPoP algs="ES256 RS256"
```

A DPoP proof for `https://localhost:9443/resource` does not work either (`invalid_dpop_proof`): the `htu` of the proof
has to be the origin in `RS_ORIGIN`, so this API takes a DPoP-bound token at `http://localhost:8090` only.

Check: the first call is `200`, and the two refused calls are `401`.

### Certificate-bound tokens

A token that is bound to a certificate (section 7) goes through the proxy, which sends the certificate of the
connection to the API in `Client-Cert`. Use the token of the first mutual TLS client of section 6, and its
certificate (the token lasts 3600 seconds; after that, get a new one as in section 6):

```sh
TOKEN=$(jq -r .access_token fapi2-demo/tls-token.json)
curl -s -i --cacert fapi2-demo/server.crt --cert fapi2-demo/client-tls.crt --key fapi2-demo/client-tls.key \
  https://localhost:9443/resource -H "Authorization: Bearer $TOKEN" | grep -i -v '^\(date\|content-length\|alt-svc\|via\)'
```

```text
HTTP/2 200 
content-type: application/json
x-fapi-interaction-id: 9d952930-c73e-4c5f-afc2-f9465ab51ea4

{"client_id":"01a2972d-88d2-7ab4-bd39-07983f7921be","scope":"read","sub":null}
```

The token is a Bearer token, and the API compares the hash of the certificate with the `x5t#S256` of the token. Without
the certificate, or with the certificate of another client (`client-self.crt`), the answer is `401` with
`invalid_token`:

```sh
curl -s -i --cacert fapi2-demo/server.crt https://localhost:9443/resource -H "Authorization: Bearer $TOKEN" \
  | grep -i '^\(HTTP\|www-authenticate\)'
curl -s -i --cacert fapi2-demo/server.crt --cert fapi2-demo/client-self.crt --key fapi2-demo/client-self.key \
  https://localhost:9443/resource -H "Authorization: Bearer $TOKEN" | grep -i '^\(HTTP\|www-authenticate\)'
```

```text
HTTP/2 401 
www-authenticate: Bearer error="invalid_token", error_description="The access token is invalid, expired, revoked, or not for this resource."
www-authenticate: DPoP algs="ES256 RS256"
HTTP/2 401 
www-authenticate: Bearer error="invalid_token", error_description="The access token is invalid, expired, revoked, or not for this resource."
www-authenticate: DPoP algs="ES256 RS256"
```

A call that has no token at all gets `401` as in the first part of this section.

Check: the call with the right certificate is `200`, and both calls without it are `401`.

### In your own service

`fapi_resource_server` is built from `BearerLayer` of `komainu-resource-server`. In your own service, depend on that
crate with the features `introspection`, `dpop` and `mtls`, and on `axum` and `tokio`. This is the same setup as the
example, without the signed introspection answers: the verifier asks komainu about each token, `DpopConfig`
takes DPoP-bound tokens, and `MtlsConfig` takes certificate-bound tokens that come through a trusted proxy:

```rust
use std::net::SocketAddr;
use std::sync::Arc;

use axum::{Router, routing::get};
use komainu_resource_server::introspection::{
    ClientCredentials, IntrospectionEndpoint, IntrospectionVerifier,
};
use komainu_resource_server::{
    Authenticated, BearerConfig, BearerLayer, DpopConfig, DpopMode, InMemoryDpopReplayCache,
    MtlsConfig, MtlsMode,
};

const RESOURCE: &str = "http://localhost:8090/resource";

async fn resource(auth: Authenticated) -> String {
    format!("hello, {}", auth.token().client_id)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Ask komainu about every token (RFC 7662).
    let verifier = IntrospectionVerifier::builder(
        IntrospectionEndpoint::Url("http://localhost:8080/introspect".into()),
        ClientCredentials::new("<client_id of fapi-rs>", "<client_secret of fapi-rs>"),
    )
    .build()?;

    // DPoP-bound tokens, checked against the proof and the origin that the client calls.
    let dpop = DpopConfig::new(
        DpopMode::Allowed,
        "http://localhost:8090".parse()?,
        Arc::new(InMemoryDpopReplayCache::default()),
    )?;
    // Certificate-bound tokens, with the certificate from a trusted proxy.
    let mtls = MtlsConfig::new(MtlsMode::Required, ["127.0.0.1"])?;

    let config = BearerConfig::new(RESOURCE)?.with_dpop(dpop).with_mtls(mtls);
    let app = Router::new()
        .route("/resource", get(resource))
        .route_layer(BearerLayer::new(config, Arc::new(verifier)));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:8090").await?;
    // The layer needs the address of the peer to know if it comes from a trusted proxy.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
```

`BearerConfig::new` takes the Resource URI, which must be the audience of the tokens. With `MtlsMode::Required`, a
Bearer token without a certificate hash is refused; `DpopMode::Allowed` lets DPoP and certificate-bound tokens in
together, and `DpopMode::Required` (without `with_mtls`) takes DPoP-bound tokens only. Without
`into_make_service_with_connect_info`, every request counts as coming from a peer that is not trusted. Use
`auth.require_scopes(&["read"])?` in a handler to check scopes; for the `?`, the handler has to return
`Result<_, BearerRejection>` (a type of `komainu_resource_server`).

You do not have to ask komainu about every token. If the client is registered with `--access-token-format jwt` (the
audience stays the Resource URI), the API can check the signature with the keys of komainu. Replace the verifier with
`JwtVerifier` (feature `jwt`); the layers around it stay as they are:

```rust
use komainu_resource_server::jwt::{Algorithm, JwtVerifier, KeySource};

let verifier = JwtVerifier::builder("http://localhost:8080", RESOURCE, KeySource::Discover)
    .algorithms([Algorithm::Es256])
    .build()?;
verifier.warm_up().await?; // fetch the keys now, and fail at start-up if that does not work
```

This saves a call per request, but the API then does not learn that a token was revoked before it expires. For the
rules in detail, see the documentation of the crate
([README](https://github.com/ryoshrimp/komainu/blob/main/crates/resource-server/README.md)).

## 12. Sign HTTP messages

[RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) signs parts of an HTTP message, so a request and its response are
tied to a key. The FAPI 2.0 Http Signatures profile uses it for the API calls. It is a draft, and the
Message Signing specification of the sections above does not need it. `komainu-resource-server` follows the draft
with `HttpSignatureLayer`, and `fapi_resource_server` turns it on when you give it two variables:

| Variable | Meaning |
|---|---|
| `RS_SIGNATURE_CLIENTS` | `<client_id>=<JWK Set file>`, separated by commas: the clients whose signatures are accepted, and their public keys |
| `RS_SIGNATURE_KEY` | The P-256 private key (PKCS#8 PEM) with which the API signs its responses |

Stop `fapi_resource_server` in the third terminal (Ctrl-C), and start it again with the two variables. The client of
section 3 signs with the key in `client-jwks.json`:

```sh
fapi_client key > fapi2-demo/rs-signing.pem
export RS_SIGNATURE_CLIENTS=$(jq -r .client_id fapi2-demo/client.json)=fapi2-demo/client-jwks.json
export RS_SIGNATURE_KEY=fapi2-demo/rs-signing.pem
fapi_resource_server
```

```text
FAPI resource server on http://127.0.0.1:8090 (resource http://localhost:8090/resource, introspection jwt, http signatures on)
```

While they are set, **every** request to `/resource` needs a valid signature, and the signed URL is `RS_ORIGIN` and
the path, so call `http://localhost:8090/resource`. `sign-request` makes the signature of a request: it signs the
method, the URL and the `Authorization` and `DPoP` headers, which you give it with `--header`, and prints the
headers `Signature-Input` and `Signature` (and `Content-Digest` if there is a body, `--body FILE`). It adds a random
`nonce`. Make the DPoP request of section 11 again (with the token of section 4, which needs a new one after an
hour), with the signature headers, which `curl` reads
from the file:

```sh
TOKEN=$(jq -r .access_token fapi2-demo/token.json)
DPOP=$(fapi_client dpop --key fapi2-demo/dpop.pem --method GET --url http://localhost:8090/resource --access-token $TOKEN)
fapi_client sign-request --key fapi2-demo/client.pem --method GET --url http://localhost:8090/resource \
  --header "Authorization: DPoP $TOKEN" --header "DPoP: $DPOP" > fapi2-demo/signature-headers.txt
cat fapi2-demo/signature-headers.txt
curl -s -i http://localhost:8090/resource -H "Authorization: DPoP $TOKEN" -H "DPoP: $DPOP" \
  -H @fapi2-demo/signature-headers.txt | grep -i '^\(HTTP\|content-digest\|signature\)'
```

```text
Signature-Input: sig1=("@method" "@target-uri" "authorization" "dpop");created=1797833637;keyid="xdtr9lr2...";nonce="UZvAsB6V...";tag="fapi-2-request"
Signature: sig1=:aGKpEk10...:
HTTP/1.1 200 OK
content-digest: sha-256=:1//lpb1B...:
signature-input: sig1=("@status" "content-digest" "@method";req "@target-uri";req "authorization";req "dpop";req ...
signature: sig1=:5sBO39OH...:
```

The response is signed too: `Content-Digest` is the hash of the body, and the signature covers the status, the
digest and parts of the request (`;req`). `fapi_client` has no command that checks a response signature, so this
guide stops at the headers. The API publishes the key of its responses at `/jwks.json`. Its `kid` is the `keyid` of the
`Signature-Input` of the response:

```sh
curl -s http://localhost:8090/jwks.json | jq '.keys[0] | {kty, kid, alg, crv}'
```

```json
{
  "kty": "EC",
  "kid": "OTL5tpeKOCVSf5u5p1gkH5Dic2yS49Tca5KIsubuuvk",
  "alg": "ES256",
  "crv": "P-256"
}
```

A request without a signature is refused, even when the token and the proof are right. Make a new proof, and send the
same call without `-H @fapi2-demo/signature-headers.txt`:

```sh
DPOP=$(fapi_client dpop --key fapi2-demo/dpop.pem --method GET --url http://localhost:8090/resource --access-token $TOKEN)
curl -s -i http://localhost:8090/resource -H "Authorization: DPoP $TOKEN" -H "DPoP: $DPOP" \
  | grep -i '^\(HTTP\|www-authenticate\)'
```

```text
HTTP/1.1 401 Unauthorized
www-authenticate: Bearer
www-authenticate: DPoP algs="ES256 RS256"
```

The answer does not say that the signature is the reason, and a 401 that the signature layer makes is not signed. A
wrong signature (made with another key, or for another URL) gets the same answer. Do not leave the variables set. To
go on without signatures, stop the server, unset them and start it again. The call of section 11 works again:

```sh
unset RS_SIGNATURE_CLIENTS RS_SIGNATURE_KEY
fapi_resource_server
```

Check: the signed request is `200` and has the headers `signature` and `signature-input`, and the request without
a signature is `401`. After you unset the variables and start the server again, the start line says
`http signatures off`.

## 13. Conformance tests

komainu is tested with the [OpenID conformance suite](https://openid.net/certification/conformance-testing/). The
environment runs five plans: the Security Profile with DPoP, with the two mutual TLS methods of section 6 (CA and
self-signed certificate), with `private_key_jwt` and a certificate-bound token (section 7), and Message Signing, which
runs JAR (section 8) and JARM (section 9) together. The suite plays the client, and komainu and `fapi_resource_server`
of section 11 run behind a proxy like the one of section 5. The plans do not use HTTP signatures (section 12).

The steps and the results are in [docs/conformance/fapi2.md](conformance/fapi2.md): what each plan covers, how to
run one (`conformance/fapi2/run.sh message-signing`, for example; it needs Docker), and the result of the last run.
What komainu meets in the two specifications is in the checklists
[docs/security/fapi2-security-profile.md](security/fapi2-security-profile.md) and
[docs/security/fapi2-message-signing.md](security/fapi2-message-signing.md), which give the status of each
requirement.

When you are done, clean up. Stop `fapi_resource_server` and `komainu serve` (Ctrl-C), and remove the Caddy container
and the directory with the keys:

```sh
docker rm -f fapi2-caddy
rm -r fapi2-demo
```

Take the `[proxy]` keys and `tls_client_auth_trust_anchors` of section 5 out of `komainu.toml`, and unset the variables
of this guide (`RS_*`, `ISSUER`) in your shells. Keep `KOMAINU_SIGNING__ENCRYPTION_KEY` if you go on with the same
database: komainu stored its signing keys with it. The clients of this guide stay in the database; delete the database
(or the PostgreSQL container) if you do not need them.
