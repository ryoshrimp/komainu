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
| Sign the introspection response (RFC 9701) | `--introspection-signed-response-alg` (set by the profile) | section 10 |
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
