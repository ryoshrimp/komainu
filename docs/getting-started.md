# Getting started

This guide starts komainu on your machine, gets a token with the client credentials grant, and then
runs the authorization code flow with a refresh token. It is for local development only: it uses
plain HTTP.

## Requirements

- Rust 1.100 (`rust-toolchain.toml` selects it)
- PostgreSQL 16 or later. For example, with Docker:

  ```sh
  docker run -d --name komainu-pg -e POSTGRES_USER=komainu -e POSTGRES_PASSWORD=komainu \
    -e POSTGRES_DB=komainu -p 5432:5432 postgres:16-alpine
  ```

## 1. Build

```sh
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

## 2. Configure

Create `komainu.toml` in the current directory:

```toml
[server]
listen = "127.0.0.1:8080"
public_base_url = "http://localhost:8080"
allow_insecure_http = true      # local development only

[database]
url = "postgres://komainu:komainu@localhost:5432/komainu"

[session]
cookie_secure = false           # local development only

[[scopes]]
name = "read"
description = "Read your data"

[[scopes]]
name = "write"
description = "Modify your data"

# Optional, RFC 9396: the authorization_details types this server supports
[[authorization_details_types]]
type = "payment_initiation"
description = "Initiate a payment from your account"
```

All other items have defaults; see [config/komainu.example.toml](../config/komainu.example.toml).

Duration settings (`*_secs`, `*_days`) are at most 100 years (`3153600000` seconds, `36500` days).

## 3. Migrate and register clients

```sh
komainu migrate

komainu client create --name service --grant-type client_credentials --scope read
komainu client create --name web \
  --redirect-uri https://localhost:3000/callback \
  --grant-type authorization_code --grant-type refresh_token --scope "read write"
echo 'a-long-enough-password' | komainu user create alice
```

Each `client create` prints `client_id` and `client_secret`. Copy the secret now; it cannot be
shown again (`komainu client rotate-secret` issues a new one).

To let a page show the login and consent screens in a frame, add `--frame-ancestor ORIGIN`
(repeatable); without it the screens refuse framing. The page must be on the same site as the
server: for a server at `https://auth.example.com`, use `--frame-ancestor https://app.example.com`.

A confidential client cannot use an `http` redirect URI
([RFC 9700](https://www.rfc-editor.org/rfc/rfc9700) §2.6), so even for a local trial the `web`
client registers an `https` one. Nothing needs to listen there; copy the `code` from the
browser's address bar.

## 4. Run

```sh
komainu serve          # or: komainu serve --migrate
curl -i http://127.0.0.1:9090/readyz     # ops listener: 200 when the database is reachable
```

`komainu serve` can also use systemd socket activation. Give the service a socket unit with two
`ListenStream=` sockets, the main listener first and the ops listener second. When systemd passes
them (`LISTEN_FDS=2`), komainu uses them instead of binding `server.listen` and `ops.listen`.

Dynamic client registration ([RFC 7591](https://www.rfc-editor.org/rfc/rfc7591)) is off by
default. To let clients register themselves, set `[registration] mode = "initial_access_token"`,
issue a token with `komainu access-token create --label demo` (shown once), and send it to
`POST /register`:

```sh
curl -s http://localhost:8080/register -H "Authorization: Bearer $INITIAL_ACCESS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"client_name":"demo","redirect_uris":["https://localhost:3000/callback"]}'
```

The answer has `client_id`, `client_secret`, and `registration_access_token` with
`registration_client_uri` for managing the client later. See the
[README](../README.md#dynamic-client-registration).

A client can also use an `https` URL as its `client_id`, with no registration, by turning on
[client ID metadata documents](../README.md#client-id-metadata-documents) (draft version 03):

```toml
[client_metadata_document]
enabled = true
allowed_hosts = ["*.example.com"]   # empty accepts every host
allowed_scopes = ["read"]           # empty: every scope of [[scopes]]
unused_client_ttl_secs = 86400      # 0 turns the deletion off, otherwise 3600 to 3153600000
```

The first `/authorize` for `https://app.example.com/oauth/client.json` fetches that document. The
server binary has a fetcher; a program that embeds komainu with `default-features = false` and
without the `reqwest` feature must call
`KomainuBuilder::with_metadata_document_fetcher`, or `KomainuBuilder::build` fails with
`BuildError::MissingMetadataDocumentFetcher`.

Optional members of the authorization server metadata ([RFC 8414](https://www.rfc-editor.org/rfc/rfc8414))
are set in `[metadata]` (every key is optional):

```toml
[metadata]
service_documentation = "https://docs.example.com/"  # absolute http(s) URL
op_policy_uri = "https://example.com/policy"         # policy for client registrants
op_tos_uri = "https://example.com/terms"             # terms of service
ui_locales_supported = ["ja", "en-US"]               # language tags of the UI; default []
publish_scopes = true                                # default true; false leaves scopes_supported out
signed_metadata = false                              # default false; true adds signed_metadata
```

`signed_metadata = true` needs `[signing]` to be on (`signing.encryption_key`, see
[7. Enable signing keys](#7-enable-signing-keys-optional)); otherwise the
configuration check fails with `metadata.signed_metadata requires signing to be enabled (set
signing.encryption_key)`. The signed JWT is reused while the same signing key is active. If komainu
cannot sign, `GET /.well-known/oauth-authorization-server` still answers `200` with the document
without `signed_metadata`, and with `Cache-Control: no-store` and `Pragma: no-cache`. If the key
store fails after a first signing, komainu keeps using the last signed JWT and answers with
`public, max-age=3600`. A URL that is not an absolute `http`
or `https` URL, or a malformed language tag, stops the server at startup with
`metadata.<key>: <reason>`. See the [RFC 8414 checklist](security/rfc8414.md).

## 5. Client credentials

```sh
curl -u "$SERVICE_ID:$SERVICE_SECRET" -d grant_type=client_credentials -d scope=read \
  http://localhost:8080/token
```

The response is JSON with `access_token`, `token_type` (`Bearer`), `expires_in` and `scope`. There
is no refresh token for this grant.

## 6. Authorization code

PKCE is required for every client. Make a random `code_verifier` and its S256 `code_challenge`:

```sh
VERIFIER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
echo "$CHALLENGE"
```

Make a new `code_verifier` for every authorization request: a request is rejected when a code was
already issued with the same `code_challenge`.

Open this URL in a browser (replace `WEB_ID` and `CHALLENGE`):

```
http://localhost:8080/authorize?response_type=code&client_id=WEB_ID&redirect_uri=https%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=read&state=xyz&code_challenge=CHALLENGE&code_challenge_method=S256
```

Sign in as `alice` and allow the access. The browser is redirected to
`https://localhost:3000/callback?code=...&state=xyz` (nothing needs to listen there; copy the
`code` from the address bar). The code is valid for 60 seconds and can be used once:

```sh
curl -u "$WEB_ID:$WEB_SECRET" -d grant_type=authorization_code -d code=CODE -d code_verifier="$VERIFIER" \
  --data-urlencode redirect_uri=https://localhost:3000/callback http://localhost:8080/token
```

Use the returned `refresh_token` to get a new pair. The old refresh token stops working, and
presenting it again revokes the whole series:

```sh
curl -u "$WEB_ID:$WEB_SECRET" -d grant_type=refresh_token -d refresh_token=REFRESH_TOKEN \
  http://localhost:8080/token
```

## 7. Enable signing keys (optional)

Signing is off until you set a key encryption key. komainu then creates the authorization server's
signing keys, stores their private parts encrypted with that key, and publishes the public parts at
`GET /jwks`. The authorization server metadata gets a `jwks_uri` too.

Generate a key encryption key (32 random bytes in standard base64). The command needs no
configuration file or database:

```sh
export KOMAINU_SIGNING__ENCRYPTION_KEY=$(komainu key generate-encryption-key)
```

Prefer the environment variable to writing the key into `komainu.toml`, and keep it in a secret
store. If you lose the key encryption key, the stored keys can no longer be decrypted. While an
undecryptable `pending` or `active` key remains, signing and `/jwks` fail. To recover:

1. Stop every server instance.
2. Set a new key encryption key.
3. Run `komainu key list` to see the existing keys.
4. Revoke the `pending`, `retired` and `expired` keys first, then the `active` keys. Revoking an
   active key makes a replacement active at once (for an algorithm in `signing.algorithms`),
   encrypted with the new key.
5. Start the server with the new key encryption key.

Tokens issued with the old keys can no longer be verified.

The other items are under `[signing]` and have defaults:

```toml
[signing]
algorithms = ["ES256"]        # "ES256", "RS256"; one active key is kept per algorithm
active_days = 90              # how long a key signs
prepublish_days = 7           # a successor is published this many days before it takes over
retire_overlap_days = 7       # a retired key stays in /jwks this long
rotation_interval_secs = 3600 # how often the server checks for keys to create or delete
```

Constraints: `prepublish_days` is at least 1 and less than `active_days`;
`retire_overlap_days` x 86400 must be at least `oauth.access_token_ttl_secs`;
`rotation_interval_secs` is at least 60 and less than `prepublish_days` x 86400.

`komainu serve` rotates keys on start and then every `rotation_interval_secs`. Check the result and
manage keys by hand with `komainu key`:

```sh
komainu key list                  # one line per key: kid, algorithm, status, activates/retires/deletes times
komainu key rotate --alg ES256    # the current keys retire now and a new one is active at once
komainu key revoke KID            # delete a key; a replacement is made active if none would be left
curl http://localhost:8080/jwks
```

`list`, `rotate` and `revoke` take `--format json`. The status is `pending`, `active`, `retired` or
`expired`. `komainu key list|rotate|revoke` exit with code 2 when signing is off, when `rotate --alg`
names an algorithm that is not in `signing.algorithms`, and when the `KID` is malformed. An unknown
`KID` exits with code 3.

## Issuing Credentials

`komainu serve` is also a Credential Issuer (OpenID4VCI 1.0) when the configuration has a
`[credential_issuer]` section. It issues SD-JWT VC and mdoc Credentials, and it can encrypt the
Credential Request and Response. [Issuing Credentials with komainu](credential-issuance.md) walks
through the keys, the configuration, the claims, encryption and a first Credential.

## JWT access tokens

By default the access token is an opaque string that only komainu can check. A client can get an
[RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) JWT instead, which a resource server verifies
with the keys of `GET /jwks`.

1. Enable signing as in section 7, and make sure `algorithms` contains the algorithm of the client.
   The client's default is RS256, so a common setting is:

   ```toml
   [signing]
   algorithms = ["ES256", "RS256"]
   ```

2. Register the client with the format and the identifier of the resource server (an `https` URI;
   repeat the option for up to 10; with two or more, the token request must send `resource`). Add `--access-token-signing-alg ES256` to sign with ES256:

   ```sh
   komainu client create --name api-client --grant-type client_credentials --scope read \
     --access-token-format jwt --access-token-audience https://api.example
   ```

   `komainu client update CLIENT_ID --access-token-format opaque --clear-access-token-audiences`
   goes back. Tokens issued before a change work until they expire.

3. The resource server verifies the token with the keys at `GET /jwks`: `typ` is `at+jwt`, `alg` is
   the expected one, the signature matches the `kid`, `iss` is the `issuer` of
   `/.well-known/oauth-authorization-server`, `aud` contains its own identifier, and `exp` is in
   the future. The [README](../README.md#jwt-access-tokens) has the full list and an example.

4. Revocation does not reach a resource server that checks the JWT itself. It accepts a revoked
   token until `exp`, so keep `oauth.access_token_ttl_secs` short, or have it call
   `POST /introspect` (see Token introspection below).

5. If you later remove an algorithm from `algorithms`, the token requests of the clients that use
   it fail with `server_error`, and `komainu serve` logs a warning for each such client at start
   (`jwt access token client uses a signing algorithm that is not enabled`). The server still
   starts. `komainu client update CLIENT_ID --access-token-signing-alg ...` or putting the
   algorithm back fixes it. Registering or updating such a client is refused (exit code 2).

### Encrypted access tokens

A JWT access token can be encrypted ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068) §6) so
that the client cannot read the claims (`sub`, `authorization_details` and so on). Register the
resource server with its public key. Any token whose audience is that resource server is then
signed and encrypted to it (a JWE with `cty` `JWT`); other tokens do not change.

```sh
komainu resource-server register --uri https://api.example --jwks-file api-jwks.json \
  --alg ECDH-ES --enc A256GCM         # or --jwks-uri https://api.example/jwks.json
komainu resource-server show https://api.example
komainu resource-server update https://api.example --alg ECDH-ES+A256KW --enc A256GCM
komainu resource-server list
komainu resource-server remove https://api.example
```

- `--alg` is `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A256KW` (P-256) or `RSA-OAEP-256`, `--enc` is
  `A128GCM` or `A256GCM`. The JWK Set must contain a key for the `alg`. With `--jwks-uri`, komainu
  fetches the keys when a token is issued. `--uri` is the resource URI that appears in the token's `aud`.
  `register`, `update` and `remove` are audited without any key material.
- Only a JWT client is affected (`--access-token-format jwt`), and the token must be for exactly
  one resource: a request for several resources that includes a registered one is
  `400 invalid_target`. If komainu cannot encrypt (no key, the `jwks_uri` cannot be fetched, the
  token is too long) the token request is `500 server_error`, nothing is stored, and the audit log
  has `token.encryption_failed`.
- The resource server decrypts with the `komainu-resource-server` crate (feature `jwt`). Without
  `decryption_keys` it rejects every JWE; with them it still accepts a plain JWT, so you can
  migrate one side at a time:

  ```rust,ignore
  use komainu_resource_server::{DecryptionKey, KeyManagementAlgorithm};
  let key = DecryptionKey::from_pkcs8_pem(&pem, KeyManagementAlgorithm::EcdhEs)?
      .with_kid(komainu_jose::Kid::try_new("rs-key-1".to_owned())?);
  let verifier = JwtVerifier::builder(/* ... */).decryption_keys(vec![key]).build()?;
  ```

  `decryption_enc` narrows the accepted `enc` values (default `A128GCM` and `A256GCM`).
- Rotating the resource server's key: komainu caches the keys of a `--jwks-uri` for 3600 seconds
  (`JWKS_CACHE_TTL`) and, when none of the cached keys fits the `alg`, fetches them again, at most
  once every 60 seconds. It uses the first key of the JWK Set that fits the `alg`. So put the new
  key first, and keep the old private key in `decryption_keys` for the cache time plus the access
  token lifetime (one hour plus `oauth.access_token_ttl_secs`), because tokens made with the old
  key stay valid until they expire. Do it in this order: first add the new private key to the
  resource server's `decryption_keys`, then publish the new key first in the JWK Set. With
  `--jwks-file` there is no cache (the file's contents are stored by `resource-server register` or
  `update`, and `komainu resource-server update URI --jwks-file ...` takes effect at once), so
  keep the old key only for the access token lifetime.
- Introspection returns `jti` from the value komainu stored with the token. An access token issued
  before the update has none, so its Introspection answer has no `jti` until it expires.

Length limits: komainu accepts a token of up to 16384 bytes (`/revoke`, `/introspect`,
`JwtVerifier`, `IntrospectionVerifier`), the same as the form body limit, and it issues one of up
to 15360 bytes, so every token it issues fits in a form. A token that long travels in
`Authorization: Bearer`, so check the header limits of what stands in front of the resource server:
the HTTP/2 `SETTINGS_MAX_HEADER_LIST_SIZE` and the header limit of a proxy (for example nginx
`large_client_header_buffers 4 16k;`, whose default 8k line limit is too small).
A JWE is larger than the JWT it holds, so keep the audience list and the scope short.

## Rich authorization requests (optional)

`authorization_details` (RFC 9396) asks for a permission that a scope cannot express. Define the
types in the configuration (`[[authorization_details_types]]` above), then give a client the types
it may use:

```sh
komainu client create --name bank-app --redirect-uri https://localhost:3000/callback --scope read \
  --access-token-audience https://bank.example \
  --authorization-details-types "payment_initiation"
```

`komainu client update CLIENT_ID --authorization-details-types ""` removes the types, and leaving
the option out keeps them. A client with no types, or a request for a type that the server does not
support, gets `invalid_authorization_details`. The client sends the JSON array on `/authorize`
(URL-encoded):

```
authorization_details=[{"type":"payment_initiation","locations":["https://bank.example"],"instructedAmount":{"currency":"EUR","amount":"123.50"}}]
```

The user sees the element on the consent screen, and the token response has the granted
`authorization_details`; a JWT access token has the same claim, and `POST /introspect` returns it.
A `locations` value must be in the client's `--access-token-audience` list. Write an amount as a
string, because numbers do not keep their notation. `GET /.well-known/oauth-authorization-server`
lists the types in `authorization_details_types_supported`. See
[docs/security/rfc9396.md](security/rfc9396.md).

The `openid_credential` type, which a Wallet uses to ask for a Credential, is described in
[Issuing Credentials](credential-issuance.md#6-register-the-wallet).

## DPoP (optional)

A client that sends a DPoP proof (RFC 9449) in the `DPoP` header of `POST /token` gets an access
token bound to its key (`token_type` `DPoP`); without a proof it gets a Bearer token as before.
A proof in the `DPoP` header of `POST /par` binds the authorization code to the key of the proof
(as `dpop_jkt` does), and is checked by the same rules as at `/token`.
`komainu client create` and `client update` have `--dpop-bound-access-tokens true` to make a
client send one. The `[dpop]` section is optional:

```toml
[dpop]
iat_leeway_secs = 60          # how far a proof's iat may be from now, 1 to 600
nonce_secret = ""             # standard base64, 32 bytes or more. Empty: no DPoP-Nonce
nonce_lifetime_secs = 300     # 10 to 3600
```

Make a `nonce_secret` with `komainu key generate-encryption-key` and prefer the environment
variable `KOMAINU_DPOP__NONCE_SECRET` to the file. With a secret, the token endpoint answers a
proof without a valid nonce with `use_dpop_nonce` and a `DPoP-Nonce` header; `/par` does the same. See
[docs/security/rfc9449.md](security/rfc9449.md).

A Wallet sends the proof to the Credential Endpoint too; see
[Issuing Credentials](credential-issuance.md#7-issue-a-credential).

## FAPI 2.0 (optional)

A client with `security_profile = "fapi2"` gets the constraints of the
[FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html) in one
step. It needs a JWK Set for `private_key_jwt`, and the `ES256` signing key of
[JWT access tokens](#jwt-access-tokens) when the access tokens are JWTs:

```sh
komainu client create --name bank-app \
  --security-profile fapi2 \
  --jwks-file client-jwks.json \
  --redirect-uri https://app.example.com/callback \
  --grant-type authorization_code --scope "read write"
```

Without other options, the client:

- is confidential and authenticates with `private_key_jwt` (`--auth-method`);
- gets DPoP-bound access tokens (`--dpop-bound-access-tokens`), or, with `tls_client_auth` or
  `self_signed_tls_client_auth`, access tokens bound to its client certificate
  (`--tls-client-certificate-bound-access-tokens`, needs `proxy.client_cert`; see
  [Operations notes](#operations-notes)), and must push its authorization
  requests to `/par` (`--require-pushed-authorization-requests`), and `/par` requires its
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
method means `none`, which the profile does not allow. DCR cannot remove the profile. A client that comes from a Client ID
Metadata Document cannot lose it at all: the operator cannot update such a client, and a document
that drops `security_profile` is refused on the next fetch. To stop using the profile for it, delete
the client. The URL is free again only after the cleanup job purges the deleted row; then the
client is created again from the document, and it is not a FAPI client if the document has no
`security_profile`.

The authorization server metadata describes the whole server, so it does not change for a FAPI
client. See [docs/security/fapi2-security-profile.md](security/fapi2-security-profile.md).

## Wallet Attestation (optional)

A wallet (an OpenID4VCI client) can authenticate with a Client Attestation that its wallet provider
signed, and a proof that it holds the key in the attestation
(draft-ietf-oauth-attestation-based-client-auth-12, HAIP 1.0 section 4.4.1). The section is off until
`clients` has an entry, one PEM file of trust anchors (the wallet provider's CA) per `client_id`:

```toml
[wallet_attestation]
pop_iat_window_secs = 60         # how far a PoP's iat may be from now, 1 to 600
max_attestation_age_secs = 0     # 0: only the attestation's exp limits it
combined_mode = true             # also accept attest_jwt_client_auth_dpop (a DPoP proof at /token and /par)
advertise_pop_methods = false    # add client_attestation_pop_methods_supported to the metadata
status_check = true              # false: an attestation with a status claim fails with 503
status_max_cache_secs = 300      # 1 to 3600
challenge_secret = ""            # standard base64, 32 bytes or more. Empty: no POST /challenge
challenge_lifetime_secs = 300    # 10 to 3600
challenge_required = false       # needs challenge_secret, and [dpop] nonce_secret with combined_mode

[wallet_attestation.clients]
"https://wallet.example/product" = "/etc/komainu/wallet-trust-anchors.pem"
```

Register each wallet product with its `client_id` and one of the two methods:

```sh
komainu client create --name wallet --type confidential \
  --auth-method attest_jwt_client_auth --client-id https://wallet.example/product
```

Prefer the environment variable `KOMAINU_WALLET_ATTESTATION__CHALLENGE_SECRET` to the file for the
secret. See [docs/security/wallet-attestation.md](security/wallet-attestation.md).

How a Credential Issuer uses Wallet Attestation is in [Issuing Credentials](credential-issuance.md#12-haip).

## Token introspection

A resource server can ask komainu whether an access token is active with `POST /introspect`
([RFC 7662](https://www.rfc-editor.org/rfc/rfc7662)). It works for opaque tokens and JWTs, and a
revoked token is `active: false` at once, which a resource server that only verifies a JWT cannot
see before `exp`.

1. Register the resource server as a confidential client with `--introspection-allowed` and the
   identifier of the resource server with `--introspection-resource` (an `https` URI, `http` for
   loopback; 1 to 10 times). The default grant type, `authorization_code`, needs a redirect URI,
   so name `client_credentials` here:

   ```sh
   komainu client create --name api --grant-type client_credentials --introspection-allowed \
     --introspection-resource https://api.example
   ```

   `komainu client update CLIENT_ID --introspection-allowed false --clear-introspection-resources`
   takes the permission away (the resources have to be cleared in the same command).

2. Send the token with the client's credentials (`client_secret_basic`, `client_secret_post` or
   `private_key_jwt`):

   ```sh
   curl -u "$API_ID:$API_SECRET" -d token="$ACCESS_TOKEN" http://localhost:8080/introspect
   ```

   ```json
   {"active":true,"scope":"read","client_id":"0193...","token_type":"Bearer","exp":1764400000,"iat":1764399400,"sub":"0193...","aud":"https://api.example","iss":"http://localhost:8080"}
   ```

   A JWT also has `jti`:

   ```json
   {"active":true,"scope":"read","client_id":"0193...","token_type":"Bearer","exp":1764400000,"iat":1764399400,"sub":"0193...","aud":"https://api.example","iss":"http://localhost:8080","jti":"6f1c..."}
   ```

   An unknown, expired or revoked token, a refresh token, or a token whose audience has none of
   the client's `introspection_resources`, gives `{"active":false}`. A client without
   `introspection_allowed` gets `401 invalid_client`.

3. A token is visible only to a resource server it is meant for. The audience of an access token
   is the `resource` the client asked for (RFC 8707; the client's `--access-token-audience` is the
   list it may ask for), and it is `active: true` for you only when that audience has one of your
   `introspection_resources`. A token with no audience is always inactive. An introspection client
   registered before this check has no `introspection_resources`, so everything is inactive for it
   until you run `komainu client update CLIENT_ID --introspection-resource https://api.example`
   (`komainu serve` logs a warning for each such client, and other `client update` options fail
   until then). See the [RFC 8707 checklist](security/rfc8707.md) and the
   [RFC 7662 checklist](security/rfc7662.md).

### A signed JWT answer

A resource server that wants to know the answer comes from komainu, and is meant for it, can ask
for a JWT ([RFC 9701](https://www.rfc-editor.org/rfc/rfc9701)):

1. Make sure signing is on (`[signing]`, see [Enable signing keys](#7-enable-signing-keys-optional)).
   The client's `introspection_signed_response_alg` is `ES256` unless you say otherwise, which the
   default `[signing].algorithms = ["ES256"]` can sign. To sign with RS256, add `"RS256"` to
   `[signing].algorithms` first, then register the resource server with
   `--introspection-signed-response-alg RS256` (or change it later with
   `komainu client update CLIENT_ID --introspection-signed-response-alg RS256`). While signing is
   on, `client create` and `client update` refuse an introspection client whose algorithm is not
   in `[signing].algorithms` (exit code 2).

   ```sh
   komainu client create --name api --grant-type client_credentials --introspection-allowed \
     --introspection-resource https://api.example
   ```

2. Add `Accept: application/token-introspection+jwt`:

   ```sh
   curl -u "$API_ID:$API_SECRET" -H 'Accept: application/token-introspection+jwt' \
     -d token="$ACCESS_TOKEN" http://localhost:8080/introspect
   ```

   The body is a JWT with `Content-Type: application/token-introspection+jwt`. Its payload is
   `iss`, `aud` (your `client_id`), `iat` and `token_introspection`, which holds the JSON answer
   above (`{"active":false}` for an inactive token, still with status `200`). Any other `Accept`
   gets the JSON answer.

3. Verify the signature with the keys of `GET /jwks`, and check that `typ` is
   `token-introspection+jwt`, `iss` is your komainu, `aud` is your own `client_id` and `iat` is
   recent. The JWT has no `exp`, so a verifier made for JWT access tokens, which requires `exp`,
   cannot be used as it is.

   The `IntrospectionVerifier` of the crate `komainu-resource-server` does these checks for you.
   Turn on the feature `introspection-jwt` and set `signed_response`; allow only the algorithm of
   your client's `introspection_signed_response_alg` (`Algorithm::Es256` for a FAPI 2.0 client):

   ```rust
   use komainu_resource_server::introspection::{
       Algorithm, ClientCredentials, IntrospectionEndpoint, IntrospectionVerifier, KeySource,
       SignedResponse,
   };

   let issuer = "https://auth.example";
   let verifier = IntrospectionVerifier::builder(
       IntrospectionEndpoint::Discover { issuer: issuer.to_owned() },
       ClientCredentials::new("your-client-id", "your-client-secret"),
   )
   .signed_response(SignedResponse::new(issuer, KeySource::Discover, [Algorithm::Es256]))
   .build()?;
   ```

   It asks only for the JWT form and refuses a JSON answer. The signature shows that komainu
   issued the answer and that nobody changed it; it does not name the token, so keep using TLS.
   Without `signed_response` the verifier asks for JSON, as before.

4. If komainu cannot sign, the answer is `500 server_error` (JSON), and the cause is in the log:
   `[signing]` is off, the client's algorithm is not in `[signing].algorithms`, there is no active
   key for it, or signing failed. A client registered before this check, or one whose algorithm
   was later removed from `[signing].algorithms`, still gets this `500`; `komainu serve` logs a
   warning for each such client at start-up.
   The answer is encrypted only for a client with an encryption setting (next section). See the
   [RFC 9701 checklist](security/rfc9701.md).

A request with no client authentication at all gets `400 invalid_request`, not `401`.

### An encrypted JWT answer

A resource server can also ask that the signed JWT be encrypted to it
([RFC 9701](https://www.rfc-editor.org/rfc/rfc9701) §5), so that nothing between komainu and the
resource server can read it. Only an administrator sets this (dynamic registration and Client ID
Metadata Documents do not). Give the client its public keys and the `alg` and `enc`; both
options are needed, and `--jwks-file` or `--jwks-uri` is allowed for a secret-authenticated client
only for this purpose:

```sh
komainu client create --name api --grant-type client_credentials --introspection-allowed \
  --introspection-resource https://api.example \
  --jwks-file api-jwks.json \
  --introspection-encrypted-response-alg ECDH-ES --introspection-encrypted-response-enc A256GCM
komainu client update CLIENT_ID --introspection-encrypted-response-alg ECDH-ES+A256KW \
  --introspection-encrypted-response-enc A128GCM
komainu client update CLIENT_ID --no-introspection-encryption
```

`--no-introspection-encryption` also removes the keys of a secret-authenticated client (a client
that uses `private_key_jwt` keeps them). The `alg` and `enc` values are those of the access
tokens above. The request is the same as for a signed answer (`Accept:
application/token-introspection+jwt`); the body is then a JWE whose plaintext is the signed
`token-introspection+jwt` (`cty` `JWT`), and the `Content-Type` is unchanged. A request for
plain JSON is answered with plain JSON. If komainu cannot encrypt, the answer is `500 server_error`
and the cause is in the log. Error responses are not encrypted. The authorization server metadata
lists `introspection_encryption_alg_values_supported` and
`introspection_encryption_enc_values_supported`. `IntrospectionVerifier` does not ask for an
encrypted answer and does not decrypt one: it refuses a JWE answer, so do not give its client an
encryption setting.

## Native apps

CLI tools and desktop apps are public clients. Enable them in `komainu.toml` first:

```toml
[clients]
allow_public = true
```

Only a public client can use an `http` redirect URI, and only a loopback one.
Register the client with a loopback redirect URI without a port. Prefer the IP literal
`127.0.0.1` (or `[::1]`) to `localhost`:

```sh
komainu client create --name cli --type public --grant-type authorization_code \
  --redirect-uri http://127.0.0.1/callback --scope read
```

komainu ignores the port of a loopback redirect URI ([RFC 8252](https://www.rfc-editor.org/rfc/rfc8252)
§7.3). The app listens on any free port and must always send the `redirect_uri` with that port in
the authorization request, for example `http://127.0.0.1:51234/callback`. Without `redirect_uri`,
the browser is sent to the registered URI, which has no port. Use the same `redirect_uri` in the
token request. PKCE is required as usual.

A private-use scheme redirect URI such as `com.example.app:/callback` (RFC 8252 §7.1) is rejected
by default. To use one, set `allow_private_use_redirect_schemes = true` in `[clients]`. MCP allows
only `localhost` and HTTPS redirect URIs, so a server for MCP clients should leave it `false`.

The token request sends `client_id` and `code_verifier`, and no client authentication:

```sh
curl -d grant_type=authorization_code -d client_id=CLI_ID -d code=CODE -d code_verifier="$VERIFIER" \
  --data-urlencode redirect_uri=http://127.0.0.1:51234/callback http://localhost:8080/token
```

For public clients the consent screen appears on every authorization, even if the user has
approved the same scopes before.

## Browser-based apps (SPA)

A single-page app that runs in the user's browser is a public client that calls `/token` and
`/revoke` with `fetch`. komainu answers CORS for it ([RFC 10017](https://www.rfc-editor.org/rfc/rfc10017);
see the [checklist](security/rfc10017.md)).

1. Enable public clients in `komainu.toml`:

   ```toml
   [clients]
   allow_public = true
   ```

2. Register the client with the origin of the page (`scheme://host[:port]`, no path; at most 10):

   ```sh
   komainu client create --name spa --type public \
     --grant-type authorization_code --grant-type refresh_token \
     --redirect-uri https://app.example/callback \
     --allowed-origin https://app.example --scope read
   ```

   Only a `POST` whose `Origin` is registered for its `client_id` gets
   `Access-Control-Allow-Origin` (the preflight approves any valid origin, because it cannot see
   the `client_id`). Change the list with `komainu client update --allowed-origin ...`
   and remove it with `--clear-allowed-origins`. A confidential client cannot have origins.
3. The app sends the authorization request with PKCE, then asks `/token` for the tokens with its
   `client_id` and the `code_verifier` (no client secret).
4. If the app keeps the refresh token in the browser, set a maximum lifetime so that rotating the
   token cannot extend the grant forever. The default is no limit:

   ```toml
   [oauth]
   refresh_token_max_lifetime_secs = 7776000   # 90 days from the creation of the grant
   ```

   A refresh request after that time is answered with `invalid_grant`, and the user signs in again.

## Operations notes

- `GET /.well-known/oauth-authorization-server` serves the authorization server metadata
  (RFC 8414). The `issuer` and every endpoint URL are built from `server.public_base_url`.
  komainu always serves the document at the path `/.well-known/oauth-authorization-server`,
  relative to its router. If `server.public_base_url` has no path, this is the URL RFC 8414
  defines. If it has a path (for example `https://example.com/auth`), RFC 8414 section 3.1 puts
  the document at `/.well-known/oauth-authorization-server/auth`, so the reverse proxy must
  forward that URL to the backend's `/.well-known/oauth-authorization-server`. This assumes the
  proxy strips `/auth` before passing requests to the backend. A program that embeds komainu can
  return the same response from its own route with `Komainu::metadata_response`. With nginx:

  ```nginx
  location = /.well-known/oauth-authorization-server/auth {
      proxy_pass http://127.0.0.1:8080/.well-known/oauth-authorization-server;
  }
  location /auth/ {
      proxy_pass http://127.0.0.1:8080/;
  }
  ```
- `oauth.disabled_grant_types` and `oauth.disabled_auth_methods` (arrays, empty by default) turn off
  grants and client authentication methods. Grants: `client_credentials`, `refresh_token`,
  `urn:ietf:params:oauth:grant-type:jwt-bearer` (`authorization_code` cannot be disabled). Methods:
  `client_secret_basic`, `client_secret_post`, `private_key_jwt`, `tls_client_auth`,
  `self_signed_tls_client_auth`, `none`. For example,
  `disabled_grant_types = ["client_credentials"]` removes that grant from the metadata and from
  `/token`. `komainu client create` and update refuse (exit code 2) a client that uses a disabled
  grant or method. If no authentication method is left (for example, `client_secret_basic`,
  `client_secret_post` and `private_key_jwt` are all disabled and public clients are not allowed, and
  `proxy.client_cert` is off, so the two mutual TLS methods are unavailable),
  every command except `komainu key generate-encryption-key` then fails with a configuration error
  (exit code 2).
- `GET /metrics` on the ops listener serves Prometheus metrics.
- Audit events (code issued, token issued, replay detected, logins, client authentication failures,
  admin operations) are rows of the `audit_events` table. They never contain secrets.
- `SIGTERM` stops accepting connections and waits up to `server.shutdown_timeout_secs` for requests in
  flight.
- `[proxy]` records in the audit `client_ip` the client address seen by your outermost trusted
  proxy, instead of the proxy's address. `trusted`
  lists the addresses or CIDRs of your proxies (empty by default: the peer address is logged), and
  `client_ip_header` is `x-forwarded-for` (default) or `forwarded`. In an environment variable,
  `trusted` is an array: `KOMAINU_PROXY__TRUSTED='["10.0.0.0/8"]'`. When the peer is trusted,
  komainu reads the header from the right and takes the first address that is not trusted. So each
  trusted proxy must append its immediate peer address to the right of the header; it may keep or
  replace the value that came from outside. With nginx, `proxy_set_header X-Forwarded-For
  $proxy_add_x_forwarded_for;` does this, and so does the default of Caddy's `reverse_proxy`; both
  are examples for `x-forwarded-for`. If you choose `forwarded`, configure the proxy to add
  `Forwarded: for=`, which neither does by default; otherwise the proxy's address is logged.
- `proxy.client_cert = true` (needs `proxy.trusted`; a `/0` range is refused) makes komainu read the
  client certificate that a trusted proxy forwards in the two headers of RFC 9440, `Client-Cert`
  (the leaf) and `Client-Cert-Chain` (the intermediate CAs, optional). It turns on mutual TLS client
  authentication (RFC 8705): `self_signed_tls_client_auth` with it, and `tls_client_auth` also with
  `oauth.tls_client_auth_trust_anchors`, the path of a PEM file of the CA certificates that issue
  your clients' certificates. The proxy must ask for a certificate but not verify it (Caddy
  `client_auth { mode request }`, nginx `ssl_verify_client optional_no_ca`), because komainu checks
  the chain, and it must delete or overwrite any `Client-Cert` and `Client-Cert-Chain` that comes
  from the outside. With Caddy: `header_up Client-Cert ":{http.request.tls.client.certificate_der_base64}:"`.
  Register a client with `komainu client create --auth-method tls_client_auth
  --tls-client-auth-san-dns client.example.com` (one of `--tls-client-auth-subject-dn`,
  `--tls-client-auth-san-dns`, `--tls-client-auth-san-uri`, `--tls-client-auth-san-ip` and
  `--tls-client-auth-san-email`), or with `--auth-method self_signed_tls_client_auth` and a
  `--jwks-file` or `--jwks-uri` whose keys have an `x5c` certificate. See
  [docs/security/rfc8705.md](security/rfc8705.md).
- Certificate-bound access tokens (RFC 8705 §3): the access token gets `cnf` with `x5t#S256`, the
  SHA-256 of the client certificate, and `token_type` stays `Bearer`. A client with
  `tls_client_auth` or `self_signed_tls_client_auth` gets them without further setup. Any other
  client gets them with `--tls-client-certificate-bound-access-tokens true` (also in `client
  update`; needs `proxy.client_cert`): it must then send a certificate or a DPoP proof, or `/token`
  answers `400 invalid_request`. A DPoP proof wins when a request has both. The refresh token of a
  public client is bound to the certificate too, so a client that changes its certificate
  authorizes again. The resource server checks the binding: `komainu-resource-server` with feature
  `mtls` and `BearerConfig::with_mtls` compares the `Client-Cert` of a trusted proxy with `cnf`. The
  proxy in front of the resource server must delete or overwrite any `Client-Cert` and
  `Client-Cert-Chain` that comes from the outside, and the service must run with
  `into_make_service_with_connect_info`. See the
  [README of komainu-resource-server](../crates/resource-server/README.md#certificate-bound-tokens).
- `proxy.mtls_base_url` (optional) is the base URL of a host where the proxy asks for a client
  certificate, such as `https://mtls.auth.example.com`. The metadata then lists it in
  `mtls_endpoint_aliases` (RFC 8705 §5). Use it when the host of `/authorize` should not ask for a
  certificate: a browser may show a certificate picker there. It needs `proxy.client_cert` and must
  differ from `server.public_base_url`.
- In production, set `server.public_base_url` to an `https` URL, keep `session.cookie_secure = true`,
  and terminate TLS in a reverse proxy.

Next: to protect an MCP server with komainu, see [MCP](mcp.md).
