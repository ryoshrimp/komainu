# Issuing Credentials with komainu

A guide for running `komainu-server` as an [OpenID for Verifiable Credential Issuance 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html)
(OpenID4VCI) Credential Issuer. It takes you from an empty database to a wallet that holds an SD-JWT VC
and an mDL (an mdoc), and then points to the optional features, to HAIP and to the library crates. It is
for trying komainu on your machine: it uses plain HTTP on `localhost`, and its test CA is not a PKI for
production.

## 1. Overview

komainu is the authorization server and the Credential Issuer in one process. When the configuration has a
`[credential_issuer]` section, `komainu serve` also serves:

| Path | What it is |
|---|---|
| `/.well-known/openid-credential-issuer` | The Credential Issuer metadata |
| `/nonce` | The Nonce Endpoint: a `c_nonce` for the wallet's key proof |
| `/credential` | The Credential Endpoint (DPoP-bound access tokens only) |
| `/credential-offer/{id}` | A Credential Offer that is kept by reference |
| `/deferred_credential`, `/notification` | Deferred issuance and notifications (optional, section 11) |
| `/status-lists/{id}` | Token Status List tokens (optional, section 11) |

An issuance goes like this:

1. The wallet sends the user to `/authorize` (a public client, PKCE, the scope of the Credential) and the
   user signs in and consents.
2. The wallet exchanges the `code` at `/token` with a DPoP proof and gets a DPoP-bound access token.
3. The wallet asks `/nonce` for a `c_nonce` and signs a proof of possession of its key with it.
4. The wallet sends the proof to `/credential` with the access token and a new DPoP proof. komainu looks up the
   claims stored for the user, signs the Credential with the issuer key and returns it.

The server supports the authorization code flow only. It does not issue a Pre-Authorized Code; that grant is
for programs that embed the library (section 13). For what komainu meets in HAIP and OpenID4VCI, see
[docs/security/haip.md](security/haip.md) and [docs/security/oid4vci.md](security/oid4vci.md).

## 2. Before you start

Finish sections 1 to 4 of [Getting started](getting-started.md): a PostgreSQL database, the `komainu` binary,
a `komainu.toml`, `komainu migrate`, and the user `alice`. Run every command in this guide in the repository
root, where `komainu.toml` is, and from the same shell as in Getting started (the `PATH` has `target/release`).
You also need `curl`, `jq` and `openssl` 3.

Issuer keys are stored encrypted with a key encryption key (see [Enable signing keys](getting-started.md#7-enable-signing-keys-optional)),
so set one now:

```sh
export KOMAINU_SIGNING__ENCRYPTION_KEY=$(komainu key generate-encryption-key)
export ISSUER=http://localhost:8080
```

The wallet side of this guide uses `wallet_proofs`, a small example that makes the keys, the DPoP proofs and
the key proofs of a wallet and shows what is inside a Credential. It is a helper for trying komainu, not a
wallet. Build it once:

```sh
cargo build --release -p komainu --example wallet_proofs
export PATH="$PWD/target/release/examples:$PATH"
wallet_proofs key | head -1
```

The last command prints `-----BEGIN PRIVATE KEY-----`.

The secrets in this guide go in environment variables, not in `komainu.toml`. `komainu serve` and every
`komainu` command that reads the configuration need the same values, so export them in the shell that runs
`komainu serve` and in the shell that runs the other commands. komainu reads `komainu.toml` at start: after you
change it, stop `komainu serve` (Ctrl-C) and start it again.

## 3. Issuer keys and certificates

A Credential Issuer signs mdoc (`mso_mdoc`) Credentials, and SD-JWT VCs with an `x5c` header, with a key that has
an X.509 certificate from a CA you trust. komainu keeps these keys in its store: it makes the key and gives you
a certificate signing request (CSR), you have your CA (for mdoc, the IACA of ISO/IEC 18013-5) issue the
certificate, and komainu checks the chain and attaches it (the CA certificate at the end of the chain may be left out
or kept; komainu does not store it). The keys are sealed with the key encryption key, so
`signing.encryption_key` must be set (this also turns on the authorization server's own signing keys).
komainu does not check revocation, and it does not rotate these keys.

Name the CA certificates a chain must end in, as PEM files, under `[credential_keys]`. There is one setting
for each use of a key:

```toml
[credential_keys]
mdoc_trust_anchors = "/etc/komainu/iaca.pem"       # IACA certificates
sd_jwt_vc_trust_anchors = ""                       # CA certificates for SD-JWT VC; empty: not set
status_list_trust_anchors = ""                     # CA certificates for Status List keys; empty: not set
```

The commands to manage the keys are:

```sh
komainu credential-key create --usage mdoc --subject "CN=Example Document Signer,O=Example,C=JP"
# kid: ...  followed by the CSR as PEM. Have the CA issue a certificate from it.
komainu credential-key attach-cert KID --chain chain.pem   # the leaf first; `-` reads standard input
komainu credential-key list
komainu credential-key revoke KID                          # delete a key
```

`create` and `list` take `--format json` (`create` prints `{"kid": ..., "csr": ...}`). The `--usage`
is `mdoc`, `sd-jwt-vc`, `status-list` or `request-encryption` (section 10). `attach-cert` refuses a certificate that
does not hold the key, does not chain to a trust anchor or breaks the profile of the usage (section 9 has the
profile of mdoc). The key is used for signing once the certificate is valid. The status of a key is
`pending_certificate`, `not_yet_valid`, `active` or `expired`, and the key with the latest `notBefore` among the
active ones signs. `komainu credential-key` exits with code 2 when `signing.encryption_key` is empty, the trust
anchors of the usage are not set, the subject is malformed or the certificate is refused, and with code 3 for an
unknown `KID`.

To try the guide you need a CA. The commands below make a throwaway test CA with `openssl`. **It is only for trying
komainu locally; for production use your own CA and its procedures.** The CA already has the shape of an IACA
(`C=JP` in its name, `basicConstraints`, `keyUsage`, `subjectKeyIdentifier`, `issuerAltName`,
`crlDistributionPoints`), so section 9 can use it for mdoc too. This guide writes the CA and the keys and
certificates of the next sections (`ca.key`, `ca.pem`, `ca.srl`, `*.pem`, `*.csr`, `*.json`, `*.ext`) in the
directory where you run it: keep them out of version control and delete them when you are done.

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key
openssl req -x509 -new -key ca.key -subj "/C=JP/O=Example Test/CN=Example Test IACA" \
  -days 3650 -sha256 -out ca.pem \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -addext "issuerAltName=email:certification@example.com" \
  -addext "crlDistributionPoints=URI:http://localhost:8080/crl/iaca.crl"
```

Add the CA to `komainu.toml` as the trust anchor of SD-JWT VC keys. A relative path is relative to the directory
you run komainu in. (This guide adds to sections that you already have; put the lines in the existing section and
do not repeat its header.)

```toml
[credential_keys]
sd_jwt_vc_trust_anchors = "ca.pem"
```

Make the key of the SD-JWT VC issuer, sign its CSR with the CA, and attach the chain:

```sh
komainu credential-key create --usage sd-jwt-vc \
  --subject "CN=Example SD-JWT VC Issuer,O=Example Test,C=JP" --format json > sdjwt-key.json
KID=$(jq -r .kid sdjwt-key.json)
jq -r .csr sdjwt-key.json > sdjwt.csr

printf 'keyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > leaf.ext
openssl x509 -req -in sdjwt.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -days 365 -sha256 -extfile leaf.ext -out sdjwt-leaf.pem
cat sdjwt-leaf.pem ca.pem > sdjwt-chain.pem

komainu credential-key attach-cert "$KID" --chain sdjwt-chain.pem
komainu credential-key list
```

`attach-cert` prints the key, and `list` shows it as `active`:

```text
YyHtQmLSJY_42QdEn0mpdOAXKFoy04f9BBIN5i4dKWc  sd-jwt-vc  active  not_before=2026-12-09T01:02:36Z  not_after=2027-12-09T01:02:36Z  subject=CN=Example SD-JWT VC Issuer,O=Example Test,C=JP
```

The `notBefore` of these certificates is the moment you made them. komainu does not date a Credential before the
`notBefore` of its signing certificate (see "Issuance time" in section 11), so a Credential issued right after this
step has an `iat` that is only a little earlier than the issuance. That does not matter when you try komainu locally.

Check: `komainu credential-key list` shows the `sd-jwt-vc` key with the status `active`.

## 4. Configure the Credential Issuer

Add the following to `komainu.toml`. The Credential Issuer needs `[credential_keys]` from section 3 and
`signing.encryption_key` from section 2.

```toml
[clients]
allow_public = true

[[scopes]]
name = "pid"
description = "Your personal identification data"

[credential_issuer]
display_name = "Example Issuer"

[[credential_issuer.configurations]]
id = "pid"
format = "dc+sd-jwt"
vct = "urn:example:pid:1"
scope = "pid"
proof_signing_algs = ["ES256"]
display_name = "Personal ID"

[[credential_issuer.configurations.claims]]
path = ["given_name"]
display_name = "Given name"

[[credential_issuer.configurations.claims]]
path = ["family_name"]
display_name = "Family name"

[[credential_issuer.configurations.claims]]
path = ["birthdate"]
display_name = "Birth date"
```

| Setting | Meaning |
|---|---|
| `[clients] allow_public` | Lets a public client (a wallet app that cannot keep a secret) be registered |
| `[[scopes]] name = "pid"` | The scope that asks for this Credential. A `scope` of a configuration must be listed here |
| `[credential_issuer] display_name` | The name of the issuer that wallets show |
| `configurations.id` | The `credential_configuration_id` that the wallet puts in its request |
| `configurations.format` | `dc+sd-jwt` (set `vct`) or `mso_mdoc` (set `doctype`) |
| `configurations.vct` | The Credential type (`vct`) of the SD-JWT VC |
| `configurations.scope` | The scope that grants this configuration |
| `configurations.proof_signing_algs` | The algorithms of the wallet's key proof; the Credential is bound to the wallet's key. Empty means no key binding |
| `configurations.claims` | The claims the metadata tells wallets about. `path` is the claim name |

Two more secrets are needed. `nonce_secret` signs the `c_nonce`, and `issuer_state_secret` signs the `issuer_state` of
a Credential Offer (section 8). Each is 32 random bytes in standard base64; pass them in the environment of
`komainu serve` and of the CLI:

```sh
export KOMAINU_CREDENTIAL_ISSUER__NONCE_SECRET=$(komainu key generate-encryption-key)
export KOMAINU_CREDENTIAL_ISSUER__ISSUER_STATE_SECRET=$(komainu key generate-encryption-key)
```

Without them the server makes a random key at every start (and warns), which is wrong when you run more than one
instance. A configuration error stops `komainu serve` with exit code 2 and a message that names the setting: for
example `[credential_issuer] requires signing.encryption_key`, or a `scope` that is not in `[[scopes]]`. The
format needs the trust anchors of its usage in `[credential_keys]`, too.

Start the server (in another terminal, or add `&` to run it in the background) and read the metadata:

```sh
komainu serve
curl -s $ISSUER/.well-known/openid-credential-issuer | jq '.credential_configurations_supported.pid'
```

```json
{
  "format": "dc+sd-jwt",
  "vct": "urn:example:pid:1",
  "scope": "pid",
  "credential_signing_alg_values_supported": [
    "ES256"
  ],
  "cryptographic_binding_methods_supported": [
    "jwk"
  ],
  "proof_types_supported": {
    "jwt": {
      "proof_signing_alg_values_supported": [
        "ES256"
      ]
    }
  },
  "credential_metadata": {
    "display": [
      {
        "name": "Personal ID"
      }
    ],
    "claims": [
      ...
    ]
  }
}
```

If `pid` is there, the Credential Issuer is on.

## 5. Store the claims

The server issues the claims that you store for a user and a configuration. `credential-data set` reads a JSON
object from standard input and checks it against the format of the configuration:

```sh
echo '{"given_name":"Alice","family_name":"Liddell","birthdate":"1990-05-17"}' \
  | komainu credential-data set --user alice --configuration pid
komainu credential-data list --user alice
```

```text
01a25852-9086-7e5e-87a7-cd740a971470  pid  ready=true  updated_at=2026-12-09T01:02:49.411344Z
```

The first column is the id of the user. A few rules for the claims of an SD-JWT VC:

- The top level cannot have `vct`, `vct#integrity`, `iss`, `sub`, `iat`, `nbf`, `exp`, `cnf`, `status` or `aka_vcts`. The
  issuer sets them, and the command refuses them (``error: claim `sub` is set by the issuer and cannot be used``,
  exit code 2).
- Every top-level claim is made selectively disclosable.
- komainu does not put `sub` in the Credential, so the Credential does not tell the user's identifier.

`credential-data show --user alice --configuration pid` prints the stored JSON, `ready` (and `--pending`) are for
deferred issuance (section 11), and `delete` removes the row (`show`, `ready` and `delete` need `--user` and
`--configuration`). Deleting a user does not delete the rows; use `delete`.

Check: `komainu credential-data list --user alice` has a row for `pid` with `ready=true`.

## 6. Register the wallet

```sh
WALLET_ID=$(komainu client create --name wallet --type public \
  --redirect-uri https://localhost:3000/callback \
  --grant-type authorization_code --scope pid \
  --dpop-bound-access-tokens true \
  --access-token-audience http://localhost:8080/credential --output json | jq -r .client_id)
echo "$WALLET_ID"
```

- `--type public` is the usual wallet app: no secret, PKCE and DPoP instead.
- `--scope pid` is the scope the wallet may ask for.
- `--dpop-bound-access-tokens true` makes the client use DPoP-bound tokens. The Credential Endpoint accepts only
  such tokens.
- `--access-token-audience` has to be `{public_base_url}/credential`: the Credential Endpoint takes only a token
  whose audience is itself.
- `--skip-consent` is not used here, so you see the consent screen in section 7.

If the wallet asks with `authorization_details` instead of `scope`, the client needs
`--authorization-details-types openid_credential` too. The type `openid_credential` is defined by
`[credential_issuer]` itself: listing it in `[[authorization_details_types]]` is a configuration error.

The command prints the `client_id`, and the variable now holds it.

## 7. Issue a Credential

The wallet has two keys: one signs the DPoP proofs, the other is the key the Credential is bound to.

```sh
wallet_proofs key > dpop.pem
wallet_proofs key > holder.pem
```

Make a PKCE pair as in [Getting started](getting-started.md#6-authorization-code):

```sh
VERIFIER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
echo "http://localhost:8080/authorize?response_type=code&client_id=$WALLET_ID&redirect_uri=https%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=pid&state=xyz&code_challenge=$CHALLENGE&code_challenge_method=S256"
```

Open the URL that it prints in a browser, sign in as `alice` and allow the access. The browser is redirected to
`https://localhost:3000/callback?code=...` (nothing needs to listen there). Copy the `code` from the address bar
(it is valid for 60 seconds and works once):

```sh
CODE=...
```

Send the code to `/token` with a DPoP proof (a JWT that is signed with the wallet's DPoP key and names the method
and the URL of the request):

```sh
DPOP=$(wallet_proofs dpop --key dpop.pem --method POST --url $ISSUER/token)
curl -s $ISSUER/token -H "DPoP: $DPOP" -d grant_type=authorization_code \
  -d client_id=$WALLET_ID -d code=$CODE -d code_verifier="$VERIFIER" \
  --data-urlencode redirect_uri=https://localhost:3000/callback | tee token.json | jq .
TOKEN=$(jq -r .access_token token.json)
```

```json
{
  "access_token": "qUIVtBxV...",
  "token_type": "DPoP",
  "expires_in": 3600,
  "scope": "pid"
}
```

Ask the Nonce Endpoint for a `c_nonce` and sign a key proof with the holder key. The `aud` of the proof is the
issuer identifier, which is the `public_base_url`:

```sh
C_NONCE=$(curl -s -X POST $ISSUER/nonce | jq -r .c_nonce)
PROOF=$(wallet_proofs proof --key holder.pem --aud $ISSUER --nonce "$C_NONCE" --iss "$WALLET_ID")
```

Send the Credential Request. The access token goes in an `Authorization: DPoP` header, and a new DPoP proof
for `/credential` carries the hash of the token (`--access-token`):

```sh
DPOP=$(wallet_proofs dpop --key dpop.pem --method POST --url $ISSUER/credential --access-token "$TOKEN")
curl -s $ISSUER/credential -H "Authorization: DPoP $TOKEN" -H "DPoP: $DPOP" \
  -H 'Content-Type: application/json' \
  -d "{\"credential_configuration_id\":\"pid\",\"proofs\":{\"jwt\":[\"$PROOF\"]}}" | tee credential.json | jq .
```

```json
{
  "credentials": [
    {
      "credential": "eyJhbGciOiJFUzI1NiIs...~WyJRSTFBMXc1LTBJMEN1b3FKaGtyWGF3IiwiZ2l2ZW5fbmFtZSIsIkFsaWNlIl0~"
    }
  ]
}
```

The response is HTTP 200. The Credential is an SD-JWT: the issuer-signed JWT, then one Disclosure for each claim,
separated by `~`. `wallet_proofs show` decodes it (it does not verify any signature):

```sh
CREDENTIAL=$(jq -r '.credentials[0].credential' credential.json)
wallet_proofs show "$CREDENTIAL" | jq '.header.x5c |= map(.[:12] + "...") | .payload._sd |= map(.[:8] + "...")'
```

```json
{
  "disclosures": [
    [
      "7_gEAUMqZVR0pCOC7Suy9Q",
      "birthdate",
      "1990-05-17"
    ],
    [
      "SMJWf-vfxtbALfgfSInpGg",
      "family_name",
      "Liddell"
    ],
    [
      "QI1A1w5-0I0CuoqJhkrXaw",
      "given_name",
      "Alice"
    ]
  ],
  "header": {
    "alg": "ES256",
    "kid": "YyHtQmLSJY_42QdEn0mpdOAXKFoy04f9BBIN5i4dKWc",
    "typ": "dc+sd-jwt",
    "x5c": [
      "MIIB3DCCAYGg..."
    ]
  },
  "payload": {
    "_sd": [
      "2knsDkSm...",
      "4vo7qf_U...",
      ...
    ],
    "_sd_alg": "sha-256",
    "cnf": {
      "jwk": {
        "alg": "ES256",
        "crv": "P-256",
        "kty": "EC",
        "use": "sig",
        "x": "8NZZ1UaMd_t0RP2QxZrVwkYNFarA_jVFRKS57WmQUQ0",
        "y": "VbpZfNWFzs2Jb9j_01QRc5E6CkWpMX_uBNgG8hyjAP0"
      }
    },
    "iat": 1796778156,
    "iss": "http://localhost:8080",
    "vct": "urn:example:pid:1"
  }
}
```

The `vct` is the one of the configuration, `cnf` is the holder key, and the claims you stored are in the
Disclosures (the `_sd` list also has digests of decoys, so it is longer than the list of Disclosures). The
Credential has no `sub`.

A request that fails gets an error. These are what you see when you break one step:

| Response | Cause |
|---|---|
| `400 {"error":"invalid_nonce"}` | The `nonce` of the key proof is not a `c_nonce` of this server, or it has expired (`nonce_ttl_secs`, 300 seconds by default) |
| `401` with `WWW-Authenticate: DPoP error="invalid_dpop_proof"` | There is no `DPoP` header, its `htu` is not the URL of `/credential`, or it has no `ath` (you left out `--access-token`) |
| `401` with `WWW-Authenticate: DPoP error="invalid_token"` | The token is a Bearer token, it is not bound to the key of the DPoP proof, or it has expired |
| `400 {"error":"credential_request_denied"}` | No claims are stored for the user and the configuration (section 5), or the claims are not `ready` and deferred issuance is off |
| `400 {"error":"unknown_credential_configuration"}` | `credential_configuration_id` is not one of `[[credential_issuer.configurations]]` |

Check: the response of `/credential` is `200`, and `wallet_proofs show` prints `urn:example:pid:1` as
`payload.vct` and the three claims in `disclosures`.

## 8. Start from a Credential Offer

An issuer can start the flow: it hands the wallet a Credential Offer, and the wallet comes back to the
authorization server with the `issuer_state` of the offer. Make an offer for the configuration `pid`:

```sh
komainu credential-offer create --configuration pid
```

```text
openid-credential-offer://?credential_offer=%7B%22credential_issuer%22%3A%22http%3A%2F%2Flocalhost%3A8080%22...
```

This is the offer by value: a URI that a QR code or a link carries to the wallet. `--output json` shows what is
in it:

```sh
komainu credential-offer create --configuration pid --output json | jq '.offer'
```

```json
{
  "credential_issuer": "http://localhost:8080",
  "credential_configuration_ids": [
    "pid"
  ],
  "grants": {
    "authorization_code": {
      "issuer_state": "v1.1796864617.cGlk.G..."
    }
  }
}
```

The `issuer_state` is signed with `issuer_state_secret`; any instance that has the secret accepts it, and it expires
after `issuer_state_ttl_secs` (a day by default). Without the secret the command exits with code 2. To play the
wallet, take the `issuer_state` and add it, URL-encoded, to the authorization request of section 7:

```sh
ISSUER_STATE=$(komainu credential-offer create --configuration pid --output json \
  | jq -r .offer.grants.authorization_code.issuer_state)
ENCODED=$(jq -rn --arg s "$ISSUER_STATE" '$s|@uri')
VERIFIER=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
echo "http://localhost:8080/authorize?response_type=code&client_id=$WALLET_ID&redirect_uri=https%3A%2F%2Flocalhost%3A3000%2Fcallback&scope=pid&state=xyz&code_challenge=$CHALLENGE&code_challenge_method=S256&issuer_state=$ENCODED"
```

Open the URL, sign in, copy the `code`, and run the steps of section 7 from `/token` on (set `CODE`, then send the
token request, the nonce, the Credential Request). The Credential is the same as before. An `issuer_state` that
is expired or altered is refused.

A Credential Offer can also be kept by reference. The offer is stored in the database for `offer_ttl_secs` (600
seconds by default), and the URI carries only its address:

```sh
komainu credential-offer create --configuration pid --by-reference
```

```text
openid-credential-offer://?credential_offer_uri=http%3A%2F%2Flocalhost%3A8080%2Fcredential-offer%2F2wScT-7KFV2F0ndAyrLY8w
```

The wallet fetches the offer from that address. Take the `credential_offer_uri` out of the URI, decode its percent-escapes (the address has only `:` and `/`),
and get it:

```sh
OFFER_URL=$(komainu credential-offer create --configuration pid --by-reference --output json \
  | jq -r .uri | sed 's/.*credential_offer_uri=//; s/%3[Aa]/:/g; s/%2[Ff]/\//g')
curl -s "$OFFER_URL" | jq -c '{credential_issuer, credential_configuration_ids}'
```

```json
{"credential_issuer":"http://localhost:8080","credential_configuration_ids":["pid"]}
```

Wallets accept a `credential_offer_uri` only over https, so with `http://localhost` this only shows that the
server returns the offer. An unknown id gets `404`.

The server makes offers for the authorization code grant only. It has no Pre-Authorized Code Offer; see section 13.

Check: the Credential Request with the `issuer_state` returns `200`, and `curl` on the `credential_offer_uri` prints
the offer.

## 9. Add an mDL (mdoc)

An mdoc is signed with a Document Signer (DS) key whose certificate follows the profile of ISO/IEC 18013-5
Annex B.1.4. Add the test CA of section 3 as the trust anchor of mdoc keys, next to the one of SD-JWT VC:

```toml
[credential_keys]
sd_jwt_vc_trust_anchors = "ca.pem"
mdoc_trust_anchors = "ca.pem"
```

The DS certificate has to meet these points, and `attach-cert` refuses one that does not:

- The IACA (the CA) issues it directly, so the chain is the leaf only (the CA at the end is not stored; see section 3), and it is valid for at most 457 days.
- The `countryName` of its subject equals the one of the IACA (`C=JP` in `--subject`).
- `authorityKeyIdentifier` is the `subjectKeyIdentifier` of the IACA, and the certificate has a
  `subjectKeyIdentifier`.
- `keyUsage` is critical and is only `digitalSignature`.
- `extKeyUsage` is critical and has `1.0.18013.5.1.2`.
- It has `cRLDistributionPoints` and `issuerAltName`.

Make the key and sign its CSR with these extensions:

```sh
komainu credential-key create --usage mdoc \
  --subject "CN=Example Document Signer,O=Example Test,C=JP" --format json > mdoc-key.json
MDOC_KID=$(jq -r .kid mdoc-key.json)
jq -r .csr mdoc-key.json > mdoc.csr

cat > ds.ext <<'EOF'
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,1.0.18013.5.1.2
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
issuerAltName=email:certification@example.com
crlDistributionPoints=URI:http://localhost:8080/crl/iaca.crl
EOF
openssl x509 -req -in mdoc.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -days 365 -sha256 -extfile ds.ext -out mdoc-leaf.pem
cat mdoc-leaf.pem ca.pem > mdoc-chain.pem

komainu credential-key attach-cert "$MDOC_KID" --chain mdoc-chain.pem
```

The key is listed as an `mdoc` key with the status `active`. Add the configuration and the scope to
`komainu.toml`, and restart `komainu serve`:

```toml
[[scopes]]
name = "mdl"
description = "Your mobile driving licence"

[[credential_issuer.configurations]]
id = "mdl"
format = "mso_mdoc"
doctype = "org.iso.18013.5.1.mDL"
scope = "mdl"
proof_signing_algs = ["ES256"]
display_name = "Mobile Driving Licence"

[[credential_issuer.configurations.claims]]
path = ["org.iso.18013.5.1", "family_name"]
display_name = "Family name"

[[credential_issuer.configurations.claims]]
path = ["org.iso.18013.5.1", "given_name"]
display_name = "Given name"

[[credential_issuer.configurations.claims]]
path = ["org.iso.18013.5.1", "birth_date"]
display_name = "Birth date"
```

The `path` of an mdoc claim is `[namespace, element]`. Let the wallet client ask for the new scope, and store the
claims. An mdoc's claims are `{"<namespace>": {"<element>": value}}`. Values become CBOR; `{"$full_date": "YYYY-MM-DD"}`
is a full-date, `{"$tdate": "..."}` a date-time, and `{"$bytes": "<base64url>"}` a byte string:

```sh
komainu client update "$WALLET_ID" --scope "pid mdl"
echo '{"org.iso.18013.5.1":{"family_name":"Liddell","given_name":"Alice","birth_date":{"$full_date":"1990-05-17"}}}' \
  | komainu credential-data set --user alice --configuration mdl
```

Run section 7 again with `scope=mdl` in the authorization URL (a new `VERIFIER` and `CHALLENGE`, then the `code`),
and send `"credential_configuration_id":"mdl"`:

```sh
DPOP=$(wallet_proofs dpop --key dpop.pem --method POST --url $ISSUER/token)
curl -s $ISSUER/token -H "DPoP: $DPOP" -d grant_type=authorization_code \
  -d client_id=$WALLET_ID -d code=$CODE -d code_verifier="$VERIFIER" \
  --data-urlencode redirect_uri=https://localhost:3000/callback > token.json
TOKEN=$(jq -r .access_token token.json)
C_NONCE=$(curl -s -X POST $ISSUER/nonce | jq -r .c_nonce)
PROOF=$(wallet_proofs proof --key holder.pem --aud $ISSUER --nonce "$C_NONCE" --iss "$WALLET_ID")
DPOP=$(wallet_proofs dpop --key dpop.pem --method POST --url $ISSUER/credential --access-token "$TOKEN")
curl -s $ISSUER/credential -H "Authorization: DPoP $TOKEN" -H "DPoP: $DPOP" \
  -H 'Content-Type: application/json' \
  -d "{\"credential_configuration_id\":\"mdl\",\"proofs\":{\"jwt\":[\"$PROOF\"]}}" | tee mdl.json | jq -c '.credentials[0].credential |= (.[:40] + "...")'
```

```json
{"credentials":[{"credential":"omppc3N1ZXJBdXRohEOhASahGCFZAlIwggJOMIIB..."}]}
```

The response is HTTP 200. The Credential is the `IssuerSigned` structure of the mdoc in CBOR, in base64url.
`wallet_proofs show` reads SD-JWT VCs only; it refuses this one with ``not an SD-JWT: no `~` separator``. Use a
library to read an mdoc (the example `mdoc_issuance` in section 13 builds and reads one).

For production, put every element that Table 20 of ISO/IEC 18013-5 requires in the mDL, and publish the CRL
that `cRLDistributionPoints` names (komainu does not serve one).

Check: `attach-cert` of the DS key succeeds, and the Credential Request for `mdl` returns `200`.

## 10. Encrypt Credential Requests and Responses

A Wallet can send the Credential Request as a JWE and ask for the Credential Response as a JWE
([OpenID4VCI 1.0](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) section 8.2 and
section 10). It is available in `komainu serve` with `[credential_issuer.request_encryption]` and
`[credential_issuer.response_encryption]` (see [config/komainu.example.toml](../config/komainu.example.toml)), and
in a program that embeds `komainu-vci` or the `komainu` facade with the feature `vci`. komainu supports:

| Part | Values |
|---|---|
| Key of the issuer (`request-encryption`) | P-256, `alg` `ECDH-ES`, `use` `enc`. In the server's JWK Set the `alg` may also be `ECDH-ES+A128KW` or `ECDH-ES+A256KW` (`ECDH-ES` when left out) |
| Response `alg` (the Wallet's key) | `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A256KW` (P-256) and `RSA-OAEP-256` |
| `enc` | `A128GCM` and `A256GCM` |
| `zip` | `DEF`, only when `zip_values` is set (`RequestEncryption::zip_values`, `ResponseEncryption::zip_values`, or `zip_values` in the server's two sections). Off by default, because compressing before encrypting can leak plaintext (RFC 8725 section 3.6) |

Not supported: `A128CBC-HS256` and the other CBC-HMAC `enc` values, `crit` (a JWE that has it is refused), `zip`
values other than `DEF`, JWE JSON Serialization, other curves (P-384, P-521, X25519), `RSA1_5`, `RSA-OAEP` (SHA-1),
`dir`, `A*GCMKW` and `PBES2`. The Notification Endpoint is not encrypted (the specification does not ask for it).
Error responses stay plaintext JSON.

A request that cannot be decrypted, a `kid` that is not in the metadata, an `alg` or `enc` that is not allowed, or a
missing encryption when it is required is `400 invalid_encryption_parameters`. See the
[OpenID4VCI checklist](security/oid4vci.md).

### On the server

The server reads its decryption keys from a JWK Set file, not from the issuer key store. The file holds P-256
private keys with a unique `kid`, `alg` `ECDH-ES` and `use` `enc`. Make one key with `wallet_proofs` (the example
`crates/komainu/examples/wallet_proofs.rs`, built in section 2) and put it in a JWK Set:

```sh
wallet_proofs key > request-enc.pem
jq -n --argjson k "$(wallet_proofs jwk --key request-enc.pem --private --alg ECDH-ES --use enc --kid request-key-1)" \
  '{keys: [$k]}' > request-keys.jwks
```

The file has the private key (`d`), so keep it secret and out of version control. Then turn the encryption on in
`komainu.toml`. The response encryption needs the request encryption:

```toml
[credential_issuer.request_encryption]
keys = "request-keys.jwks"
# enc_values = ["A128GCM", "A256GCM"]
# zip_values = []              # ["DEF"] accepts compressed requests; see the RFC 8725 note above
required = false               # true: a plaintext request is refused with 400 invalid_encryption_parameters

[credential_issuer.response_encryption]
# enc_values = ["A128GCM", "A256GCM"]
# zip_values = []              # ["DEF"] compresses the response when the Wallet asks
required = false
```

The Wallet's key for the response comes with each request, so `response_encryption` has no `keys`. Restart
`komainu serve` and read the metadata:

```sh
curl -s $ISSUER/.well-known/openid-credential-issuer | jq '{credential_request_encryption, credential_response_encryption}'
```

```json
{
  "credential_request_encryption": {
    "jwks": {
      "keys": [
        {
          "alg": "ECDH-ES",
          "crv": "P-256",
          "kid": "request-key-1",
          "kty": "EC",
          "use": "enc",
          "x": "pteUREEdNJFXZp5UIEQjCjOFNhgBEIPsuGwbQFHXU9E",
          "y": "DdNcmeOPxPYDiNZodf8K7XX1prkIgyxeKFFTW4eqIlQ"
        }
      ]
    },
    "enc_values_supported": [
      "A128GCM",
      "A256GCM"
    ],
    "encryption_required": false
  },
  "credential_response_encryption": {
    "alg_values_supported": [
      "ECDH-ES",
      "ECDH-ES+A128KW",
      "ECDH-ES+A256KW",
      "RSA-OAEP-256"
    ],
    "enc_values_supported": [
      "A128GCM",
      "A256GCM"
    ],
    "encryption_required": false
  }
}
```

The metadata lists the public key (without `d`). A Wallet or a library makes the encrypted request and decrypts the
response; this guide does not send one. To rotate the key on the server, add a second key to the JWK Set, restart,
wait until Wallets have read the new metadata (its `Cache-Control` is `max-age=3600`), and then remove the old key
and restart again.

### In a library

A program that embeds komainu keeps the decryption keys in the issuer key store. The key is sealed like the other
issuer keys, so `signing.encryption_key` must be set. It has no certificate and no `--subject`, and it is active at
once:

```sh
komainu credential-key create --usage request-encryption   # kid: ...  ({"kid": ...} with --format json)
komainu credential-key list
```

Set the encryption on the metadata builder. The endpoints take no encryption setting of their own:
`CredentialEndpoint::builder(&metadata, ...)` (and the Deferred Credential Endpoint) copy it from the metadata. The
response encryption needs the request encryption:

```rust,ignore
let keys = std::sync::Arc::new(komainu::StoreRequestDecryptionKeys::new(credential_keys));
let metadata = builder
    .credential_request_encryption(RequestEncryption::new(keys.clone()).required(true))
    .credential_response_encryption(ResponseEncryption::new())
    .build()?;
```

`RequestEncryption::enc_values`, `ResponseEncryption::alg_values` and `enc_values` narrow the advertised values (the
defaults are the full lists above). `required(true)` makes `credential_request_encryption.encryption_required`
true. Serve the metadata with `komainu_vc_http::metadata_router`, or build the JSON with `document()` or
`document_bytes()` of `CredentialIssuerMetadata`: it lists the public keys in `credential_request_encryption.jwks`
(`use: "enc"`, `alg`, `kid`).

Rotating the key is by hand, because a Wallet may have cached the metadata. Create a new key, wait until Wallets
have read the new metadata (more than an hour; the server caches the key list for 60 seconds), and then
`komainu credential-key revoke OLD_KID`. Every key that is not revoked still decrypts, newest first.

## 11. Other optional features

Each feature is a few lines in `[credential_issuer]` (or one of its sections); put them in the existing section
and do not repeat its header. `config/komainu.example.toml` has
every setting, and [docs/security/haip.md](security/haip.md) and [docs/security/oid4vci.md](security/oid4vci.md) say
what komainu meets. Add them one at a time and restart `komainu serve` after each.

### Batch issuance

```toml
[credential_issuer]
batch_size = 2          # 0: no batch issuance; 2 to 100
```

The metadata gets `batch_credential_issuance` with `batch_size`. The wallet sends up to `batch_size` key proofs
(all with the same `c_nonce`) in `proofs.jwt`, and gets one Credential for each, bound to each key:

```sh
curl -s $ISSUER/.well-known/openid-credential-issuer | jq -c .batch_credential_issuance
```

```json
{"batch_size":2}
```

### Deferred issuance

```toml
[credential_issuer]
deferred = true
```

The metadata gets `deferred_credential_endpoint`. Store the claims as not ready with `--pending`. A Credential
Request then gets `202` and a `transaction_id`, and the wallet asks `/deferred_credential` until the row is
`ready`:

```sh
echo '{"given_name":"Alice","family_name":"Liddell","birthdate":"1990-05-17"}' \
  | komainu credential-data set --user alice --configuration pid --pending
```

The response of that Credential Request:

```text
HTTP 202
{"interval":5,"transaction_id":"7jqRMrfBxC6T---foBDVXcLUtxrGELfJycAij_0TTgQ"}
```

The wallet sends `{"transaction_id": ...}` to `/deferred_credential` with the same DPoP headers as for `/credential`
(`--url $ISSUER/deferred_credential`). It gets `202` again while the row is pending. Once the row is `ready` (below), the next request returns the Credential (`{"credentials":[{"credential":"..."}]}`).
Without `deferred = true`, a row that is not `ready` is refused with `credential_request_denied`. Make the row ready,
so that the following sections can issue the Credential at once:

```sh
komainu credential-data ready --user alice --configuration pid
```

### Notification

```toml
[credential_issuer]
notification = true
```

The metadata gets `notification_endpoint`, and a Credential Response carries a `notification_id`. The wallet
posts `{"notification_id": ..., "event": "credential_accepted"}` to `/notification` and gets `204`. komainu only
writes it to the log (`credential notification`, with the event and the configuration).

### Token Status List

```toml
[credential_keys]
status_list_trust_anchors = "ca.pem"

[credential_issuer.status_list]
bits = 1                # bits per status: 1, 2, 4 or 8
list_size = 1024        # statuses per list
ttl_secs = 300          # `ttl` of the tokens, and how long they are cached
validity_secs = 86400   # `exp - iat` of the tokens; more than ttl_secs
```

A Credential gets a `status` claim with a list and an index, and `/status-lists/{id}` serves the list as an
`application/statuslist+jwt` token. The token is signed by a key of the usage `status-list`. Make it like the
SD-JWT VC key of section 3 and restart (the CA of section 3 has everything the key needs):

```sh
komainu credential-key create --usage status-list \
  --subject "CN=Example Status List Signer,O=Example Test,C=JP" --format json > sl-key.json
SL_KID=$(jq -r .kid sl-key.json)
jq -r .csr sl-key.json > sl.csr
openssl x509 -req -in sl.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
  -days 365 -sha256 -extfile leaf.ext -out sl-leaf.pem
cat sl-leaf.pem ca.pem > sl-chain.pem
komainu credential-key attach-cert "$SL_KID" --chain sl-chain.pem
```

Issue a Credential again as in section 7. Its `status` points to a list, and the operator can see and change the
entries:

```sh
wallet_proofs show "$CREDENTIAL" | jq .payload.status
komainu credential-status list --user alice
```

```json
{
  "status_list": {
    "idx": 804,
    "uri": "http://localhost:8080/status-lists/55sDTrHZcy8QYbD99F1f9A"
  }
}
```

```text
55sDTrHZcy8QYbD99F1f9A  804  valid  pid  client_id=01a25853-2474-70b9-addf-b759c82ab592  issued_at=2026-12-09T01:04:51Z
```

Revoke it with `komainu credential-status set --list 55sDTrHZcy8QYbD99F1f9A --index 804 --status invalid` (`valid`,
`invalid` or `suspended`; an `invalid` entry cannot change any more). There is no HTTP API to change a status.

### Key Attestation

```toml
# in [credential_issuer]
key_attestation_trust_anchors = "ca.pem"      # CA of the Key Attestations

# in [[credential_issuer.configurations]] of "pid" (it already has proof_signing_algs)
key_attestations = "required"                 # "", "optional" or "required"
# key_storage = ["iso_18045_high"]            # only with "required"
# user_authentication = ["iso_18045_high"]    # only with "required"
```

With `optional` or `required`, a wallet proves with a Key Attestation that its key is in a certified store. Both
need `proof_signing_algs` and the trust anchors; `key_storage` and `user_authentication` are for `required` only.
The metadata then has `key_attestations_required` under the proof types, and the `attestation` proof type is
offered besides `jwt`:

```sh
curl -s $ISSUER/.well-known/openid-credential-issuer | jq -c '.credential_configurations_supported.pid.proof_types_supported'
```

```json
{"jwt":{"proof_signing_alg_values_supported":["ES256"],"key_attestations_required":{}},"attestation":{"proof_signing_alg_values_supported":["ES256"],"key_attestations_required":{}}}
```

`wallet_proofs` cannot make a Key Attestation, so with `required` the Credential Request of section 7 is refused.
Remove the two settings again after you have looked at the metadata.

### Issuance time

```toml
[credential_issuer]
issuance_time = "randomized"   # "randomized", "rounded" or "exact"
issuance_time_secs = 86400     # 1 to 604800: the window of "randomized", or the unit of "rounded"
```

Credentials issued together would carry the same times and could be linked, so OpenID4VCI 1.0 (section 15.4.1)
asks the issuer to move `iat`, `nbf`, `exp` (and the mdoc `signed`, `validFrom`, `validUntil`) back by a random
amount or to round them. The default is "randomized" within 24 hours. Times are only moved into the past, and never
before the `notBefore` of the signing certificate. This is why the Credentials of section 7 have an `iat` that is
the `notBefore` of the test certificate. Use `exact` to get the time of the request.

## 12. HAIP

The [High Assurance Interoperability Profile 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)
(HAIP) narrows OpenID4VCI to a configuration for scenarios that need a high level of security. To get close to it
from the configuration of section 4:

- Use an `https` `public_base_url`, and terminate TLS in a reverse proxy (see
  [Operations notes](getting-started.md#operations-notes)). Remove `allow_insecure_http` and `cookie_secure = false`.
- Require pushed authorization requests: `[oauth] require_pushed_authorization_requests = true`.
- Authenticate wallets with a Wallet Attestation: `[wallet_attestation]`, and a client made with
  `komainu client create --type confidential --auth-method attest_jwt_client_auth --client-id ...`. See
  [Wallet Attestation](getting-started.md#wallet-attestation-optional).
- Make DPoP nonces with `[dpop] nonce_secret` (environment variable `KOMAINU_DPOP__NONCE_SECRET`).
- Turn on Key Attestation, encryption and the Token Status List (sections 10 and 11).
- For mDL, put in the elements that the profile requires, and publish the CRL of the IACA.

[`conformance/vci/komainu.toml`](../conformance/vci/komainu.toml) is a complete configuration that passes the
OpenID Foundation's conformance tests; [docs/conformance/oid4vci.md](conformance/oid4vci.md) shows how to run them
and [docs/security/haip.md](security/haip.md) lists each requirement of the profile. The https, the Wallet
Attestation and the CRL cannot be tried with the local HTTP setup of this guide; the conformance tests cover them.

The two settings that you can try locally are the pushed authorization requests and the DPoP nonce. Add this to
`komainu.toml`, set the nonce secret in the environment of `komainu serve`, and restart:

```toml
[oauth]
require_pushed_authorization_requests = true
```

```sh
export KOMAINU_DPOP__NONCE_SECRET=$(komainu key generate-encryption-key)
```

The authorization server metadata now says so:

```sh
curl -s $ISSUER/.well-known/oauth-authorization-server | jq '{require_pushed_authorization_requests, pushed_authorization_request_endpoint}'
```

```json
{
  "require_pushed_authorization_requests": true,
  "pushed_authorization_request_endpoint": "http://localhost:8080/par"
}
```

A DPoP proof without a nonce is answered with `use_dpop_nonce` and a `DPoP-Nonce` header, and the wallet has to
send the proof again with that nonce:

```sh
DPOP=$(wallet_proofs dpop --key dpop.pem --method POST --url $ISSUER/token)
curl -si $ISSUER/token -H "DPoP: $DPOP" -d grant_type=authorization_code -d code=x \
  -d client_id=$WALLET_ID --data-urlencode redirect_uri=https://localhost:3000/callback -d code_verifier=x
```

```text
HTTP/1.1 400 Bad Request
content-type: application/json;charset=UTF-8
dpop-nonce: AAAAAGsYqU2-lA-1Vn5_Z1t6ozJd87Wo

{"error":"use_dpop_nonce","error_description":"The DPoP proof must contain the server-provided nonce."}
```

With pushed authorization requests required, the authorization request of section 7 no longer works as it is
(the wallet has to send it to `/par` first), and the server refuses it. With the DPoP nonce on, `/credential` also
wants a `nonce` in the DPoP proof. To go on with the other sections, remove the `[oauth]` setting from
`komainu.toml`, run `unset KOMAINU_DPOP__NONCE_SECRET` in the shell that starts `komainu serve`, and restart it.

## 13. Embedding as a library

`komainu-server` is a program built from the same crates that you can use in your own server:

- `komainu-vci` is the center of issuance and has no HTTP: the metadata, the Nonce, Credential, Deferred and
  Notification endpoints, the Credential Offer, key proofs and Key Attestations. See its [README](../crates/vci/README.md).
- `komainu-vc-http` is the `axum` `Router` of the Credential Issuer endpoints. See its
  [README](../crates/vc-http/README.md).
- `komainu-vc-postgres` is the PostgreSQL store of issuance records, offers and Status Lists. See its
  [README](../crates/vc-postgres/README.md).
- The facade `komainu` re-exports them with features: `vci` (Credential Issuer), `mdoc` (mdoc Credentials, which
  includes `vci`) and `status-list` (Token Status List, includes `vci`). See its [README](../crates/komainu/README.md).

Two examples show a library setup:

```sh
cargo run -p komainu --example pre_authorized_offer --features vci
cargo run -p komainu --example mdoc_issuance --features mdoc,test-util
```

`pre_authorized_offer` runs a Credential Issuer in memory on `127.0.0.1:3000` and prints a Credential Offer URI
with a Pre-Authorized Code, a `tx_code` (give it to the user over another channel) and a QR code of the URI. It
keeps running; stop it with Ctrl-C. This grant is available only in the library: `komainu-server` never issues
a Pre-Authorized Code, and a request that uses one is refused with `invalid_grant`. `mdoc_issuance` builds an mdoc
with a throwaway CA, prints what is in it and exits.
