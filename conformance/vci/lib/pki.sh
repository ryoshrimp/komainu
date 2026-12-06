#!/usr/bin/env bash
# Test PKI for the conformance run. Source this file; it needs WORK (the .work directory).
# Everything is generated under $WORK/pki and reused when it exists. Keys never leave .work.
# shellcheck shell=bash

PKI="${WORK:?}/pki"
LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

_ec_key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }

# A CA: _ca <dir> <subject>
_ca() {
  local dir="$1" subject="$2"
  mkdir -p "$dir"
  _ec_key "$dir/ca.key"
  openssl req -x509 -new -key "$dir/ca.key" -subj "$subject" -days 3650 -sha256 -out "$dir/ca.crt" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -addext "issuerAltName=email:certification@oidf.org" \
    -addext "crlDistributionPoints=URI:http://example.com/komainu-conformance.crl"
}

# A signing key with a leaf certificate from the wallet CA: _wallet_leaf <name> <subject>
# (komainu rejects a self-signed leaf used as its own trust anchor: the anchor must be a CA)
_wallet_leaf() {
  local name="$1" subject="$2" dir="$PKI/wallet" ext
  ext="$(mktemp)"
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$ext"
  _ec_key "$dir/$name.key"
  openssl req -new -key "$dir/$name.key" -subj "$subject" -out "$dir/$name.csr" 2>/dev/null
  openssl x509 -req -in "$dir/$name.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial \
    -days 400 -sha256 -extfile "$ext" -out "$dir/$name.crt" 2>/dev/null
  rm -f "$ext" "$dir/$name.csr"
}

pki_init() {
  if [ -f "$PKI/.done" ]; then return 0; fi
  rm -rf "$PKI"
  mkdir -p "$PKI/tls" "$PKI/issuer" "$PKI/wallet" "$PKI/suite"

  # TLS: a CA and the certificate of komainu.test (Caddy), trusted by the suite JVM.
  _ca "$PKI/tls" "/CN=komainu conformance TLS CA"
  _ec_key "$PKI/tls/komainu.test.key"
  openssl req -new -key "$PKI/tls/komainu.test.key" -subj "/CN=komainu.test" -out "$PKI/tls/komainu.test.csr"
  printf 'subjectAltName=DNS:komainu.test\nextendedKeyUsage=serverAuth\n' > "$PKI/tls/ext.cnf"
  openssl x509 -req -in "$PKI/tls/komainu.test.csr" -CA "$PKI/tls/ca.crt" -CAkey "$PKI/tls/ca.key" \
    -CAcreateserial -days 400 -sha256 -extfile "$PKI/tls/ext.cnf" -out "$PKI/tls/komainu.test.crt" 2>/dev/null

  # Credential issuance: one CA (IACA-shaped) signs the document signer, SD-JWT VC and Status List keys.
  _ca "$PKI/issuer" "/C=DE/O=komainu conformance/CN=komainu conformance IACA"

  # Wallet Attestation issuer and Key Attestation issuer: one wallet CA (the trust anchor) and two leaves it signed.
  _ca "$PKI/wallet" "/C=DE/O=komainu conformance/CN=wallet trust anchor"
  _wallet_leaf attester "/C=DE/O=komainu conformance/CN=client attester"
  _wallet_leaf key-attestation "/C=DE/O=komainu conformance/CN=key attestation"
  python3 -I "$LIB_DIR/jwk.py" "$PKI/wallet/attester.key" ct_client_attester_key "$PKI/wallet/attester.crt" > "$PKI/wallet/attester.jwk"
  python3 -I "$LIB_DIR/jwk.py" "$PKI/wallet/key-attestation.key" ct_key_attestation_key "$PKI/wallet/key-attestation.crt" > "$PKI/wallet/key-attestation.jwk"

  # Wallet instance keys of the two suite clients (they sign the proofs and the DPoP proofs).
  _ec_key "$PKI/suite/client1.key"
  _ec_key "$PKI/suite/client2.key"
  python3 -I "$LIB_DIR/jwk.py" "$PKI/suite/client1.key" komainu-conformance-client-1 > "$PKI/suite/client1.jwk"
  python3 -I "$LIB_DIR/jwk.py" "$PKI/suite/client2.key" komainu-conformance-client-2 > "$PKI/suite/client2.jwk"
  # Credential Request encryption keys (a JWK Set; the Credential Response is encrypted to the wallet's key).
  _ec_key "$PKI/issuer/request-encryption.key"
  printf '{"keys":[%s]}\n' "$(JWK_ALG=ECDH-ES JWK_USE=enc python3 -I "$LIB_DIR/jwk.py" "$PKI/issuer/request-encryption.key" komainu-conformance-request-encryption)" \
    > "$PKI/issuer/request-encryption.jwks"
  touch "$PKI/.done"
}

# Signs a certificate signing request with the issuer CA.
# pki_sign_csr <csr.pem> <out.pem>   (the output holds the leaf, then the CA)
pki_sign_csr() {
  local csr="$1" out="$2" ext
  ext="$(mktemp)"
  cat > "$ext" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,1.0.18013.5.1.2
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
subjectAltName=DNS:komainu.test
issuerAltName=email:certification@oidf.org
crlDistributionPoints=URI:http://example.com/komainu-conformance.crl
EXT
  openssl x509 -req -in "$csr" -CA "$PKI/issuer/ca.crt" -CAkey "$PKI/issuer/ca.key" \
    -CAcreateserial -days 400 -sha256 -extfile "$ext" -out "$out.leaf" 2>/dev/null
  cat "$out.leaf" "$PKI/issuer/ca.crt" > "$out"
  rm -f "$ext" "$out.leaf"
}
