#!/usr/bin/env bash
# Test PKI for the FAPI 2.0 conformance run. Source this file; it needs WORK (the .work directory).
# Everything is generated under $WORK/pki and reused when it exists. Keys never leave .work.
# shellcheck shell=bash

PKI="${WORK:?}/pki"
# Bump when the way the PKI is made changes: an older .work/pki is made again.
PKI_VERSION=1
LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMMON_LIB="$LIB_DIR/../../common/lib"

_ec_key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }

# A CA: _ca <dir> <subject> <crl_url>
_ca() {
  local dir="$1" subject="$2" crl_url="$3"
  mkdir -p "$dir"
  _ec_key "$dir/ca.key"
  openssl req -x509 -new -key "$dir/ca.key" -subj "$subject" -days 3650 -sha256 -out "$dir/ca.crt" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -addext "issuerAltName=email:certification@oidf.org" \
    -addext "crlDistributionPoints=URI:$crl_url"
}

pki_init() {
  if [ -f "$PKI/.done" ] && [ "$(cat "$PKI/.done")" = "$PKI_VERSION" ]; then return 0; fi
  rm -rf "$PKI"
  mkdir -p "$PKI/tls" "$PKI/suite"

  # TLS: a CA and the certificate of komainu.test (Caddy), trusted by the suite JVM.
  _ca "$PKI/tls" "/CN=komainu conformance TLS CA" http://example.com/komainu-conformance.crl
  _ec_key "$PKI/tls/komainu.test.key"
  openssl req -new -key "$PKI/tls/komainu.test.key" -subj "/CN=komainu.test" -out "$PKI/tls/komainu.test.csr"
  printf 'subjectAltName=DNS:komainu.test\nextendedKeyUsage=serverAuth\n' > "$PKI/tls/ext.cnf"
  openssl x509 -req -in "$PKI/tls/komainu.test.csr" -CA "$PKI/tls/ca.crt" -CAkey "$PKI/tls/ca.key" \
    -CAcreateserial -days 400 -sha256 -extfile "$PKI/tls/ext.cnf" -out "$PKI/tls/komainu.test.crt" 2>/dev/null

  # Keys of the two suite clients (private_key_jwt and DPoP). The .jwk holds the private key (for the suite);
  # the .public.jwks is a JWK Set without "d" (for komainu's --jwks-file).
  local n
  for n in 1 2; do
    _ec_key "$PKI/suite/client$n.key"
    python3 -I "$COMMON_LIB/jwk.py" "$PKI/suite/client$n.key" "komainu-fapi2-client-$n" > "$PKI/suite/client$n.jwk"
    printf '{"keys":[%s]}\n' "$(JWK_PUBLIC=1 python3 -I "$COMMON_LIB/jwk.py" "$PKI/suite/client$n.key" "komainu-fapi2-client-$n")" \
      > "$PKI/suite/client$n.public.jwks"
  done
  echo "$PKI_VERSION" > "$PKI/.done"
}
