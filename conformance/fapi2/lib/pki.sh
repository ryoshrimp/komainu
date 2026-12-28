#!/usr/bin/env bash
# Test PKI for the FAPI 2.0 conformance run. Source this file; it needs WORK (the .work directory).
# Everything is generated under $WORK/pki and reused when it exists. Keys never leave .work.
# shellcheck shell=bash

PKI="${WORK:?}/pki"
# Bump when the way the PKI is made changes: an older .work/pki is made again.
PKI_VERSION=2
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

  # TLS: a CA and the certificate of komainu.test and mtls.komainu.test (Caddy), trusted by the suite JVM.
  _ca "$PKI/tls" "/CN=komainu conformance TLS CA" http://example.com/komainu-conformance.crl
  _ec_key "$PKI/tls/komainu.test.key"
  openssl req -new -key "$PKI/tls/komainu.test.key" -subj "/CN=komainu.test" -out "$PKI/tls/komainu.test.csr"
  printf 'subjectAltName=DNS:komainu.test,DNS:mtls.komainu.test\nextendedKeyUsage=serverAuth\n' > "$PKI/tls/ext.cnf"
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

  # Client certificates for mTLS (the suite presents them; mtls.cert/mtls.key of the suite configuration):
  #  tls{1,2}   issued by client-ca (tls_client_auth, and the certificate-bound tokens of private_key_jwt)
  #  self{1,2}  self-signed (self_signed_tls_client_auth); self{N}.public.jwks holds the certificate in x5c
  _ca "$PKI/client-ca" "/CN=komainu conformance client CA" http://example.com/komainu-conformance.crl
  printf 'keyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > "$PKI/client-ca/ext.cnf"
  for n in 1 2; do
    _ec_key "$PKI/suite/tls$n.key"
    openssl req -new -key "$PKI/suite/tls$n.key" -subj "/CN=komainu FAPI client $n" -out "$PKI/suite/tls$n.csr"
    { printf 'subjectAltName=DNS:client%s.komainu.test\n' "$n"; cat "$PKI/client-ca/ext.cnf"; } > "$PKI/suite/tls$n.cnf"
    openssl x509 -req -in "$PKI/suite/tls$n.csr" -CA "$PKI/client-ca/ca.crt" -CAkey "$PKI/client-ca/ca.key" \
      -CAcreateserial -days 400 -sha256 -extfile "$PKI/suite/tls$n.cnf" -out "$PKI/suite/tls$n.crt" 2>/dev/null
    _ec_key "$PKI/suite/self$n.key"
    openssl req -x509 -new -key "$PKI/suite/self$n.key" -subj "/CN=komainu FAPI self-signed client $n" -days 400 -sha256 \
      -addext "keyUsage=critical,digitalSignature" -out "$PKI/suite/self$n.crt"
    printf '{"keys":[%s]}\n' "$(JWK_PUBLIC=1 python3 -I "$COMMON_LIB/jwk.py" "$PKI/suite/self$n.key" "komainu-fapi2-self-$n" "$PKI/suite/self$n.crt")" \
      > "$PKI/suite/self$n.public.jwks"
  done
  echo "$PKI_VERSION" > "$PKI/.done"
}
