#!/usr/bin/env bash
# Test PKI for the conformance run. Source this file; it needs WORK (the .work directory).
# Everything is generated under $WORK/pki and reused when it exists. Keys never leave .work.
# shellcheck shell=bash

PKI="${WORK:?}/pki"
# Bump when the way the PKI is made changes: an older .work/pki is made again.
PKI_VERSION=3
# CRL distribution point of the issuer CA and its leaves. Keep in step with conformance/vci/Caddyfile.
ISSUER_CRL_URL=http://komainu.test/crl/iaca.crl
LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMMON_LIB="$LIB_DIR/../../common/lib"
# The issuer CA and its leaves start this long before the run: komainu does not date an issuance before the
# notBefore of the signing certificate, and a fresh notBefore would shrink the 24 hour window of the issuance time.
BACKDATE_SECONDS=172800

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

# The -startdate and -enddate of `openssl ca` (YYMMDDHHMMSSZ): now minus BACKDATE_SECONDS, and that plus <days> days.
# (python3 does the date arithmetic: the OpenSSL and `date` options for it are not on every platform.)
_backdated() {
  python3 -I -c 'import datetime as d, sys
s = d.datetime.now(d.timezone.utc) - d.timedelta(seconds=int(sys.argv[1]))
f = "%y%m%d%H%M%SZ"
print(s.strftime(f), (s + d.timedelta(days=int(sys.argv[2]))).strftime(f))' "$BACKDATE_SECONDS" "$1"
}

# The issuer CA (IACA-shaped), self-signed by `openssl ca` so that its notBefore can be set: _issuer_ca <dir> <subject> <crl_url>
# <dir> holds ca.cnf, index.txt, crlnumber and newcerts/ already (`openssl ca` needs them before it signs).
_issuer_ca() {
  local dir="$1" subject="$2" crl_url="$3" start end
  read -r start end < <(_backdated 3650)
  _ec_key "$dir/ca.key"
  printf '%s\n' \
    "basicConstraints=critical,CA:TRUE,pathlen:0" \
    "keyUsage=critical,keyCertSign,cRLSign" \
    "subjectKeyIdentifier=hash" \
    "authorityKeyIdentifier=keyid:always" \
    "issuerAltName=email:certification@oidf.org" \
    "crlDistributionPoints=URI:$crl_url" > "$dir/ca.ext"
  { openssl req -new -key "$dir/ca.key" -subj "$subject" -out "$dir/ca.csr" &&
    (cd "$dir" && openssl ca -config ca.cnf -batch -notext -selfsign -preserveDN -keyfile ca.key \
      -in ca.csr -startdate "$start" -enddate "$end" -extfile ca.ext -out ca.crt 2>/dev/null); } ||
    { rm -f "$dir/ca.csr" "$dir/ca.ext"; return 1; }
  rm -f "$dir/ca.csr" "$dir/ca.ext"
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
  if [ -f "$PKI/.done" ] && [ "$(cat "$PKI/.done")" = "$PKI_VERSION" ]; then return 0; fi
  rm -rf "$PKI"
  mkdir -p "$PKI/tls" "$PKI/issuer" "$PKI/wallet" "$PKI/suite"

  # TLS: a CA and the certificate of komainu.test (Caddy), trusted by the suite JVM.
  _ca "$PKI/tls" "/CN=komainu conformance TLS CA" http://example.com/komainu-conformance.crl
  _ec_key "$PKI/tls/komainu.test.key"
  openssl req -new -key "$PKI/tls/komainu.test.key" -subj "/CN=komainu.test" -out "$PKI/tls/komainu.test.csr"
  printf 'subjectAltName=DNS:komainu.test\nextendedKeyUsage=serverAuth\n' > "$PKI/tls/ext.cnf"
  openssl x509 -req -in "$PKI/tls/komainu.test.csr" -CA "$PKI/tls/ca.crt" -CAkey "$PKI/tls/ca.key" \
    -CAcreateserial -days 400 -sha256 -extfile "$PKI/tls/ext.cnf" -out "$PKI/tls/komainu.test.crt" 2>/dev/null

  # Credential issuance: one CA (IACA-shaped) signs the document signer, SD-JWT VC and Status List keys.
  # `openssl ca` signs the CA and the leaves (it can set notBefore), and keeps its database in this directory.
  : > "$PKI/issuer/index.txt"
  echo 1000 > "$PKI/issuer/crlnumber"
  mkdir -p "$PKI/issuer/newcerts"
  cat > "$PKI/issuer/ca.cnf" <<'CNF'
[ca]
default_ca = iaca

[iaca]
dir = .
database = $dir/index.txt
new_certs_dir = $dir/newcerts
crlnumber = $dir/crlnumber
certificate = $dir/ca.crt
private_key = $dir/ca.key
default_md = sha256
default_crl_days = 30
crl_extensions = crl_ext
rand_serial = yes
unique_subject = no
email_in_dn = no
policy = policy_any

[policy_any]
countryName = optional
organizationName = optional
commonName = optional

[crl_ext]
authorityKeyIdentifier = keyid:always
CNF
  _issuer_ca "$PKI/issuer" "/C=DE/O=komainu conformance/CN=komainu conformance IACA" "$ISSUER_CRL_URL"

  # Wallet Attestation issuer and Key Attestation issuer: one wallet CA (the trust anchor) and two leaves it signed.
  _ca "$PKI/wallet" "/C=DE/O=komainu conformance/CN=wallet trust anchor" http://example.com/komainu-conformance.crl
  _wallet_leaf attester "/C=DE/O=komainu conformance/CN=client attester"
  _wallet_leaf key-attestation "/C=DE/O=komainu conformance/CN=key attestation"
  python3 -I "$COMMON_LIB/jwk.py" "$PKI/wallet/attester.key" ct_client_attester_key "$PKI/wallet/attester.crt" > "$PKI/wallet/attester.jwk"
  python3 -I "$COMMON_LIB/jwk.py" "$PKI/wallet/key-attestation.key" ct_key_attestation_key "$PKI/wallet/key-attestation.crt" > "$PKI/wallet/key-attestation.jwk"

  # Wallet instance keys of the two suite clients (they sign the proofs and the DPoP proofs).
  _ec_key "$PKI/suite/client1.key"
  _ec_key "$PKI/suite/client2.key"
  python3 -I "$COMMON_LIB/jwk.py" "$PKI/suite/client1.key" komainu-conformance-client-1 > "$PKI/suite/client1.jwk"
  python3 -I "$COMMON_LIB/jwk.py" "$PKI/suite/client2.key" komainu-conformance-client-2 > "$PKI/suite/client2.jwk"
  # Credential Request encryption keys (a JWK Set; the Credential Response is encrypted to the wallet's key).
  _ec_key "$PKI/issuer/request-encryption.key"
  printf '{"keys":[%s]}\n' "$(JWK_ALG=ECDH-ES JWK_USE=enc python3 -I "$COMMON_LIB/jwk.py" "$PKI/issuer/request-encryption.key" komainu-conformance-request-encryption)" \
    > "$PKI/issuer/request-encryption.jwks"
  echo "$PKI_VERSION" > "$PKI/.done"
}

# Makes the DER CRL of the issuer CA (ISO/IEC 18013-5 Table B.10), valid for 30 days. Run it on every run.
pki_crl() {
  mkdir -p "$PKI/crl"
  # ca.cnf has `dir = .`, so openssl ca runs in the CA directory.
  (cd "$PKI/issuer" && openssl ca -config ca.cnf -gencrl -out "$PKI/crl/iaca.crl.pem") || return 1
  openssl crl -in "$PKI/crl/iaca.crl.pem" -outform DER -out "$PKI/crl/iaca.crl" || return 1
  rm -f "$PKI/crl/iaca.crl.pem"
}

# Signs a certificate signing request with the issuer CA.
# pki_sign_csr <csr.pem> <out.pem> <usage>   (usage: mdoc | sd-jwt-vc | status-list; the output holds the leaf, then the CA)
pki_sign_csr() {
  local csr="$1" out="$2" usage="$3" ext
  case "$usage" in
    mdoc | sd-jwt-vc | status-list) ;;
    *) echo "pki_sign_csr: unknown usage $usage" >&2; return 2 ;;
  esac
  ext="$(mktemp)"
  {
    echo "keyUsage=critical,digitalSignature"
    if [ "$usage" = mdoc ]; then echo "extendedKeyUsage=critical,1.0.18013.5.1.2"; fi
    echo "subjectKeyIdentifier=hash"
    echo "authorityKeyIdentifier=keyid"
    echo "subjectAltName=DNS:komainu.test"
    echo "issuerAltName=email:certification@oidf.org"
    echo "crlDistributionPoints=URI:$ISSUER_CRL_URL"
  } > "$ext"
  # ca.cnf has `dir = .`, so openssl ca runs in the CA directory: make the paths absolute first.
  csr="$(cd "$(dirname "$csr")" && pwd)/$(basename "$csr")"
  out="$(cd "$(dirname "$out")" && pwd)/$(basename "$out")"
  local start end
  read -r start end < <(_backdated 400)
  (cd "$PKI/issuer" && openssl ca -config ca.cnf -batch -notext -preserveDN -in "$csr" \
    -startdate "$start" -enddate "$end" -extfile "$ext" -out "$out.leaf" 2>/dev/null) || { rm -f "$ext" "$out.leaf"; return 1; }
  cat "$out.leaf" "$PKI/issuer/ca.crt" > "$out"
  rm -f "$ext" "$out.leaf"
}
