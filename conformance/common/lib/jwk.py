#!/usr/bin/env python3
"""Print an EC P-256 private key (PEM) as a JWK, optionally with an x5c chain.

usage: [JWK_ALG=ECDH-ES JWK_USE=enc] [JWK_PUBLIC=1] jwk.py KEY.pem KID [CERT.pem ...]   (the leaf certificate first)
JWK_PUBLIC=1 leaves out the private part "d".
Standard library plus the openssl command only.
"""
import base64
import json
import os
import re
import subprocess
import sys


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def hex_block(text: str, label: str) -> bytes:
    m = re.search(rf"^{label}:\n((?:[ \t]+[0-9a-f:]+\n)+)", text, re.M)
    return bytes.fromhex(re.sub(r"[^0-9a-f]", "", m.group(1)))


def main() -> None:
    key, kid, *certs = sys.argv[1:]
    text = subprocess.check_output(["openssl", "pkey", "-in", key, "-noout", "-text"], text=True)
    priv = hex_block(text, "priv").lstrip(b"\0").rjust(32, b"\0")
    pub = hex_block(text, "pub")
    assert pub[0] == 4 and len(pub) == 65, "expected an uncompressed P-256 public key"
    jwk = {"kty": "EC", "crv": "P-256", "alg": os.environ.get("JWK_ALG", "ES256"), "use": os.environ.get("JWK_USE", "sig"), "kid": kid,
           "x": b64url(pub[1:33]), "y": b64url(pub[33:])}
    if os.environ.get("JWK_PUBLIC") != "1":
        jwk["d"] = b64url(priv)
    if certs:
        jwk["x5c"] = []
        for path in certs:
            der = subprocess.check_output(["openssl", "x509", "-in", path, "-outform", "DER"])
            jwk["x5c"].append(base64.b64encode(der).decode())
    json.dump(jwk, sys.stdout)


main()
