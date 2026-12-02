# x5c fixtures

Certificates for the `x5c` tests. Test-only; never use them anywhere else. The private keys are
the ones one directory up (`es256.pem`, `es256b.pem`, `rsa2048.pem`, `es384.pem`). The CA key
was thrown away after signing. Validity is 100 years; the crate does not check it. Generated
with OpenSSL 3 (3.5.5 at the time of writing), from this directory:

```sh
# CA (P-256, self-signed) and a leaf for ../es256.pem signed by it
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.pem
openssl req -x509 -new -key ca.pem -subj "/CN=komainu test CA" -days 36500 \
  -addext "basicConstraints=critical,CA:true" -out ca.crt.pem
openssl req -new -key ../es256.pem -subj "/CN=komainu test leaf" -out leaf.csr
openssl x509 -req -in leaf.csr -CA ca.crt.pem -CAkey ca.pem -CAcreateserial -days 36500 \
  -out es256.crt.pem
rm leaf.csr ca.srl ca.pem

# Self-signed: another ES256 key, RSA 2048, and P-384 (rejected key type)
openssl req -x509 -new -key ../es256b.pem -subj "/CN=komainu test other" -days 36500 -out es256b.crt.pem
openssl req -x509 -new -key ../rsa2048.pem -subj "/CN=komainu test rsa" -days 36500 -out rsa2048.crt.pem
openssl req -x509 -new -key ../es384.pem -subj "/CN=komainu test p384" -days 36500 -out es384.crt.pem
```
