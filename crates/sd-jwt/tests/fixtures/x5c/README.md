# x5c fixtures

Test-only certificates, copied from `crates/jose/tests/fixtures/x5c/`; see the README there for how
they were made. The private keys are `../es256.pem` (leaf of `es256.crt.pem`, issued by
`ca.crt.pem`) and `../es256b.pem` (`es256b.crt.pem`, self-signed). Never use them elsewhere.
