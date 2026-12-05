//! COSE_Key (RFC 9052 §7, RFC 9053 §7.1).

use komainu_jose::VerifyingKey;

use crate::algorithm::Algorithm;
use crate::cbor::Value;
use crate::error::CoseError;

const KTY: i64 = 1;
const KID: i64 = 2;
const ALG: i64 = 3;
const CRV: i64 = -1;
const X: i64 = -2;
const Y: i64 = -3;
const KEY_OPS: i64 = 4;
const D: i64 = -4;
const KEY_OP_VERIFY: i128 = 2;
const KTY_EC2: i64 = 2;
const CRV_P256: i64 = 1;

/// An EC2 P-256 public key as a COSE_Key (RFC 9052 §7, RFC 9053 §7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoseKey {
    key: VerifyingKey,
    kid: Option<Vec<u8>>,
}

impl CoseKey {
    /// From a P-256 key. Its kid, if any, becomes the COSE `kid` (UTF-8 bytes).
    /// Fails with `UnsupportedKey` for an RSA key.
    pub fn from_verifying_key(key: &VerifyingKey) -> Result<Self, CoseError> {
        let (x, y) = key
            .p256_coordinates()
            .ok_or(CoseError::UnsupportedKey("P-256 only"))?;
        Ok(Self {
            key: VerifyingKey::from_p256_coordinates(&x, &y)?,
            kid: key.kid().map(|kid| kid.as_inner().as_bytes().to_vec()),
        })
    }

    /// Reads a COSE_Key map.
    ///
    /// `kty` must be 2 (EC2) and `crv` 1 (P-256); `x` must be 32 bytes and `y` 32 bytes or a
    /// boolean (the compressed form, its sign bit); the point must be on the curve. A private
    /// key (`d`) is rejected, `alg` if present must be -7, `kid` if present must be a byte
    /// string, and `key_ops` if present must be an array that includes 2 (`verify`), as RFC 9053
    /// §2.1 requires for verifying. `Base IV` and other labels are ignored.
    pub fn from_value(value: &Value) -> Result<Self, CoseError> {
        if value.as_map().is_none() {
            return Err(CoseError::InvalidKey("not a map"));
        }
        let get = |label: i64| value.get(&Value::from(label));
        let is_int = |v: &Value, expected: i128| v.as_integer().map(|n| n.get()) == Some(expected);

        match get(KTY) {
            None => return Err(CoseError::InvalidKey("kty")),
            Some(v) if !is_int(v, i128::from(KTY_EC2)) => {
                return Err(CoseError::UnsupportedKey("kty"));
            }
            Some(_) => {}
        }
        match get(CRV) {
            None => return Err(CoseError::InvalidKey("crv")),
            Some(v) if !is_int(v, i128::from(CRV_P256)) => {
                return Err(CoseError::UnsupportedKey("crv"));
            }
            Some(_) => {}
        }
        if get(D).is_some() {
            return Err(CoseError::InvalidKey("private key"));
        }
        if let Some(v) = get(ALG)
            && !is_int(v, i128::from(Algorithm::Es256.value()))
        {
            return Err(CoseError::UnsupportedAlgorithm);
        }
        let x = get(X)
            .and_then(Value::as_bytes)
            .filter(|b| b.len() == 32)
            .ok_or(CoseError::InvalidKey("x"))?;
        let key = match get(Y) {
            Some(Value::Bytes(y)) if y.len() == 32 => VerifyingKey::from_p256_coordinates(x, y),
            Some(Value::Bool(odd)) => {
                let mut sec1 = Vec::with_capacity(33);
                sec1.push(if *odd { 0x03 } else { 0x02 });
                sec1.extend_from_slice(x);
                VerifyingKey::from_p256_sec1(&sec1)
            }
            _ => return Err(CoseError::InvalidKey("y")),
        }
        .map_err(|_| CoseError::InvalidKey("point"))?;
        let kid = match get(KID) {
            None => None,
            Some(Value::Bytes(kid)) => Some(kid.clone()),
            Some(_) => return Err(CoseError::InvalidKey("kid")),
        };
        if let Some(ops) = get(KEY_OPS)
            && !ops
                .as_array()
                .is_some_and(|ops| ops.iter().any(|op| is_int(op, KEY_OP_VERIFY)))
        {
            return Err(CoseError::InvalidKey("key_ops"));
        }
        Ok(Self { key, kid })
    }

    /// Decodes and reads a COSE_Key.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CoseError> {
        Self::from_value(&Value::from_slice(bytes)?)
    }

    /// The key, without a kid.
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.key
    }

    /// The COSE `kid`.
    pub fn kid(&self) -> Option<&[u8]> {
        self.kid.as_deref()
    }

    /// `{1: 2, -1: 1, -2: x, -3: y}`, plus `2: kid` if there is one. The entries are in
    /// deterministic order (`1`, `2`, `-1`, `-2`, `-3`).
    pub fn to_value(&self) -> Value {
        let (x, y) = self
            .key
            .p256_coordinates()
            .expect("a CoseKey always holds a P-256 key");
        let mut entries = vec![(Value::from(KTY), Value::from(KTY_EC2))];
        if let Some(kid) = &self.kid {
            entries.push((Value::from(KID), Value::Bytes(kid.clone())));
        }
        entries.push((Value::from(CRV), Value::from(CRV_P256)));
        entries.push((Value::from(X), Value::Bytes(x.to_vec())));
        entries.push((Value::from(Y), Value::Bytes(y.to_vec())));
        Value::Map(entries)
    }

    /// `to_value()`, encoded.
    pub fn to_vec(&self) -> Vec<u8> {
        self.to_value()
            .to_vec()
            .expect("the labels of a COSE_Key are distinct")
    }
}
