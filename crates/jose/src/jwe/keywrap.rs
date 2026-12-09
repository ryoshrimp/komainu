//! AES Key Wrap (RFC 3394).

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256, Block};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::error::JoseError;

const IV: [u8; 8] = [0xA6; 8];

enum Kek {
    A128(Aes128),
    A256(Aes256),
}

impl Kek {
    fn new(kek: &[u8]) -> Option<Self> {
        match kek.len() {
            16 => Aes128::new_from_slice(kek).ok().map(Self::A128),
            32 => Aes256::new_from_slice(kek).ok().map(Self::A256),
            _ => None,
        }
    }

    fn encrypt(&self, block: &mut [u8; 16]) {
        let mut b = Block::from(*block);
        match self {
            Self::A128(c) => c.encrypt_block(&mut b),
            Self::A256(c) => c.encrypt_block(&mut b),
        }
        *block = b.into();
        b.zeroize();
    }

    fn decrypt(&self, block: &mut [u8; 16]) {
        let mut b = Block::from(*block);
        match self {
            Self::A128(c) => c.decrypt_block(&mut b),
            Self::A256(c) => c.decrypt_block(&mut b),
        }
        *block = b.into();
        b.zeroize();
    }
}

/// Wraps `key` (a multiple of 8 bytes, at least 16) with `kek` (16 or 32 bytes).
pub(crate) fn wrap(kek: &[u8], key: &[u8]) -> Result<Vec<u8>, JoseError> {
    let cipher = Kek::new(kek).ok_or(JoseError::Encoding("key wrap"))?;
    if key.len() < 16 || !key.len().is_multiple_of(8) {
        return Err(JoseError::Encoding("key wrap"));
    }
    let n = key.len() / 8;
    let mut a = IV;
    let mut r: Vec<[u8; 8]> = key.as_chunks::<8>().0.to_vec();
    for j in 0..6 {
        for (i, ri) in r.iter_mut().enumerate() {
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&a);
            block[8..].copy_from_slice(ri);
            cipher.encrypt(&mut block);
            let t = ((n * j + i + 1) as u64).to_be_bytes();
            a.copy_from_slice(&block[..8]);
            for (x, y) in a.iter_mut().zip(t) {
                *x ^= y;
            }
            ri.copy_from_slice(&block[8..]);
            block.zeroize();
        }
    }
    let mut out = Vec::with_capacity(8 * (n + 1));
    out.extend_from_slice(&a);
    for ri in &mut r {
        out.extend_from_slice(ri);
        ri.zeroize();
    }
    Ok(out)
}

/// Unwraps `wrapped` with `kek`. Any failure, including a wrong integrity value, is
/// [`JoseError::DecryptionFailed`].
pub(crate) fn unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, JoseError> {
    let cipher = Kek::new(kek).ok_or(JoseError::DecryptionFailed)?;
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return Err(JoseError::DecryptionFailed);
    }
    let n = wrapped.len() / 8 - 1;
    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[..8]);
    let mut r: Vec<[u8; 8]> = wrapped[8..].as_chunks::<8>().0.to_vec();
    for j in (0..6).rev() {
        for (i, ri) in r.iter_mut().enumerate().rev() {
            let t = ((n * j + i + 1) as u64).to_be_bytes();
            let mut block = [0u8; 16];
            for (k, (x, y)) in a.iter().zip(t).enumerate() {
                block[k] = x ^ y;
            }
            block[8..].copy_from_slice(ri);
            cipher.decrypt(&mut block);
            a.copy_from_slice(&block[..8]);
            ri.copy_from_slice(&block[8..]);
            block.zeroize();
        }
    }
    let mut out = Zeroizing::new(Vec::with_capacity(8 * n));
    for ri in &mut r {
        out.extend_from_slice(ri);
        ri.zeroize();
    }
    if bool::from(a.ct_eq(&IV)) {
        Ok(out)
    } else {
        Err(JoseError::DecryptionFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn check(kek: &str, data: &str, wrapped: &str) {
        let (kek, data, wrapped) = (hex(kek), hex(data), hex(wrapped));
        assert_eq!(wrap(&kek, &data).unwrap(), wrapped);
        assert_eq!(&**unwrap(&kek, &wrapped).unwrap(), &data[..]);
        let mut bad = wrapped.clone();
        bad[0] ^= 1;
        assert_eq!(unwrap(&kek, &bad).unwrap_err(), JoseError::DecryptionFailed);
    }

    /// RFC 3394 §4.1: 128 bits of data with a 128-bit KEK.
    #[test]
    fn rfc_3394_4_1() {
        check(
            "000102030405060708090A0B0C0D0E0F",
            "00112233445566778899AABBCCDDEEFF",
            "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5",
        );
    }

    /// RFC 3394 §4.6: 256 bits of data with a 256-bit KEK.
    #[test]
    fn rfc_3394_4_6() {
        check(
            "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
            "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F",
            "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21",
        );
    }

    #[test]
    fn rejects_bad_lengths() {
        assert!(wrap(&[0; 24], &[0; 16]).is_err());
        assert!(wrap(&[0; 16], &[0; 15]).is_err());
        assert!(wrap(&[0; 16], &[0; 8]).is_err());
        assert!(unwrap(&[0; 16], &[0; 16]).is_err());
        assert!(unwrap(&[0; 16], &[0; 25]).is_err());
        assert!(unwrap(&[0; 20], &[0; 24]).is_err());
    }
}
