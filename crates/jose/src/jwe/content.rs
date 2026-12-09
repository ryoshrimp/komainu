//! AES-GCM content encryption (RFC 7518 §5.3).

use aes::cipher::consts::U12;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce};
use zeroize::Zeroizing;

use super::algorithm::ContentEncryptionAlgorithm;
use crate::error::JoseError;

pub(crate) const IV_LEN: usize = 12;
pub(crate) const TAG_LEN: usize = 16;

/// Encrypts `plaintext`; returns the ciphertext and the 16-byte tag.
pub(crate) fn encrypt(
    enc: ContentEncryptionAlgorithm,
    cek: &[u8],
    iv: &[u8; IV_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), JoseError> {
    let nonce = Nonce::<U12>::from(*iv);
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    let fail = |_| JoseError::Encoding("content encryption");
    let mut sealed = match enc {
        ContentEncryptionAlgorithm::A128Gcm => Aes128Gcm::new_from_slice(cek)
            .map_err(fail)?
            .encrypt(&nonce, payload),
        ContentEncryptionAlgorithm::A256Gcm => Aes256Gcm::new_from_slice(cek)
            .map_err(fail)?
            .encrypt(&nonce, payload),
    }
    .map_err(|_| JoseError::Encoding("content encryption"))?;
    let tag = sealed.split_off(sealed.len() - TAG_LEN);
    Ok((sealed, tag))
}

/// Decrypts and authenticates. Every failure is [`JoseError::DecryptionFailed`].
pub(crate) fn decrypt(
    enc: ContentEncryptionAlgorithm,
    cek: &[u8],
    iv: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>, JoseError> {
    let fail = |_| JoseError::DecryptionFailed;
    let iv: [u8; IV_LEN] = iv.try_into().map_err(|_| JoseError::DecryptionFailed)?;
    let nonce = Nonce::<U12>::from(iv);
    let mut sealed = Vec::with_capacity(ciphertext.len() + tag.len());
    sealed.extend_from_slice(ciphertext);
    sealed.extend_from_slice(tag);
    let payload = Payload { msg: &sealed, aad };
    let plaintext = match enc {
        ContentEncryptionAlgorithm::A128Gcm => Aes128Gcm::new_from_slice(cek)
            .map_err(fail)?
            .decrypt(&nonce, payload),
        ContentEncryptionAlgorithm::A256Gcm => Aes256Gcm::new_from_slice(cek)
            .map_err(fail)?
            .decrypt(&nonce, payload),
    }
    .map_err(|_| JoseError::DecryptionFailed)?;
    Ok(Zeroizing::new(plaintext))
}
