//! The Concat KDF of NIST SP 800-56A as profiled by RFC 7518 §4.6.2 (SHA-256, one round).

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The longest key this KDF produces: one SHA-256 output.
const MAX_KEY_LEN: usize = 32;

fn length_prefixed(hasher: &mut Sha256, data: &[u8]) {
    // Every input is a header member (at most `MAX_JWE_LEN` bytes), far below `u32::MAX`.
    hasher.update(u32::try_from(data.len()).unwrap_or(u32::MAX).to_be_bytes());
    hasher.update(data);
}

/// Derives `key_len` bytes (at most 32) from the shared secret `z`.
///
/// `algorithm_id` is the `enc` for `ECDH-ES` and the `alg` otherwise; `apu` and `apv` are the
/// decoded `apu` and `apv` headers (empty when absent).
pub(crate) fn concat_kdf(
    z: &[u8],
    algorithm_id: &str,
    apu: &[u8],
    apv: &[u8],
    key_len: usize,
) -> Zeroizing<Vec<u8>> {
    debug_assert!(key_len <= MAX_KEY_LEN);
    let key_len = key_len.min(MAX_KEY_LEN);
    let mut hasher = Sha256::new();
    hasher.update(1u32.to_be_bytes());
    hasher.update(z);
    length_prefixed(&mut hasher, algorithm_id.as_bytes());
    length_prefixed(&mut hasher, apu);
    length_prefixed(&mut hasher, apv);
    // SuppPubInfo: the key length in bits.
    hasher.update(((key_len * 8) as u32).to_be_bytes());
    let digest = Zeroizing::new(hasher.finalize().to_vec());
    Zeroizing::new(digest[..key_len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::b64;

    /// RFC 7518 Appendix C.
    #[test]
    fn rfc_7518_appendix_c() {
        let z = [
            158, 86, 217, 29, 129, 113, 53, 211, 114, 131, 66, 131, 191, 132, 38, 156, 251, 49,
            110, 163, 218, 128, 106, 72, 246, 218, 167, 121, 140, 254, 144, 196,
        ];
        let apu = b64::decode("QWxpY2U").unwrap();
        let apv = b64::decode("Qm9i").unwrap();
        let key = concat_kdf(&z, "A128GCM", &apu, &apv, 16);
        assert_eq!(b64::encode(&*key), "VqqN6vgjbSBcIijNcacQGg");
    }

    #[test]
    fn key_length_changes_the_key() {
        let a = concat_kdf(b"z", "A256GCM", b"", b"", 32);
        let b = concat_kdf(b"z", "A256GCM", b"", b"", 16);
        assert_eq!(a.len(), 32);
        assert_eq!(b.len(), 16);
        assert_ne!(a[..16], b[..]);
    }
}
