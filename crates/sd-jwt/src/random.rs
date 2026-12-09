use rand::TryRng;
use rand::rngs::SysRng;

use crate::{SdJwtError, b64};

pub(crate) fn fill(buf: &mut [u8]) -> Result<(), SdJwtError> {
    SysRng.try_fill_bytes(buf).map_err(|_| SdJwtError::Random)
}

/// A uniform integer in `0..n` (`n >= 1`), by rejection sampling.
pub(crate) fn below(n: u32) -> Result<u32, SdJwtError> {
    let n = u64::from(n);
    let zone = (1u64 << 32) / n * n;
    loop {
        let mut buf = [0u8; 4];
        fill(&mut buf)?;
        let x = u64::from(u32::from_be_bytes(buf));
        if x < zone {
            // x < zone <= 2^32, so x % n < n <= u32::MAX
            return Ok((x % n) as u32);
        }
    }
}

/// 128 bits of randomness as 22 base64url characters.
pub(crate) fn salt() -> Result<String, SdJwtError> {
    let mut buf = [0u8; 16];
    fill(&mut buf)?;
    Ok(b64(buf))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn salt_is_22_chars_and_unique() {
        let salts: HashSet<String> = (0..1000).map(|_| salt().unwrap()).collect();
        assert_eq!(salts.len(), 1000);
        assert!(salts.iter().all(|s| s.len() == 22));
    }

    #[test]
    fn below_stays_in_range() {
        for n in [1, 2, 3, 7, 256] {
            for _ in 0..200 {
                assert!(below(n).unwrap() < n);
            }
        }
        let seen: HashSet<u32> = (0..200).map(|_| below(3).unwrap()).collect();
        assert_eq!(seen.len(), 3);
    }
}
