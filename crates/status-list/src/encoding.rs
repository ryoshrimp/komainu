use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use miniz_oxide::deflate::compress_to_vec_zlib;
use miniz_oxide::inflate::{TINFLStatus, decompress_to_vec_zlib_with_limit};

use crate::Status;

/// Bits per status (draft-21 section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bits {
    /// 1 bit: two statuses.
    One,
    /// 2 bits: four statuses.
    Two,
    /// 4 bits: sixteen statuses.
    Four,
    /// 8 bits: 256 statuses.
    Eight,
}

impl Bits {
    /// `Some` for 1, 2, 4 and 8, `None` for any other value.
    pub fn new(bits: u8) -> Option<Bits> {
        match bits {
            1 => Some(Bits::One),
            2 => Some(Bits::Two),
            4 => Some(Bits::Four),
            8 => Some(Bits::Eight),
            _ => None,
        }
    }

    /// The number of bits: 1, 2, 4 or 8.
    pub const fn get(self) -> u8 {
        match self {
            Bits::One => 1,
            Bits::Two => 2,
            Bits::Four => 4,
            Bits::Eight => 8,
        }
    }

    /// The largest status that fits: 1, 3, 15 or 255.
    pub const fn max_status(self) -> u8 {
        match self {
            Bits::One => 1,
            Bits::Two => 3,
            Bits::Four => 15,
            Bits::Eight => 255,
        }
    }
}

/// The largest list: 2^24 statuses (at most 16 MiB uncompressed, with 8 bits).
pub const MAX_LEN: u32 = 1 << 24;

/// A Status List: a fixed number of statuses packed with 1, 2, 4 or 8 bits each.
#[derive(Clone, PartialEq, Eq)]
pub struct StatusList {
    bits: Bits,
    len: u32,
    bytes: Vec<u8>,
}

impl fmt::Debug for StatusList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StatusList")
            .field("bits", &self.bits)
            .field("len", &self.len)
            .finish()
    }
}

impl StatusList {
    /// A list of `len` statuses, all [`Status::VALID`].
    ///
    /// `len` must be in `1..=MAX_LEN` and `len * bits` a multiple of 8,
    /// otherwise this returns [`EncodingError::InvalidLength`].
    pub fn new(bits: Bits, len: u32) -> Result<StatusList, EncodingError> {
        let total_bits = u64::from(len) * u64::from(bits.get());
        if len == 0 || len > MAX_LEN || total_bits % 8 != 0 {
            return Err(EncodingError::InvalidLength);
        }
        Ok(StatusList {
            bits,
            len,
            bytes: vec![0; (total_bits / 8) as usize],
        })
    }

    /// The bits per status.
    pub fn bits(&self) -> Bits {
        self.bits
    }

    /// The number of statuses.
    pub fn len(&self) -> u32 {
        self.len
    }

    /// Always `false`: a list has at least one status.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The status at `idx`, or `None` if `idx >= len()`.
    pub fn get(&self, idx: u32) -> Option<Status> {
        if idx >= self.len {
            return None;
        }
        let (byte, shift) = self.position(idx);
        Some(Status::new(
            (self.bytes[byte] >> shift) & self.bits.max_status(),
        ))
    }

    /// Sets the status at `idx`.
    ///
    /// Fails with [`EncodingError::IndexOutOfRange`] if `idx >= len()` and with
    /// [`EncodingError::StatusTooLarge`] if `status` does not fit in the bits of the list.
    pub fn set(&mut self, idx: u32, status: Status) -> Result<(), EncodingError> {
        if idx >= self.len {
            return Err(EncodingError::IndexOutOfRange);
        }
        let mask = self.bits.max_status();
        if status.value() > mask {
            return Err(EncodingError::StatusTooLarge);
        }
        let (byte, shift) = self.position(idx);
        self.bytes[byte] = (self.bytes[byte] & !(mask << shift)) | (status.value() << shift);
        Ok(())
    }

    /// The byte index and the shift of the least significant bit of the status at `idx`.
    fn position(&self, idx: u32) -> (usize, u32) {
        let bit = u64::from(idx) * u64::from(self.bits.get());
        ((bit / 8) as usize, (bit % 8) as u32)
    }

    /// The list as ZLIB (RFC 1950) at the highest compression level.
    pub fn compress(&self) -> Vec<u8> {
        compress_to_vec_zlib(&self.bytes, 10)
    }

    /// [`compress`](Self::compress) as base64url without padding: the `lst` of a JWT.
    pub fn to_lst(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.compress())
    }

    /// Reads a list from ZLIB data.
    ///
    /// Fails with [`EncodingError::Zlib`] for invalid or empty data and with
    /// [`EncodingError::InvalidLength`] if the list would have more than [`MAX_LEN`] statuses.
    pub fn from_compressed(bits: Bits, zlib: &[u8]) -> Result<StatusList, EncodingError> {
        let limit = MAX_LEN as usize * usize::from(bits.get()) / 8;
        let bytes = decompress_to_vec_zlib_with_limit(zlib, limit).map_err(|e| match e.status {
            TINFLStatus::HasMoreOutput => EncodingError::InvalidLength,
            _ => EncodingError::Zlib,
        })?;
        if bytes.is_empty() {
            return Err(EncodingError::Zlib);
        }
        let len = (bytes.len() * 8 / usize::from(bits.get())) as u32;
        Ok(StatusList { bits, len, bytes })
    }

    /// Reads a list from the `lst` of a JWT: base64url without padding, then ZLIB.
    pub fn from_lst(bits: Bits, lst: &str) -> Result<StatusList, EncodingError> {
        let zlib = URL_SAFE_NO_PAD
            .decode(lst)
            .map_err(|_| EncodingError::Base64)?;
        StatusList::from_compressed(bits, &zlib)
    }
}

/// An error from encoding or decoding a [`StatusList`].
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EncodingError {
    /// The number of statuses is 0, more than [`MAX_LEN`], or not a whole number of bytes.
    #[error("invalid status list length")]
    InvalidLength,
    /// The index is not in the list.
    #[error("status list index out of range")]
    IndexOutOfRange,
    /// The status is larger than the bits of the list can hold.
    #[error("status does not fit in the bits of the list")]
    StatusTooLarge,
    /// The `lst` is not base64url without padding.
    #[error("invalid base64url in lst")]
    Base64,
    /// The `lst` is not valid ZLIB data, or is empty once decompressed.
    #[error("invalid zlib data in lst")]
    Zlib,
}
