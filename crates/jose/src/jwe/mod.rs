//! JWE Compact Serialization (RFC 7516) with AES-GCM content encryption.
//!
//! Key management is `ECDH-ES`, `ECDH-ES+A128KW` and `ECDH-ES+A256KW` on P-256 (RFC 7518
//! §4.6) and `RSA-OAEP-256`; content encryption is `A128GCM` and `A256GCM`. The header
//! member `crit` is rejected; `zip` (`DEF`) is written with [`EncryptOptions::zip`] and read
//! only when [`DecryptOptions::allowed_zip`] allows it. Keys are not stored or fetched here.
//!
//! ```
//! use komainu_jose::jwe::{self, ContentEncryptionAlgorithm, DecryptionKey, EncryptOptions};
//! use komainu_jose::jwe::KeyManagementAlgorithm;
//!
//! # fn main() -> Result<(), komainu_jose::JoseError> {
//! let key = DecryptionKey::generate_p256(KeyManagementAlgorithm::EcdhEs)?;
//! let enc = ContentEncryptionAlgorithm::A256Gcm;
//! let compact = jwe::encrypt(b"hello", &key.encryption_key(), enc, &EncryptOptions::default())?;
//! let decrypted = jwe::decrypt(&compact, &key, &[enc])?;
//! assert_eq!(&**decrypted.plaintext, b"hello");
//! # Ok(())
//! # }
//! ```

mod algorithm;
mod content;
mod kdf;
mod key;
mod keywrap;

use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use rand::TryRng;
use rand::rngs::SysRng;
use serde_json::{Map, Value};
use sha2::Sha256;
use zeroize::Zeroizing;

pub use algorithm::{CompressionAlgorithm, ContentEncryptionAlgorithm, KeyManagementAlgorithm};
pub use key::{DecryptionKey, EncryptionKey, EncryptionKeySet};

use crate::b64;
use crate::error::JoseError;
use crate::json::{self, Kind};
use crate::key::{SigningInner, VerifyingInner};
use crate::kid::Kid;

/// The longest input that [`decrypt`] and [`peek_header`] read (1 MiB).
pub const MAX_JWE_LEN: usize = 1024 * 1024;

/// Options for [`encrypt`].
#[derive(Debug, Clone, Default)]
pub struct EncryptOptions {
    /// The `typ` of the protected header.
    pub typ: Option<String>,
    /// The `cty` of the protected header; `Some("JWT")` for a nested JWT.
    pub cty: Option<String>,
    /// The `zip` of the protected header. The plaintext is compressed before encryption.
    pub zip: Option<CompressionAlgorithm>,
}

/// The protected header of a JWE, read before it is authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JweHeader {
    /// The `alg` header.
    pub alg: KeyManagementAlgorithm,
    /// The `enc` header.
    pub enc: ContentEncryptionAlgorithm,
    /// The `kid` header.
    pub kid: Option<Kid>,
    /// The `typ` header.
    pub typ: Option<String>,
    /// The `cty` header.
    pub cty: Option<String>,
    /// The `zip` header.
    pub zip: Option<CompressionAlgorithm>,
}

/// What [`decrypt_with_options`] and [`decrypt_with_any_options`] accept.
#[derive(Debug, Clone, Copy)]
pub struct DecryptOptions<'a> {
    allowed_enc: &'a [ContentEncryptionAlgorithm],
    allowed_zip: &'a [CompressionAlgorithm],
    max_plaintext_len: usize,
}

impl<'a> DecryptOptions<'a> {
    /// `allowed_enc`, no `zip`, and plaintexts of at most [`MAX_JWE_LEN`] bytes.
    pub fn new(allowed_enc: &'a [ContentEncryptionAlgorithm]) -> Self {
        Self {
            allowed_enc,
            allowed_zip: &[],
            max_plaintext_len: MAX_JWE_LEN,
        }
    }

    /// The `zip` values accepted. Empty (the default) refuses every `zip`.
    pub fn allowed_zip(self, values: &'a [CompressionAlgorithm]) -> Self {
        Self {
            allowed_zip: values,
            ..self
        }
    }

    /// The longest plaintext, after decompression, in bytes.
    pub fn max_plaintext_len(self, len: usize) -> Self {
        Self {
            max_plaintext_len: len,
            ..self
        }
    }
}

/// A decrypted JWE.
#[derive(Debug)]
pub struct Decrypted {
    /// The protected header.
    pub header: JweHeader,
    /// The plaintext (after decompression), zeroized on drop.
    pub plaintext: Zeroizing<Vec<u8>>,
}

fn random(buf: &mut [u8]) -> Result<(), JoseError> {
    SysRng
        .try_fill_bytes(buf)
        .map_err(|_| JoseError::KeyGeneration)
}

fn b64_member(bytes: &[u8]) -> Value {
    Value::from(b64::encode(bytes))
}

/// Encrypts `plaintext` to `key` and returns the JWE Compact Serialization.
///
/// The header holds `alg`, `enc`, `kid` (if the key has one), `typ` and `cty` (from
/// `options`), `zip` (if `options.zip` is set; the plaintext is then compressed with raw
/// DEFLATE before it is encrypted) and, for `ECDH-ES`, the ephemeral public key `epk`. The IV
/// is random.
///
/// Compressing before encryption can leak the plaintext through the length of the result when
/// an attacker controls part of it (RFC 8725 §3.6). The compression buffers may leave copies
/// of the plaintext in memory that are not zeroized.
pub fn encrypt(
    plaintext: &[u8],
    key: &EncryptionKey,
    enc: ContentEncryptionAlgorithm,
    options: &EncryptOptions,
) -> Result<String, JoseError> {
    match options.zip {
        Some(CompressionAlgorithm::Deflate) => {
            seal(&deflate(plaintext), key, enc, options, options.zip)
        }
        None => seal(plaintext, key, enc, options, None),
    }
}

/// Raw DEFLATE (RFC 1951).
fn deflate(plaintext: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(miniz_oxide::deflate::compress_to_vec(plaintext, 6))
}

/// Inflates raw DEFLATE data to at most `max_len` bytes. The bytes after the end of the
/// stream are ignored (they are authenticated by AES-GCM).
fn inflate(data: &[u8], max_len: usize) -> Result<Zeroizing<Vec<u8>>, JoseError> {
    match miniz_oxide::inflate::decompress_to_vec_with_limit(data, max_len) {
        Ok(out) => Ok(Zeroizing::new(out)),
        Err(error) => {
            let too_large = error.status == miniz_oxide::inflate::TINFLStatus::HasMoreOutput;
            drop(Zeroizing::new(error.output));
            Err(JoseError::Malformed(if too_large {
                "plaintext too large"
            } else {
                "zip"
            }))
        }
    }
}

/// Builds the JWE of `aead_plaintext`, which AES-GCM encrypts as it is. `zip_header` is the
/// `zip` written to the header; it does not compress anything.
fn seal(
    aead_plaintext: &[u8],
    key: &EncryptionKey,
    enc: ContentEncryptionAlgorithm,
    options: &EncryptOptions,
    zip_header: Option<CompressionAlgorithm>,
) -> Result<String, JoseError> {
    let alg = key.algorithm();
    let mut header = Map::new();
    header.insert("alg".to_owned(), Value::from(alg.as_str()));
    header.insert("enc".to_owned(), Value::from(enc.as_str()));
    if let Some(kid) = key.kid() {
        header.insert("kid".to_owned(), Value::from(kid.as_inner().to_owned()));
    }
    if let Some(typ) = &options.typ {
        header.insert("typ".to_owned(), Value::from(typ.as_str()));
    }
    if let Some(cty) = &options.cty {
        header.insert("cty".to_owned(), Value::from(cty.as_str()));
    }
    if let Some(zip) = zip_header {
        header.insert("zip".to_owned(), Value::from(zip.as_str()));
    }

    let random_cek = || -> Result<Zeroizing<Vec<u8>>, JoseError> {
        let mut cek = Zeroizing::new(vec![0u8; enc.key_len()]);
        random(&mut cek)?;
        Ok(cek)
    };
    let (cek, encrypted_key) = match (&key.key.inner, alg) {
        (VerifyingInner::Rsa(public), KeyManagementAlgorithm::RsaOaep256) => {
            let cek = random_cek()?;
            let wrapped = public
                .oaep_encrypt::<Sha256>(&cek)
                .map_err(|_| JoseError::Encoding("rsa-oaep"))?;
            (cek, wrapped)
        }
        (VerifyingInner::Ec(public), alg) if alg.is_ecdh() => {
            let recipient = p256::PublicKey::from(public);
            let ephemeral = p256::ecdh::EphemeralSecret::try_generate_from_rng(&mut SysRng)
                .map_err(|_| JoseError::KeyGeneration)?;
            let point = ephemeral.public_key().to_sec1_point(false);
            let bytes = point.as_bytes();
            let mut epk = Map::new();
            epk.insert("kty".to_owned(), Value::from("EC"));
            epk.insert("crv".to_owned(), Value::from("P-256"));
            epk.insert("x".to_owned(), b64_member(&bytes[1..33]));
            epk.insert("y".to_owned(), b64_member(&bytes[33..65]));
            header.insert("epk".to_owned(), Value::Object(epk));
            let shared = ephemeral.diffie_hellman(&recipient);
            let z = shared.raw_secret_bytes();
            match alg {
                KeyManagementAlgorithm::EcdhEs => (
                    kdf::concat_kdf(z, enc.as_str(), b"", b"", enc.key_len()),
                    Vec::new(),
                ),
                _ => {
                    let kek = kdf::concat_kdf(z, alg.as_str(), b"", b"", kek_len(alg));
                    let cek = random_cek()?;
                    let wrapped = keywrap::wrap(&kek, &cek)?;
                    (cek, wrapped)
                }
            }
        }
        _ => return Err(JoseError::InvalidKey("alg")),
    };

    let header_bytes =
        serde_json::to_vec(&Value::Object(header)).map_err(|_| JoseError::Encoding("header"))?;
    let header_b64 = b64::encode(header_bytes);
    let mut iv = [0u8; content::IV_LEN];
    random(&mut iv)?;
    let (ciphertext, tag) =
        content::encrypt(enc, &cek, &iv, header_b64.as_bytes(), aead_plaintext)?;
    Ok(format!(
        "{header_b64}.{}.{}.{}.{}",
        b64::encode(encrypted_key),
        b64::encode(iv),
        b64::encode(ciphertext),
        b64::encode(tag),
    ))
}

/// The length of the key encryption key in bytes of an `ECDH-ES+A*KW` algorithm.
fn kek_len(alg: KeyManagementAlgorithm) -> usize {
    match alg {
        KeyManagementAlgorithm::EcdhEsA256Kw => 32,
        _ => 16,
    }
}

/// A JWE split into its decoded parts. Nothing is authenticated.
struct Parsed<'a> {
    header_b64: &'a str,
    header: JweHeader,
    apu: Vec<u8>,
    apv: Vec<u8>,
    epk: Option<Value>,
    encrypted_key: Vec<u8>,
    iv: Vec<u8>,
    ciphertext: Vec<u8>,
    tag: Vec<u8>,
}

fn header_str(
    map: &Map<String, Value>,
    name: &str,
    reason: &'static str,
) -> Result<Option<String>, JoseError> {
    match map.get(name) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(JoseError::Malformed(reason)),
    }
}

fn header_b64_bytes(
    map: &Map<String, Value>,
    name: &str,
    reason: &'static str,
) -> Result<Vec<u8>, JoseError> {
    match header_str(map, name, reason)? {
        None => Ok(Vec::new()),
        Some(s) => b64::decode(&s).ok_or(JoseError::Malformed(reason)),
    }
}

fn parse(jwe: &str) -> Result<Parsed<'_>, JoseError> {
    if jwe.len() > MAX_JWE_LEN {
        return Err(JoseError::Malformed("too large"));
    }
    let parts: Vec<&str> = jwe.split('.').collect();
    let [header_b64, key_b64, iv_b64, ct_b64, tag_b64] = parts[..] else {
        return Err(JoseError::Malformed("segments"));
    };
    let decode = |s: &str| b64::decode(s).ok_or(JoseError::Malformed("base64url"));
    let header_bytes = decode(header_b64)?;
    let encrypted_key = decode(key_b64)?;
    let iv = decode(iv_b64)?;
    let ciphertext = decode(ct_b64)?;
    let tag = decode(tag_b64)?;

    let map = json::parse_object(&header_bytes, Kind::Header)?;
    if map.contains_key("crit") {
        return Err(JoseError::UnsupportedHeader("crit"));
    }
    let zip = match map.get("zip") {
        None => None,
        Some(Value::String(s)) => Some(
            s.parse::<CompressionAlgorithm>()
                .map_err(|_| JoseError::UnsupportedHeader("zip"))?,
        ),
        Some(_) => return Err(JoseError::UnsupportedHeader("zip")),
    };
    let Some(Value::String(alg)) = map.get("alg") else {
        return Err(JoseError::Malformed("header.alg"));
    };
    let Some(Value::String(enc)) = map.get("enc") else {
        return Err(JoseError::Malformed("header.enc"));
    };
    let alg: KeyManagementAlgorithm = alg.parse()?;
    let enc: ContentEncryptionAlgorithm = enc.parse()?;
    let kid = header_str(&map, "kid", "header.kid")?
        .map(|kid| Kid::try_new(kid).map_err(|_| JoseError::Malformed("header.kid")))
        .transpose()?;
    let header = JweHeader {
        alg,
        enc,
        kid,
        typ: header_str(&map, "typ", "header.typ")?,
        cty: header_str(&map, "cty", "header.cty")?,
        zip,
    };

    if encrypted_key.is_empty() != (alg == KeyManagementAlgorithm::EcdhEs) {
        return Err(JoseError::Malformed("encrypted key"));
    }
    if iv.len() != content::IV_LEN {
        return Err(JoseError::Malformed("iv"));
    }
    if tag.len() != content::TAG_LEN {
        return Err(JoseError::Malformed("tag"));
    }
    Ok(Parsed {
        header_b64,
        header,
        apu: header_b64_bytes(&map, "apu", "header.apu")?,
        apv: header_b64_bytes(&map, "apv", "header.apv")?,
        epk: map.get("epk").cloned(),
        encrypted_key,
        iv,
        ciphertext,
        tag,
    })
}

/// Reads the protected header **without decrypting**, to choose a key.
///
/// Fails with `Malformed` for the length, the segments, base64url, JSON or the sizes of the
/// parts, `UnsupportedHeader` for `crit` and for a `zip` that is not `DEF`, and
/// `UnsupportedAlgorithm` for an `alg` or `enc` that is not supported.
pub fn peek_header(jwe: &str) -> Result<JweHeader, JoseError> {
    parse(jwe).map(|parsed| parsed.header)
}

/// Reads the `epk` header: only `kty`, `crv`, `x` and `y`, and a point on P-256.
fn parse_epk(epk: Option<&Value>) -> Result<p256::PublicKey, JoseError> {
    let invalid = JoseError::InvalidKey("epk");
    let Some(Value::Object(map)) = epk else {
        return Err(invalid);
    };
    let text = |name: &str| map.get(name).and_then(Value::as_str);
    if map.len() != 4 || text("kty") != Some("EC") || text("crv") != Some("P-256") {
        return Err(invalid);
    }
    let coordinate = |name: &str| {
        text(name)
            .and_then(b64::decode)
            .filter(|bytes| bytes.len() == 32)
    };
    let (Some(x), Some(y)) = (coordinate("x"), coordinate("y")) else {
        return Err(invalid);
    };
    let mut sec1 = Vec::with_capacity(65);
    sec1.push(0x04);
    sec1.extend_from_slice(&x);
    sec1.extend_from_slice(&y);
    p256::PublicKey::from_sec1_bytes(&sec1).map_err(|_| invalid)
}

/// Decrypts a JWE Compact Serialization with `key`.
///
/// The `alg` of the header must be the algorithm of `key` ([`JoseError::AlgorithmMismatch`])
/// and its `enc` must be in `allowed_enc` ([`JoseError::UnsupportedAlgorithm`]). A bad tag, a
/// failed key unwrap and a failed RSA decryption are all [`JoseError::DecryptionFailed`].
/// A JWE with a `zip` header is [`JoseError::UnsupportedHeader`]; use [`decrypt_with_options`]
/// to read one.
pub fn decrypt(
    jwe: &str,
    key: &DecryptionKey,
    allowed_enc: &[ContentEncryptionAlgorithm],
) -> Result<Decrypted, JoseError> {
    decrypt_with_options(jwe, key, &DecryptOptions::new(allowed_enc))
}

/// Decrypts a JWE Compact Serialization with `key`, as [`decrypt`] but with `options`.
///
/// The checks run in this order: the form of the JWE and the header (`Malformed`, `crit` and
/// a `zip` that is not `DEF` are `UnsupportedHeader`); the `alg` against the key
/// ([`JoseError::AlgorithmMismatch`]); the `enc` against `allowed_enc`
/// ([`JoseError::UnsupportedAlgorithm`]); a `zip` that `allowed_zip` does not list
/// (`UnsupportedHeader("zip")`); the key and the tag ([`JoseError::DecryptionFailed`]).
/// Only then is the plaintext decompressed: data that is not DEFLATE is `Malformed("zip")`,
/// and a plaintext of more than `max_plaintext_len` bytes (after decompression) is
/// `Malformed("plaintext too large")`; the decompression stops at the limit.
///
/// The decompressed plaintext and the partial output of a failed decompression are zeroized,
/// but the buffers that the decompressor grows internally may leave copies that are not.
pub fn decrypt_with_options(
    jwe: &str,
    key: &DecryptionKey,
    options: &DecryptOptions<'_>,
) -> Result<Decrypted, JoseError> {
    let parsed = parse(jwe)?;
    let JweHeader { alg, enc, zip, .. } = parsed.header;
    if alg != key.algorithm() {
        return Err(JoseError::AlgorithmMismatch);
    }
    if !options.allowed_enc.contains(&enc) {
        return Err(JoseError::UnsupportedAlgorithm);
    }
    if let Some(zip) = zip
        && !options.allowed_zip.contains(&zip)
    {
        return Err(JoseError::UnsupportedHeader("zip"));
    }

    let cek: Zeroizing<Vec<u8>> = match (&key.signing.inner, alg) {
        (SigningInner::Rsa(private), KeyManagementAlgorithm::RsaOaep256) => Zeroizing::new(
            private
                .oaep_decrypt::<Sha256>(&parsed.encrypted_key)
                .map_err(|_| JoseError::DecryptionFailed)?,
        ),
        (SigningInner::Ec(private), alg) if alg.is_ecdh() => {
            let epk = parse_epk(parsed.epk.as_ref())?;
            let shared = p256::ecdh::diffie_hellman(private.as_nonzero_scalar(), epk.as_affine());
            let z = shared.raw_secret_bytes();
            match alg {
                KeyManagementAlgorithm::EcdhEs => {
                    kdf::concat_kdf(z, enc.as_str(), &parsed.apu, &parsed.apv, enc.key_len())
                }
                _ => {
                    let kek =
                        kdf::concat_kdf(z, alg.as_str(), &parsed.apu, &parsed.apv, kek_len(alg));
                    keywrap::unwrap(&kek, &parsed.encrypted_key)?
                }
            }
        }
        _ => return Err(JoseError::AlgorithmMismatch),
    };
    if cek.len() != enc.key_len() {
        return Err(JoseError::DecryptionFailed);
    }
    let plaintext = content::decrypt(
        enc,
        &cek,
        &parsed.iv,
        parsed.header_b64.as_bytes(),
        &parsed.ciphertext,
        &parsed.tag,
    )?;
    let plaintext = match zip {
        Some(CompressionAlgorithm::Deflate) => inflate(&plaintext, options.max_plaintext_len)?,
        None if plaintext.len() > options.max_plaintext_len => {
            return Err(JoseError::Malformed("plaintext too large"));
        }
        None => plaintext,
    };
    Ok(Decrypted {
        header: parsed.header,
        plaintext,
    })
}

/// Decrypts with the first of `keys` that works.
///
/// With a `kid` header only the keys with that `kid` are tried; without one, the keys whose
/// algorithm is the `alg` of the header. No candidate is [`JoseError::KeyNotFound`]. The next
/// key is tried only after [`JoseError::DecryptionFailed`] and [`JoseError::AlgorithmMismatch`];
/// every other error is returned at once. When every candidate fails, the error of the last
/// one is returned. A JWE with a `zip` header is [`JoseError::UnsupportedHeader`]; use
/// [`decrypt_with_any_options`] to read one.
pub fn decrypt_with_any(
    jwe: &str,
    keys: &[DecryptionKey],
    allowed_enc: &[ContentEncryptionAlgorithm],
) -> Result<Decrypted, JoseError> {
    decrypt_with_any_options(jwe, keys, &DecryptOptions::new(allowed_enc))
}

/// Decrypts with the first of `keys` that works, as [`decrypt_with_any`] but with `options`.
///
/// The next key is tried only after [`JoseError::DecryptionFailed`] and
/// [`JoseError::AlgorithmMismatch`]; every other error is returned at once.
pub fn decrypt_with_any_options(
    jwe: &str,
    keys: &[DecryptionKey],
    options: &DecryptOptions<'_>,
) -> Result<Decrypted, JoseError> {
    let header = peek_header(jwe)?;
    let mut last = JoseError::KeyNotFound;
    for key in keys.iter().filter(|key| match &header.kid {
        Some(kid) => key.kid() == Some(kid),
        None => key.algorithm() == header.alg,
    }) {
        match decrypt_with_options(jwe, key, options) {
            Ok(decrypted) => return Ok(decrypted),
            Err(error @ (JoseError::DecryptionFailed | JoseError::AlgorithmMismatch)) => {
                last = error;
            }
            Err(error) => return Err(error),
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL_ENC: [ContentEncryptionAlgorithm; 2] = ContentEncryptionAlgorithm::ALL;
    const ZIP: [CompressionAlgorithm; 1] = [CompressionAlgorithm::Deflate];

    fn key() -> DecryptionKey {
        DecryptionKey::generate_p256(KeyManagementAlgorithm::EcdhEs).unwrap()
    }

    /// A JWE whose header says `zip=DEF` while `aead_plaintext` goes in as it is.
    fn sealed(key: &DecryptionKey, aead_plaintext: &[u8]) -> String {
        seal(
            aead_plaintext,
            &key.encryption_key(),
            ContentEncryptionAlgorithm::A128Gcm,
            &EncryptOptions::default(),
            Some(CompressionAlgorithm::Deflate),
        )
        .unwrap()
    }

    #[test]
    fn deflate_is_raw_deflate() {
        let plaintext = b"abcabcabcabc".repeat(100);
        let compressed = deflate(&plaintext);
        assert!(compressed.len() < plaintext.len());
        assert_eq!(
            miniz_oxide::inflate::decompress_to_vec(&compressed).unwrap(),
            plaintext
        );
    }

    #[test]
    fn broken_deflate_is_malformed_zip() {
        assert!(miniz_oxide::inflate::decompress_to_vec(b"the plaintext").is_err());
        let key = key();
        let compact = sealed(&key, b"the plaintext");
        let options = DecryptOptions::new(&ALL_ENC).allowed_zip(&ZIP);
        assert_eq!(
            decrypt_with_options(&compact, &key, &options).unwrap_err(),
            JoseError::Malformed("zip")
        );
    }

    #[test]
    fn bytes_after_the_deflate_stream_are_dropped() {
        let key = key();
        let mut data = deflate(b"abc").to_vec();
        data.extend_from_slice(b"xyz");
        let compact = sealed(&key, &data);
        let options = DecryptOptions::new(&ALL_ENC).allowed_zip(&ZIP);
        let decrypted = decrypt_with_options(&compact, &key, &options).unwrap();
        assert_eq!(&**decrypted.plaintext, b"abc");
    }
}
