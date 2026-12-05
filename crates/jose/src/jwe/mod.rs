//! JWE Compact Serialization (RFC 7516) with AES-GCM content encryption.
//!
//! Key management is `ECDH-ES`, `ECDH-ES+A128KW` and `ECDH-ES+A256KW` on P-256 (RFC 7518
//! §4.6) and `RSA-OAEP-256`; content encryption is `A128GCM` and `A256GCM`. The header
//! members `zip` and `crit` are rejected. Keys are not stored or fetched here.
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

pub use algorithm::{ContentEncryptionAlgorithm, KeyManagementAlgorithm};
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
}

/// A decrypted JWE.
#[derive(Debug)]
pub struct Decrypted {
    /// The protected header.
    pub header: JweHeader,
    /// The plaintext, zeroized on drop.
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
/// `options`) and, for `ECDH-ES`, the ephemeral public key `epk`. The IV is random.
pub fn encrypt(
    plaintext: &[u8],
    key: &EncryptionKey,
    enc: ContentEncryptionAlgorithm,
    options: &EncryptOptions,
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
    let (ciphertext, tag) = content::encrypt(enc, &cek, &iv, header_b64.as_bytes(), plaintext)?;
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
    for name in ["zip", "crit"] {
        if map.contains_key(name) {
            return Err(JoseError::UnsupportedHeader(name));
        }
    }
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
/// parts, `UnsupportedHeader` for `zip` and `crit`, and `UnsupportedAlgorithm` for an `alg`
/// or `enc` that is not supported.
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
pub fn decrypt(
    jwe: &str,
    key: &DecryptionKey,
    allowed_enc: &[ContentEncryptionAlgorithm],
) -> Result<Decrypted, JoseError> {
    let parsed = parse(jwe)?;
    let JweHeader { alg, enc, .. } = parsed.header;
    if alg != key.algorithm() {
        return Err(JoseError::AlgorithmMismatch);
    }
    if !allowed_enc.contains(&enc) {
        return Err(JoseError::UnsupportedAlgorithm);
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
    Ok(Decrypted {
        header: parsed.header,
        plaintext,
    })
}

/// Decrypts with the first of `keys` that works.
///
/// With a `kid` header only the keys with that `kid` are tried; without one, the keys whose
/// algorithm is the `alg` of the header. No candidate is [`JoseError::KeyNotFound`]. When
/// every candidate fails, the error of the last one is returned.
pub fn decrypt_with_any(
    jwe: &str,
    keys: &[DecryptionKey],
    allowed_enc: &[ContentEncryptionAlgorithm],
) -> Result<Decrypted, JoseError> {
    let header = peek_header(jwe)?;
    let mut last = JoseError::KeyNotFound;
    for key in keys.iter().filter(|key| match &header.kid {
        Some(kid) => key.kid() == Some(kid),
        None => key.algorithm() == header.alg,
    }) {
        match decrypt(jwe, key, allowed_enc) {
            Ok(decrypted) => return Ok(decrypted),
            Err(error) => last = error,
        }
    }
    Err(last)
}
