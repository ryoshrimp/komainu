//! JWE: round trips, tampering, header rules, key rules and key selection.

use std::sync::OnceLock;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use komainu_jose::jwe::{
    self, CompressionAlgorithm, ContentEncryptionAlgorithm as Enc, DecryptionKey, EncryptOptions,
    EncryptionKey, EncryptionKeySet, KeyManagementAlgorithm as Alg, MAX_JWE_LEN,
};
use komainu_jose::{JoseError, Kid, RsaKeySize, SigningKey};
use serde_json::{Value, json};

fn kid(s: &str) -> Kid {
    Kid::try_new(s.to_owned()).unwrap()
}

fn rsa_key() -> &'static DecryptionKey {
    static KEY: OnceLock<DecryptionKey> = OnceLock::new();
    KEY.get_or_init(|| {
        let der = SigningKey::generate_rsa(RsaKeySize::Bits2048)
            .unwrap()
            .to_pkcs8_der()
            .unwrap();
        DecryptionKey::from_pkcs8_der(&der, Alg::RsaOaep256).unwrap()
    })
}

fn key_for(alg: Alg) -> DecryptionKey {
    match alg {
        Alg::RsaOaep256 => rsa_key().clone(),
        alg => DecryptionKey::generate_p256(alg).unwrap(),
    }
}

fn options() -> EncryptOptions {
    EncryptOptions {
        typ: Some("example+jwt".to_owned()),
        cty: Some("JWT".to_owned()),
        zip: None,
    }
}

fn seal(key: &DecryptionKey, enc: Enc) -> String {
    jwe::encrypt(b"the plaintext", &key.encryption_key(), enc, &options()).unwrap()
}

fn parts(jwe: &str) -> Vec<String> {
    jwe.split('.').map(str::to_owned).collect()
}

/// Replaces the header of `jwe` with the result of `edit` and keeps the other parts.
fn edit_header(jwe: &str, edit: impl FnOnce(&mut serde_json::Map<String, Value>)) -> String {
    let mut p = parts(jwe);
    let mut header: Value = serde_json::from_slice(&B64.decode(&p[0]).unwrap()).unwrap();
    edit(header.as_object_mut().unwrap());
    p[0] = B64.encode(serde_json::to_vec(&header).unwrap());
    p.join(".")
}

#[test]
fn round_trip_for_every_alg_and_enc() {
    for alg in Alg::ALL {
        for enc in Enc::ALL {
            let key = key_for(alg).with_kid(kid("k1"));
            let compact = seal(&key, enc);
            assert_eq!(compact.split('.').count(), 5);
            let decrypted = jwe::decrypt(&compact, &key, &Enc::ALL).unwrap();
            assert_eq!(&**decrypted.plaintext, b"the plaintext", "{alg} {enc}");
            let header = decrypted.header;
            assert_eq!(header.alg, alg);
            assert_eq!(header.enc, enc);
            assert_eq!(header.kid, Some(kid("k1")));
            assert_eq!(header.typ.as_deref(), Some("example+jwt"));
            assert_eq!(header.cty.as_deref(), Some("JWT"));
            assert_eq!(jwe::peek_header(&compact).unwrap(), header);
        }
    }
}

#[test]
fn empty_plaintext_and_no_options() {
    for alg in Alg::ALL {
        let key = key_for(alg);
        let compact = jwe::encrypt(
            b"",
            &key.encryption_key(),
            Enc::A128Gcm,
            &EncryptOptions::default(),
        )
        .unwrap();
        let decrypted = jwe::decrypt(&compact, &key, &[Enc::A128Gcm]).unwrap();
        assert!(decrypted.plaintext.is_empty());
        assert_eq!(decrypted.header.kid, None);
        assert_eq!(decrypted.header.typ, None);
        assert_eq!(decrypted.header.cty, None);
    }
}

#[test]
fn header_and_encrypted_key_shape() {
    let key = key_for(Alg::EcdhEs);
    let p = parts(&seal(&key, Enc::A256Gcm));
    assert_eq!(p[1], "", "ECDH-ES has an empty encrypted key");
    let header: Value = serde_json::from_slice(&B64.decode(&p[0]).unwrap()).unwrap();
    let epk = header["epk"].as_object().unwrap();
    let mut names: Vec<_> = epk.keys().cloned().collect();
    names.sort();
    assert_eq!(names, ["crv", "kty", "x", "y"]);
    assert!(header.get("apu").is_none() && header.get("apv").is_none());
    assert_eq!(B64.decode(&p[2]).unwrap().len(), 12);
    assert_eq!(B64.decode(&p[4]).unwrap().len(), 16);

    let p = parts(&seal(&key_for(Alg::EcdhEsA128Kw), Enc::A128Gcm));
    assert_eq!(B64.decode(&p[1]).unwrap().len(), 24);
    let p = parts(&seal(&key_for(Alg::EcdhEsA256Kw), Enc::A256Gcm));
    assert_eq!(B64.decode(&p[1]).unwrap().len(), 40);
    let p = parts(&seal(&key_for(Alg::RsaOaep256), Enc::A128Gcm));
    assert_eq!(B64.decode(&p[1]).unwrap().len(), 256);
    let header: Value = serde_json::from_slice(&B64.decode(&p[0]).unwrap()).unwrap();
    assert!(header.get("epk").is_none());
}

#[test]
fn changing_any_byte_fails_without_panicking() {
    for alg in Alg::ALL {
        let key = key_for(alg);
        let compact = seal(&key, Enc::A128Gcm);
        let original = parts(&compact);
        for index in 0..5 {
            let bytes = B64.decode(&original[index]).unwrap();
            for position in 0..bytes.len() {
                let mut changed = bytes.clone();
                changed[position] ^= 0x01;
                let mut p = original.clone();
                p[index] = B64.encode(&changed);
                let result = jwe::decrypt(&p.join("."), &key, &Enc::ALL);
                if index == 0 {
                    // Either the header check rejects it, or it passes and the AAD no longer matches
                    // (`DecryptionFailed`).
                    assert!(
                        matches!(
                            result,
                            Err(JoseError::DecryptionFailed
                                | JoseError::Malformed(_)
                                | JoseError::InvalidKey(_)
                                | JoseError::UnsupportedAlgorithm)
                        ),
                        "{alg} header byte {position}: {result:?}"
                    );
                } else {
                    assert_eq!(
                        result.unwrap_err(),
                        JoseError::DecryptionFailed,
                        "{alg} part {index} byte {position}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_changed_header_is_not_authenticated() {
    for alg in Alg::ALL {
        let key = key_for(alg);
        let compact = seal(&key, Enc::A128Gcm);
        let changed = edit_header(&compact, |h| {
            h.insert("typ".to_owned(), json!("other"));
        });
        assert_eq!(
            jwe::decrypt(&changed, &key, &Enc::ALL).unwrap_err(),
            JoseError::DecryptionFailed,
            "{alg}"
        );
    }
}

#[test]
fn a_wrong_key_fails() {
    for alg in [Alg::EcdhEs, Alg::EcdhEsA128Kw, Alg::EcdhEsA256Kw] {
        let compact = seal(&key_for(alg), Enc::A256Gcm);
        assert_eq!(
            jwe::decrypt(&compact, &key_for(alg), &Enc::ALL).unwrap_err(),
            JoseError::DecryptionFailed
        );
    }
    let other = DecryptionKey::from_pkcs8_der(
        &SigningKey::generate_rsa(RsaKeySize::Bits2048)
            .unwrap()
            .to_pkcs8_der()
            .unwrap(),
        Alg::RsaOaep256,
    )
    .unwrap();
    assert_eq!(
        jwe::decrypt(&seal(rsa_key(), Enc::A256Gcm), &other, &Enc::ALL).unwrap_err(),
        JoseError::DecryptionFailed
    );
}

#[test]
fn crit_is_rejected_and_zip_is_read_by_peek_header() {
    let key = key_for(Alg::EcdhEs);
    let compact = seal(&key, Enc::A128Gcm);
    assert_eq!(jwe::peek_header(&compact).unwrap().zip, None);
    let crit = edit_header(&compact, |h| {
        h.insert("crit".to_owned(), json!(["exp"]));
    });
    let expected = JoseError::UnsupportedHeader("crit");
    assert_eq!(jwe::peek_header(&crit).unwrap_err(), expected);
    assert_eq!(jwe::decrypt(&crit, &key, &Enc::ALL).unwrap_err(), expected);

    let zip = edit_header(&compact, |h| {
        h.insert("zip".to_owned(), json!("DEF"));
    });
    assert_eq!(
        jwe::peek_header(&zip).unwrap().zip,
        Some(CompressionAlgorithm::Deflate)
    );
    for value in [json!("GZ"), json!("def"), json!(1)] {
        let bad = edit_header(&compact, |h| {
            h.insert("zip".to_owned(), value.clone());
        });
        assert_eq!(
            jwe::peek_header(&bad).unwrap_err(),
            JoseError::UnsupportedHeader("zip"),
            "{value}"
        );
    }
}

const ZIP: [CompressionAlgorithm; 1] = [CompressionAlgorithm::Deflate];

fn zip_options() -> EncryptOptions {
    EncryptOptions {
        zip: Some(CompressionAlgorithm::Deflate),
        ..EncryptOptions::default()
    }
}

fn zip_seal(key: &DecryptionKey, enc: Enc, plaintext: &[u8]) -> String {
    jwe::encrypt(plaintext, &key.encryption_key(), enc, &zip_options()).unwrap()
}

fn header_of(jwe: &str) -> Value {
    serde_json::from_slice(&B64.decode(jwe.split('.').next().unwrap()).unwrap()).unwrap()
}

#[test]
fn zip_round_trip_for_every_alg_and_enc() {
    let options_for = |enc: &'static [Enc]| jwe::DecryptOptions::new(enc).allowed_zip(&ZIP);
    for alg in Alg::ALL {
        for enc in Enc::ALL {
            let key = key_for(alg);
            for plaintext in [&b"the plaintext"[..], b""] {
                let compact = zip_seal(&key, enc, plaintext);
                assert_eq!(header_of(&compact)["zip"], "DEF");
                let decrypted =
                    jwe::decrypt_with_options(&compact, &key, &options_for(&Enc::ALL)).unwrap();
                assert_eq!(&**decrypted.plaintext, plaintext, "{alg} {enc}");
                assert_eq!(decrypted.header.zip, Some(CompressionAlgorithm::Deflate));
            }
        }
    }
    let key = key_for(Alg::EcdhEs);
    let plaintext = vec![b'a'; 10240];
    let compact = zip_seal(&key, Enc::A128Gcm, &plaintext);
    let ciphertext = B64.decode(compact.split('.').nth(3).unwrap()).unwrap();
    assert!(ciphertext.len() < 10240);
}

#[test]
fn zip_is_refused_unless_allowed() {
    let key = key_for(Alg::EcdhEs).with_kid(kid("k1"));
    let compact = zip_seal(&key, Enc::A128Gcm, b"the plaintext");
    let expected = JoseError::UnsupportedHeader("zip");
    assert_eq!(
        jwe::decrypt(&compact, &key, &Enc::ALL).unwrap_err(),
        expected
    );
    let other = key_for(Alg::EcdhEs);
    let keys = [other, key.clone()];
    assert_eq!(
        jwe::decrypt_with_any(&compact, &keys, &Enc::ALL).unwrap_err(),
        expected
    );
    let options = jwe::DecryptOptions::new(&Enc::ALL);
    assert_eq!(
        jwe::decrypt_with_options(&compact, &key, &options).unwrap_err(),
        expected
    );
    assert_eq!(
        jwe::decrypt_with_any_options(&compact, &keys, &options).unwrap_err(),
        expected
    );
    let allowed = options.allowed_zip(&ZIP);
    assert!(jwe::decrypt_with_any_options(&compact, &keys, &allowed).is_ok());
}

#[test]
fn max_plaintext_len_limits_the_plaintext() {
    let key = key_for(Alg::EcdhEs);
    let too_large = JoseError::Malformed("plaintext too large");
    for zip in [false, true] {
        let seal_len = |len: usize| {
            let plaintext = vec![b'x'; len];
            if zip {
                zip_seal(&key, Enc::A128Gcm, &plaintext)
            } else {
                jwe::encrypt(
                    &plaintext,
                    &key.encryption_key(),
                    Enc::A128Gcm,
                    &EncryptOptions::default(),
                )
                .unwrap()
            }
        };
        let options = jwe::DecryptOptions::new(&Enc::ALL)
            .allowed_zip(&ZIP)
            .max_plaintext_len(100);
        let ok = jwe::decrypt_with_options(&seal_len(100), &key, &options).unwrap();
        assert_eq!(ok.plaintext.len(), 100);
        assert_eq!(
            jwe::decrypt_with_options(&seal_len(101), &key, &options).unwrap_err(),
            too_large,
            "zip={zip}"
        );
    }

    let bomb = zip_seal(&key, Enc::A128Gcm, &vec![0u8; 2 * 1024 * 1024]);
    assert!(bomb.len() < 64 * 1024);
    let options = jwe::DecryptOptions::new(&Enc::ALL)
        .allowed_zip(&ZIP)
        .max_plaintext_len(65536);
    assert_eq!(
        jwe::decrypt_with_options(&bomb, &key, &options).unwrap_err(),
        too_large
    );

    let default = jwe::DecryptOptions::new(&Enc::ALL).allowed_zip(&ZIP);
    let at_limit = zip_seal(&key, Enc::A128Gcm, &vec![b'y'; MAX_JWE_LEN]);
    assert_eq!(
        jwe::decrypt_with_options(&at_limit, &key, &default)
            .unwrap()
            .plaintext
            .len(),
        MAX_JWE_LEN
    );
    let over = zip_seal(&key, Enc::A128Gcm, &vec![b'y'; MAX_JWE_LEN + 1]);
    assert_eq!(
        jwe::decrypt_with_options(&over, &key, &default).unwrap_err(),
        too_large
    );
}

#[test]
fn unsupported_algorithms_are_rejected() {
    let key = key_for(Alg::EcdhEs);
    let compact = seal(&key, Enc::A128Gcm);
    let rsa1_5 = edit_header(&compact, |h| {
        h.insert("alg".to_owned(), json!("RSA1_5"));
    });
    let cbc = edit_header(&compact, |h| {
        h.insert("enc".to_owned(), json!("A128CBC-HS256"));
    });
    for text in [rsa1_5, cbc] {
        assert_eq!(
            jwe::peek_header(&text).unwrap_err(),
            JoseError::UnsupportedAlgorithm
        );
        assert_eq!(
            jwe::decrypt(&text, &key, &Enc::ALL).unwrap_err(),
            JoseError::UnsupportedAlgorithm
        );
    }
    assert_eq!(
        jwe::decrypt(&compact, &key, &[Enc::A256Gcm]).unwrap_err(),
        JoseError::UnsupportedAlgorithm
    );
    assert_eq!(
        jwe::decrypt(&compact, &key, &[]).unwrap_err(),
        JoseError::UnsupportedAlgorithm
    );
}

#[test]
fn the_key_algorithm_must_match_the_header() {
    let compact = seal(&key_for(Alg::EcdhEsA128Kw), Enc::A128Gcm);
    assert_eq!(
        jwe::decrypt(&compact, &key_for(Alg::EcdhEs), &Enc::ALL).unwrap_err(),
        JoseError::AlgorithmMismatch
    );
    assert_eq!(
        jwe::decrypt(&compact, rsa_key(), &Enc::ALL).unwrap_err(),
        JoseError::AlgorithmMismatch
    );
}

#[test]
fn an_epk_off_the_curve_is_invalid() {
    let key = key_for(Alg::EcdhEs);
    let compact = seal(&key, Enc::A128Gcm);
    let moved = edit_header(&compact, |h| {
        let epk = h["epk"].as_object_mut().unwrap();
        let mut y = B64.decode(epk["y"].as_str().unwrap()).unwrap();
        y[31] = y[31].wrapping_add(1);
        epk["y"] = json!(B64.encode(y));
    });
    assert_eq!(
        jwe::decrypt(&moved, &key, &Enc::ALL).unwrap_err(),
        JoseError::InvalidKey("epk")
    );
    for edit in [
        |epk: &mut serde_json::Map<String, Value>| {
            epk.insert("d".to_owned(), json!("AA"));
        },
        |epk: &mut serde_json::Map<String, Value>| {
            epk.insert("crv".to_owned(), json!("P-384"));
        },
        |epk: &mut serde_json::Map<String, Value>| {
            epk.insert("kty".to_owned(), json!("OKP"));
        },
        |epk: &mut serde_json::Map<String, Value>| {
            epk.insert("x".to_owned(), json!("AA"));
        },
        |epk: &mut serde_json::Map<String, Value>| {
            epk.remove("y");
        },
    ] {
        let bad = edit_header(&compact, |h| edit(h["epk"].as_object_mut().unwrap()));
        assert_eq!(
            jwe::decrypt(&bad, &key, &Enc::ALL).unwrap_err(),
            JoseError::InvalidKey("epk")
        );
    }
    let missing = edit_header(&compact, |h| {
        h.remove("epk");
    });
    assert_eq!(
        jwe::decrypt(&missing, &key, &Enc::ALL).unwrap_err(),
        JoseError::InvalidKey("epk")
    );
}

#[test]
fn malformed_input() {
    let key = key_for(Alg::EcdhEs);
    let compact = seal(&key, Enc::A128Gcm);
    let big = "a".repeat(MAX_JWE_LEN + 1);
    assert_eq!(
        jwe::decrypt(&big, &key, &Enc::ALL).unwrap_err(),
        JoseError::Malformed("too large")
    );
    assert_eq!(
        jwe::peek_header(&big).unwrap_err(),
        JoseError::Malformed("too large")
    );
    let p = parts(&compact);
    let cases = [
        String::new(),
        "a.b.c.d".to_owned(),
        format!("{compact}.AA"),
        // padding in a part
        format!("{}.{}.{}.{}=.{}", p[0], p[1], p[2], p[3], p[4]),
        // ECDH-ES with an encrypted key
        format!("{}.AAAA.{}.{}.{}", p[0], p[2], p[3], p[4]),
        // IV and tag of the wrong size
        format!("{}.{}.AAAA.{}.{}", p[0], p[1], p[3], p[4]),
        format!("{}.{}.{}.{}.AAAA", p[0], p[1], p[2], p[3]),
        // a header that is not an object, has a duplicate member or has the wrong types
        format!("{}.{}.{}.{}.{}", B64.encode("[]"), p[1], p[2], p[3], p[4]),
        format!(
            "{}.{}.{}.{}.{}",
            B64.encode(r#"{"alg":"ECDH-ES","alg":"ECDH-ES","enc":"A128GCM"}"#),
            p[1],
            p[2],
            p[3],
            p[4]
        ),
        format!(
            "{}.{}.{}.{}.{}",
            B64.encode(r#"{"alg":1,"enc":"A128GCM"}"#),
            p[1],
            p[2],
            p[3],
            p[4]
        ),
    ];
    for case in cases {
        assert!(
            matches!(
                jwe::decrypt(&case, &key, &Enc::ALL),
                Err(JoseError::Malformed(_))
            ),
            "{case}"
        );
    }
    // an encrypted key is required with the other algorithms
    let wrapped = seal(&key_for(Alg::EcdhEsA128Kw), Enc::A128Gcm);
    let mut p = parts(&wrapped);
    p[1] = String::new();
    assert!(matches!(
        jwe::peek_header(&p.join(".")),
        Err(JoseError::Malformed(_))
    ));
}

#[test]
fn apu_and_apv_are_used_by_the_kdf() {
    // A JWE made by hand with the RFC 7518 Appendix C party info.
    use p256::ecdh::EphemeralSecret;
    use p256::elliptic_curve::Generate;
    use p256::elliptic_curve::sec1::ToSec1Point;
    use sha2::{Digest, Sha256};

    let key = key_for(Alg::EcdhEs);
    let jwk = key.public_jwk();
    let coordinate = |name: &str| B64.decode(jwk[name].as_str().unwrap()).unwrap();
    let mut sec1 = vec![4u8];
    sec1.extend(coordinate("x"));
    sec1.extend(coordinate("y"));
    let recipient = p256::PublicKey::from_sec1_bytes(&sec1).unwrap();
    let ephemeral = EphemeralSecret::try_generate_from_rng(&mut rand::rngs::SysRng).unwrap();
    let point = ephemeral.public_key().to_sec1_point(false);
    let z = ephemeral.diffie_hellman(&recipient);

    let (apu, apv) = (b"Alice".as_slice(), b"Bob".as_slice());
    let mut hasher = Sha256::new();
    hasher.update(1u32.to_be_bytes());
    hasher.update(z.raw_secret_bytes());
    for item in [b"A128GCM".as_slice(), apu, apv] {
        hasher.update((item.len() as u32).to_be_bytes());
        hasher.update(item);
    }
    hasher.update(128u32.to_be_bytes());
    let cek = hasher.finalize();

    let header = json!({
        "alg": "ECDH-ES", "enc": "A128GCM", "apu": B64.encode(apu), "apv": B64.encode(apv),
        "epk": {"kty": "EC", "crv": "P-256",
                "x": B64.encode(&point.as_bytes()[1..33]), "y": B64.encode(&point.as_bytes()[33..65])},
    });
    let header_b64 = B64.encode(serde_json::to_vec(&header).unwrap());
    let iv = [7u8; 12];
    let mut sealed = Aes128Gcm::new_from_slice(&cek[..16])
        .unwrap()
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: b"hand made",
                aad: header_b64.as_bytes(),
            },
        )
        .unwrap();
    let tag = sealed.split_off(sealed.len() - 16);
    let compact = format!(
        "{header_b64}..{}.{}.{}",
        B64.encode(iv),
        B64.encode(&sealed),
        B64.encode(&tag)
    );
    let decrypted = jwe::decrypt(&compact, &key, &[Enc::A128Gcm]).unwrap();
    assert_eq!(&**decrypted.plaintext, b"hand made");

    let without_apu = edit_header(&compact, |h| {
        h.remove("apu");
    });
    assert_eq!(
        jwe::decrypt(&without_apu, &key, &[Enc::A128Gcm]).unwrap_err(),
        JoseError::DecryptionFailed
    );
}

const EC_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
const EC_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";

fn ec_jwk(extra: Value) -> String {
    let mut jwk = json!({"kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y});
    jwk.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    jwk.to_string()
}

#[test]
fn from_jwk_rules() {
    let ok = EncryptionKey::from_jwk(&ec_jwk(json!({"alg": "ECDH-ES", "kid": "a"})), None).unwrap();
    assert_eq!(ok.algorithm(), Alg::EcdhEs);
    assert_eq!(ok.kid(), Some(&kid("a")));
    let by_argument =
        EncryptionKey::from_jwk(&ec_jwk(json!({"use": "enc"})), Some(Alg::EcdhEsA128Kw)).unwrap();
    assert_eq!(by_argument.algorithm(), Alg::EcdhEsA128Kw);
    assert!(EncryptionKey::from_jwk(&ec_jwk(json!({"alg": "ECDH-ES"})), Some(Alg::EcdhEs)).is_ok());

    let invalid = |json: String, alg| EncryptionKey::from_jwk(&json, alg).unwrap_err();
    assert_eq!(
        invalid(ec_jwk(json!({})), None),
        JoseError::InvalidKey("alg")
    );
    assert_eq!(
        invalid(ec_jwk(json!({"alg": "ECDH-ES"})), Some(Alg::EcdhEsA128Kw)),
        JoseError::AlgorithmMismatch
    );
    assert_eq!(
        invalid(ec_jwk(json!({"use": "sig"})), Some(Alg::EcdhEs)),
        JoseError::InvalidKey("use")
    );
    assert_eq!(
        invalid(ec_jwk(json!({"d": "AA"})), Some(Alg::EcdhEs)),
        JoseError::InvalidKey("private key parameters")
    );
    assert_eq!(
        invalid(ec_jwk(json!({"crv": "P-384"})), Some(Alg::EcdhEs)),
        JoseError::InvalidKey("unsupported key type")
    );
    assert_eq!(
        invalid(ec_jwk(json!({})), Some(Alg::RsaOaep256)),
        JoseError::InvalidKey("alg")
    );
    let rsa = |n: &[u8]| json!({"kty": "RSA", "n": B64.encode(n), "e": "AQAB"}).to_string();
    assert_eq!(
        invalid(rsa(&[0xC1; 128]), Some(Alg::RsaOaep256)),
        JoseError::InvalidKey("rsa modulus size")
    );
    assert_eq!(
        invalid(rsa(&[0xC1; 256]), Some(Alg::EcdhEs)),
        JoseError::InvalidKey("alg")
    );
    assert_eq!(
        invalid(ec_jwk(json!({"alg": "RS256"})), None),
        JoseError::UnsupportedAlgorithm
    );
}

#[test]
fn public_jwk_round_trips() {
    for alg in Alg::ALL {
        let key = key_for(alg).with_thumbprint_kid();
        let jwk = key.public_jwk();
        assert_eq!(jwk["use"], "enc");
        assert_eq!(jwk["alg"], alg.as_str());
        assert!(jwk.get("d").is_none() && jwk.get("p").is_none());
        assert_eq!(
            jwk["kid"].as_str().unwrap(),
            key.kid().unwrap().to_string(),
            "the kid is the thumbprint"
        );
        let read = EncryptionKey::from_jwk(&jwk.to_string(), None).unwrap();
        assert_eq!(read, key.encryption_key());
        let compact = jwe::encrypt(b"x", &read, Enc::A128Gcm, &EncryptOptions::default()).unwrap();
        assert_eq!(jwe::peek_header(&compact).unwrap().kid.as_ref(), key.kid());
        assert!(jwe::decrypt(&compact, &key, &Enc::ALL).is_ok());
    }
}

#[test]
fn select_follows_the_rules() {
    let sig = ec_jwk(json!({"use": "sig", "kid": "sig"}));
    let enc = ec_jwk(json!({"use": "enc", "kid": "enc"}));
    let set = EncryptionKeySet::from_json(&format!(r#"{{"keys":[{sig},{enc}]}}"#)).unwrap();
    assert!(!set.is_empty());
    assert_eq!(set.select(Alg::EcdhEs).unwrap().kid(), Some(&kid("enc")));
    assert!(set.select(Alg::RsaOaep256).is_none());

    // no `use`, no `alg`: the first key whose kty fits
    let first = ec_jwk(json!({"kid": "first"}));
    let second = ec_jwk(json!({"kid": "second"}));
    let set = EncryptionKeySet::from_json(&format!(r#"{{"keys":[{first},{second}]}}"#)).unwrap();
    assert_eq!(
        set.select(Alg::EcdhEsA256Kw).unwrap().kid(),
        Some(&kid("first"))
    );

    // an `alg` that names another algorithm is skipped
    let other = ec_jwk(json!({"alg": "ECDH-ES+A128KW", "kid": "kw"}));
    let set = EncryptionKeySet::from_json(&format!(r#"{{"keys":[{other},{first}]}}"#)).unwrap();
    assert_eq!(set.select(Alg::EcdhEs).unwrap().kid(), Some(&kid("first")));
    assert_eq!(
        set.select(Alg::EcdhEsA128Kw).unwrap().kid(),
        Some(&kid("kw"))
    );

    // key_ops
    let signing_only = ec_jwk(json!({"key_ops": ["sign"], "kid": "ops"}));
    let deriving = ec_jwk(json!({"key_ops": ["deriveKey"], "kid": "derive"}));
    let set =
        EncryptionKeySet::from_json(&format!(r#"{{"keys":[{signing_only},{deriving}]}}"#)).unwrap();
    assert_eq!(set.select(Alg::EcdhEs).unwrap().kid(), Some(&kid("derive")));

    // an RSA key only for RSA-OAEP-256
    let rsa = rsa_key().public_jwk().to_string();
    let set = EncryptionKeySet::from_json(&format!(r#"{{"keys":[{rsa}]}}"#)).unwrap();
    assert!(set.select(Alg::EcdhEs).is_none());
    assert!(set.select(Alg::RsaOaep256).is_some());
}

#[test]
fn key_sets_skip_bad_members_but_not_bad_documents() {
    let good = ec_jwk(json!({"alg": "ECDH-ES"}));
    let set = EncryptionKeySet::from_json(&format!(
        r#"{{"keys":[{{"kty":"oct","k":"AA"}},"text",{{"kty":"OKP"}},{good}]}}"#
    ))
    .unwrap();
    assert!(set.select(Alg::EcdhEs).is_some());
    assert!(
        EncryptionKeySet::from_json(r#"{"keys":[]}"#)
            .unwrap()
            .is_empty()
    );
    assert!(EncryptionKeySet::default().is_empty());
    for bad in ["", "[]", r#"{"keys":{}}"#, "{}", r#"{"keys":[],"keys":[]}"#] {
        assert!(
            matches!(
                EncryptionKeySet::from_json(bad),
                Err(JoseError::Malformed(_))
            ),
            "{bad}"
        );
    }
}

#[test]
fn decrypt_with_any_selects_by_kid_and_alg() {
    let a = key_for(Alg::EcdhEs).with_kid(kid("a"));
    let b = key_for(Alg::EcdhEs).with_kid(kid("b"));
    let c = key_for(Alg::EcdhEsA128Kw);
    let keys = [a.clone(), b.clone(), c.clone()];

    let with_kid = seal(&b, Enc::A128Gcm);
    let decrypted = jwe::decrypt_with_any(&with_kid, &keys, &Enc::ALL).unwrap();
    assert_eq!(&**decrypted.plaintext, b"the plaintext");

    let unknown = seal(&key_for(Alg::EcdhEs).with_kid(kid("zzz")), Enc::A128Gcm);
    assert_eq!(
        jwe::decrypt_with_any(&unknown, &keys, &Enc::ALL).unwrap_err(),
        JoseError::KeyNotFound
    );
    // the kid matches a key that cannot decrypt it
    let forged = edit_header(&with_kid, |h| {
        h.insert("kid".to_owned(), json!("a"));
    });
    assert_eq!(
        jwe::decrypt_with_any(&forged, &keys, &Enc::ALL).unwrap_err(),
        JoseError::DecryptionFailed
    );

    // no kid: every key of the algorithm is tried in order
    let anonymous = jwe::encrypt(
        b"anon",
        &key_for_clone(&b).encryption_key_without_kid(),
        Enc::A256Gcm,
        &EncryptOptions::default(),
    )
    .unwrap();
    let decrypted = jwe::decrypt_with_any(&anonymous, &keys, &Enc::ALL).unwrap();
    assert_eq!(&**decrypted.plaintext, b"anon");
    assert_eq!(
        jwe::decrypt_with_any(&anonymous, std::slice::from_ref(&c), &Enc::ALL).unwrap_err(),
        JoseError::KeyNotFound
    );
    assert_eq!(
        jwe::decrypt_with_any(&anonymous, &[], &Enc::ALL).unwrap_err(),
        JoseError::KeyNotFound
    );
    assert_eq!(
        jwe::decrypt_with_any(&anonymous, &keys, &[Enc::A128Gcm]).unwrap_err(),
        JoseError::UnsupportedAlgorithm
    );
}

/// A key without a kid, for `decrypt_with_any` without a `kid` header.
struct Anonymous(DecryptionKey);

fn key_for_clone(key: &DecryptionKey) -> Anonymous {
    Anonymous(key.clone())
}

impl Anonymous {
    fn encryption_key_without_kid(&self) -> EncryptionKey {
        let mut jwk = self.0.public_jwk();
        jwk.as_object_mut().unwrap().remove("kid");
        EncryptionKey::from_jwk(&jwk.to_string(), None).unwrap()
    }
}

#[test]
fn decryption_key_rules() {
    assert_eq!(
        DecryptionKey::generate_p256(Alg::RsaOaep256).unwrap_err(),
        JoseError::UnsupportedAlgorithm
    );
    let ec_der = SigningKey::generate_es256()
        .unwrap()
        .to_pkcs8_der()
        .unwrap();
    assert_eq!(
        DecryptionKey::from_pkcs8_der(&ec_der, Alg::RsaOaep256).unwrap_err(),
        JoseError::InvalidKey("alg")
    );
    assert_eq!(
        DecryptionKey::from_pkcs8_der(&rsa_key().to_pkcs8_der().unwrap(), Alg::EcdhEs).unwrap_err(),
        JoseError::InvalidKey("alg")
    );
    let key = DecryptionKey::from_pkcs8_der(&ec_der, Alg::EcdhEsA256Kw).unwrap();
    let again =
        DecryptionKey::from_pkcs8_der(&key.to_pkcs8_der().unwrap(), Alg::EcdhEsA256Kw).unwrap();
    assert_eq!(key.encryption_key(), again.encryption_key());
    let pem = SigningKey::generate_es256()
        .unwrap()
        .to_pkcs8_pem()
        .unwrap();
    assert!(DecryptionKey::from_pkcs8_pem(&pem, Alg::EcdhEs).is_ok());
}

#[test]
fn debug_shows_no_key_material() {
    let key = key_for(Alg::EcdhEs);
    assert_eq!(
        format!("{key:?}"),
        "DecryptionKey { alg: ECDH-ES, kid: None, .. }"
    );
    let key = key.with_kid(kid("k"));
    assert_eq!(
        format!("{key:?}"),
        r#"DecryptionKey { alg: ECDH-ES, kid: Some("k"), .. }"#
    );
    let decrypted = jwe::decrypt(&seal(&key, Enc::A128Gcm), &key, &Enc::ALL).unwrap();
    assert!(!format!("{decrypted:?}").contains("the plaintext"));
}
