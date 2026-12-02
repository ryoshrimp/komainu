//! F-1 / F-1b: signing with an embedded `jwk` and verifying with it.

use komainu_jose::jws::{self, SignOptions, VerifyOptions};
use komainu_jose::{JoseError, Kid, RsaKeySize, SigningKey};

const TYP: &str = "openid4vci-proof+jwt";

fn round_trip(key: SigningKey) {
    let opts = SignOptions::new().typ(TYP).embed_jwk();
    let token = jws::sign(b"payload", &key, &opts).unwrap();
    let verified =
        jws::verify_embedded_jwk(&token, &VerifyOptions::new().require_typ(TYP)).unwrap();
    assert_eq!(verified.payload, b"payload");
    assert_eq!(verified.header.algorithm(), key.algorithm());
    assert_eq!(verified.key.to_jwk(), key.verifying_key().to_jwk());
}

#[test]
fn es256_round_trip() {
    round_trip(SigningKey::generate_es256().unwrap());
}

#[test]
fn rs256_round_trip() {
    round_trip(SigningKey::generate_rsa(RsaKeySize::Bits2048).unwrap());
}

#[test]
fn header_is_alg_kid_typ_jwk_in_order_and_jwk_is_the_public_key() {
    let kid = Kid::try_new("key-1".to_owned()).unwrap();
    let key = SigningKey::generate_es256().unwrap().with_kid(kid);
    let token = jws::sign(b"", &key, &SignOptions::new().typ(TYP).embed_jwk()).unwrap();
    let text = String::from_utf8(base64_url_decode(token.split('.').next().unwrap())).unwrap();
    let pos = |name: &str| text.find(&format!("\"{name}\":")).unwrap();
    // The members of the nested jwk (which has its own kid) come after "jwk".
    let order = [pos("alg"), pos("kid"), pos("typ"), pos("jwk")];
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{text}");
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["kid"], "key-1");
    let expected: serde_json::Value = serde_json::from_str(&key.verifying_key().to_jwk()).unwrap();
    assert_eq!(value["jwk"], expected);
    assert!(value["jwk"].get("d").is_none());
}

#[test]
fn without_embed_jwk_the_header_is_unchanged() {
    let key = SigningKey::generate_es256().unwrap();
    let token = jws::sign(b"", &key, &SignOptions::new().typ(TYP)).unwrap();
    let text = String::from_utf8(base64_url_decode(token.split('.').next().unwrap())).unwrap();
    assert_eq!(text, format!(r#"{{"alg":"ES256","typ":"{TYP}"}}"#));
    assert_eq!(
        jws::verify_embedded_jwk(&token, &VerifyOptions::new()).unwrap_err(),
        JoseError::KeyNotFound
    );
}

#[test]
fn tampered_payload_is_an_invalid_signature() {
    let key = SigningKey::generate_es256().unwrap();
    let token = jws::sign(b"a", &key, &SignOptions::new().embed_jwk()).unwrap();
    let parts: Vec<&str> = token.split('.').collect();
    let forged = format!("{}.{}.{}", parts[0], "Yg", parts[2]);
    assert_eq!(
        jws::verify_embedded_jwk(&forged, &VerifyOptions::new()).unwrap_err(),
        JoseError::InvalidSignature
    );
}

#[test]
fn typ_mismatch_is_invalid_typ() {
    let key = SigningKey::generate_es256().unwrap();
    let token = jws::sign(b"", &key, &SignOptions::new().typ("other").embed_jwk()).unwrap();
    assert_eq!(
        jws::verify_embedded_jwk(&token, &VerifyOptions::new().require_typ(TYP)).unwrap_err(),
        JoseError::InvalidTyp
    );
}

fn base64_url_decode(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .unwrap()
}
