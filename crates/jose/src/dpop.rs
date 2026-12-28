//! DPoP proofs (RFC 9449): verification of the `DPoP` header JWT.
//!
//! [`verify_proof`] checks the syntax, the signature (with the key the proof carries in its
//! `jwk` header) and the claims `htm`, `htu`, `iat` and `ath`. Replay protection (`jti`) and the
//! server-provided `nonce` are left to the caller.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;

use crate::algorithm::Algorithm;
use crate::b64;
use crate::json::{self, Kind};
use crate::jws::{self, DEFAULT_MAX_TOKEN_LEN};
use crate::jwt::numeric_date;
use crate::key::VerifyingKey;
use crate::thumbprint::JwkThumbprint;

/// The `typ` header of a DPoP proof.
pub const DPOP_TYP: &str = "dpop+jwt";

/// The supported algorithms, in the order to publish them as `dpop_signing_alg_values_supported`.
pub const DPOP_ALGORITHMS: [Algorithm; 2] = [Algorithm::Es256, Algorithm::Rs256];

/// What a proof must match.
#[derive(Debug, Clone)]
pub struct DpopValidation<'a> {
    /// The expected `htm`, compared case-sensitively.
    pub method: &'a str,
    /// The expected `htu`, already passed through [`normalize_htu`].
    pub uri: &'a str,
    /// The current time.
    pub now: OffsetDateTime,
    /// The largest accepted `|iat - now|`.
    pub iat_leeway: std::time::Duration,
    /// With `Some`, the proof must carry an `ath` that matches this access token.
    pub access_token: Option<&'a str>,
}

/// A verified DPoP proof.
#[derive(Debug, Clone)]
pub struct DpopProof {
    jkt: JwkThumbprint,
    key: VerifyingKey,
    jti: String,
    issued_at: OffsetDateTime,
    nonce: Option<String>,
}

impl DpopProof {
    /// The RFC 7638 thumbprint of the proof key (the `jkt` value).
    pub fn jkt(&self) -> &JwkThumbprint {
        &self.jkt
    }

    /// The public key the proof was signed with.
    pub fn key(&self) -> &VerifyingKey {
        &self.key
    }

    /// The `jti` claim. The caller must reject a `(jkt, jti)` pair it has seen.
    pub fn jti(&self) -> &str {
        &self.jti
    }

    /// The `iat` claim.
    pub fn issued_at(&self) -> OffsetDateTime {
        self.issued_at
    }

    /// The `nonce` claim. It is not checked here.
    pub fn nonce(&self) -> Option<&str> {
        self.nonce.as_deref()
    }
}

/// Why a proof was rejected.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DpopError {
    /// Not a JWS Compact string, too long, not JSON, has `crit`, or a claim has the wrong type.
    #[error("malformed proof")]
    Malformed,
    /// The `typ` header is not `dpop+jwt`.
    #[error("invalid typ")]
    InvalidType,
    /// The `alg` is not in [`DPOP_ALGORITHMS`].
    #[error("unsupported algorithm")]
    UnsupportedAlgorithm,
    /// The `jwk` header is missing, holds private key parameters or is otherwise unusable, or
    /// its key does not fit the `alg`.
    #[error("invalid proof key")]
    InvalidKey,
    /// The signature does not verify.
    #[error("invalid signature")]
    InvalidSignature,
    /// A required claim is missing (`jti`, `htm`, `htu`, `iat`, or `ath` when one is required).
    #[error("missing claim: {0}")]
    MissingClaim(&'static str),
    /// `htm` differs from the request method.
    #[error("htm does not match")]
    MethodMismatch,
    /// `htu` differs from the request URI.
    #[error("htu does not match")]
    UriMismatch,
    /// `iat` is too far from the current time.
    #[error("iat out of range")]
    IatOutOfRange,
    /// `ath` does not match the access token.
    #[error("ath does not match")]
    AccessTokenHashMismatch,
}

/// Verifies a DPoP proof (RFC 9449 section 4.3).
///
/// The checks run in this order and the first failure is returned: length and structure, `typ`,
/// `alg`, the `jwk` header, the signature, the presence and type of the claims, `htm`, `htu`,
/// `iat`, and `ath` (only if `validation.access_token` is `Some`). `nonce` is returned but not
/// checked.
pub fn verify_proof(proof: &str, validation: &DpopValidation<'_>) -> Result<DpopProof, DpopError> {
    let segments = jws::split(proof, DEFAULT_MAX_TOKEN_LEN).map_err(|_| DpopError::Malformed)?;
    let header = json::parse_object(&segments.header_bytes, Kind::Header)
        .map_err(|_| DpopError::Malformed)?;
    if header.contains_key("crit") {
        return Err(DpopError::Malformed);
    }

    // A JSON type error in `typ` or `alg` is a format error (`Malformed`); a missing `alg` too.
    match header.get("typ") {
        Some(Value::String(typ)) if typ.eq_ignore_ascii_case(DPOP_TYP) => {}
        Some(Value::String(_)) | None => return Err(DpopError::InvalidType),
        Some(_) => return Err(DpopError::Malformed),
    }

    let Some(Value::String(alg)) = header.get("alg") else {
        return Err(DpopError::Malformed);
    };
    let alg = alg
        .parse::<Algorithm>()
        .ok()
        .filter(|alg| DPOP_ALGORITHMS.contains(alg))
        .ok_or(DpopError::UnsupportedAlgorithm)?;

    let Some(Value::Object(jwk)) = header.get("jwk") else {
        return Err(DpopError::InvalidKey);
    };
    let key = VerifyingKey::from_jwk_map(jwk).map_err(|_| DpopError::InvalidKey)?;
    if key.algorithm() != alg {
        return Err(DpopError::InvalidKey);
    }

    let signing_input = &proof[..segments.header_b64.len() + 1 + segments.payload_b64.len()];
    key.verify_message(signing_input.as_bytes(), &segments.signature)
        .map_err(|_| DpopError::InvalidSignature)?;

    let claims =
        json::parse_object(&segments.payload, Kind::Claims).map_err(|_| DpopError::Malformed)?;
    let jti = match claim_str(&claims, "jti")? {
        "" => return Err(DpopError::MissingClaim("jti")),
        s => s,
    };
    let htm = claim_str(&claims, "htm")?;
    let htu = claim_str(&claims, "htu")?;
    let issued_at = match claims.get("iat") {
        None => return Err(DpopError::MissingClaim("iat")),
        Some(value) => numeric_date(value)
            .filter(|at| at.unix_timestamp() >= 0)
            .ok_or(DpopError::Malformed)?,
    };

    if htm != validation.method {
        return Err(DpopError::MethodMismatch);
    }
    if normalize_htu(htu).as_deref() != Some(validation.uri) {
        return Err(DpopError::UriMismatch);
    }
    let leeway = time::Duration::try_from(validation.iat_leeway).unwrap_or(time::Duration::MAX);
    if (issued_at - validation.now).abs() > leeway {
        return Err(DpopError::IatOutOfRange);
    }
    if let Some(access_token) = validation.access_token {
        let ath = claim_str(&claims, "ath")?;
        if !bool::from(
            ath.as_bytes()
                .ct_eq(access_token_hash(access_token).as_bytes()),
        ) {
            return Err(DpopError::AccessTokenHashMismatch);
        }
    }
    let nonce = match claims.get("nonce") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(DpopError::Malformed),
    };

    Ok(DpopProof {
        jkt: key.jwk_thumbprint(),
        key,
        jti: jti.to_owned(),
        issued_at,
        nonce,
    })
}

/// A required string claim: absent is `MissingClaim`, another type is `Malformed`.
fn claim_str<'a>(claims: &'a Map<String, Value>, name: &'static str) -> Result<&'a str, DpopError> {
    match claims.get(name) {
        None => Err(DpopError::MissingClaim(name)),
        Some(Value::String(s)) => Ok(s),
        Some(_) => Err(DpopError::Malformed),
    }
}

/// The `ath` value of an access token: base64url (no padding) of its SHA-256 hash.
pub fn access_token_hash(access_token: &str) -> String {
    b64::encode(Sha256::digest(access_token.as_bytes()))
}

/// Normalizes a URI for comparing `htu` values.
///
/// The scheme and host are lower-cased, the default port is dropped, and the query and fragment
/// are removed. Returns `None` if the input is not an absolute `http` or `https` URI with a host
/// and without user information.
///
/// ```
/// use komainu_jose::dpop::normalize_htu;
///
/// assert_eq!(
///     normalize_htu("HTTPS://Example.com:443/token?x#y").as_deref(),
///     Some("https://example.com/token"),
/// );
/// ```
pub fn normalize_htu(uri: &str) -> Option<String> {
    if uri.bytes().any(|b| !b.is_ascii_graphic()) {
        return None;
    }
    let (scheme, rest) = uri.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return None;
    }
    let (host, port) = match authority.rfind(':') {
        Some(i) if !authority[i..].contains(']') => (&authority[..i], Some(&authority[i + 1..])),
        _ => (authority, None),
    };
    if host.is_empty() || host == "[]" {
        return None;
    }
    let port = match port {
        None | Some("") => default_port,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => p.parse::<u16>().ok()?,
        Some(_) => return None,
    };
    let host = host.to_ascii_lowercase();
    Some(if port == default_port {
        format!("{scheme}://{host}{path}")
    } else {
        format!("{scheme}://{host}:{port}{path}")
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ddd_toolkit::secret::Secret;
    use serde_json::json;

    use super::*;
    use crate::key::SigningKey;

    const ES_PEM: &str = include_str!("../tests/fixtures/es256.pem");
    const RSA_PEM: &str = include_str!("../tests/fixtures/rsa2048.pem");
    const T: i64 = 1_700_000_000;
    const URI: &str = "https://example.com/token";

    fn es() -> SigningKey {
        SigningKey::from_pkcs8_pem(&Secret::new(ES_PEM.to_owned())).unwrap()
    }

    fn rsa() -> SigningKey {
        SigningKey::from_pkcs8_pem(&Secret::new(RSA_PEM.to_owned())).unwrap()
    }

    fn jwk_of(key: &SigningKey) -> Value {
        serde_json::from_str(&key.verifying_key().to_jwk()).unwrap()
    }

    fn header_for(key: &SigningKey) -> Value {
        json!({"typ": "dpop+jwt", "alg": key.algorithm().as_str(), "jwk": jwk_of(key)})
    }

    fn claims() -> Value {
        json!({"jti": "id-1", "htm": "POST", "htu": URI, "iat": T})
    }

    fn sign(header: &Value, payload: &Value, key: &SigningKey) -> String {
        let input = format!(
            "{}.{}",
            b64::encode(header.to_string()),
            b64::encode(payload.to_string())
        );
        let sig = key.sign_message(input.as_bytes()).unwrap();
        format!("{input}.{}", b64::encode(sig))
    }

    fn validation() -> DpopValidation<'static> {
        DpopValidation {
            method: "POST",
            uri: URI,
            now: OffsetDateTime::from_unix_timestamp(T).unwrap(),
            iat_leeway: Duration::from_secs(60),
            access_token: None,
        }
    }

    fn check(header: &Value, payload: &Value) -> Result<DpopProof, DpopError> {
        verify_proof(&sign(header, payload, &es()), &validation())
    }

    fn edit(mut value: Value, f: impl FnOnce(&mut Map<String, Value>)) -> Value {
        f(value.as_object_mut().unwrap());
        value
    }

    #[test]
    fn accepts_es256_and_rs256() {
        for key in [es(), rsa()] {
            let proof = sign(&header_for(&key), &claims(), &key);
            let verified = verify_proof(&proof, &validation()).unwrap();
            assert_eq!(*verified.jkt(), key.verifying_key().jwk_thumbprint());
            assert_eq!(verified.jti(), "id-1");
            assert_eq!(verified.issued_at().unix_timestamp(), T);
            assert_eq!(verified.nonce(), None);
            assert_eq!(verified.key().algorithm(), key.algorithm());
        }
    }

    #[test]
    fn typ_is_case_insensitive_but_exact() {
        let h = |typ: Value| edit(header_for(&es()), |m| _ = m.insert("typ".into(), typ));
        assert!(check(&h(json!("DPoP+JWT")), &claims()).is_ok());
        for typ in [json!("jwt"), json!("application/dpop+jwt")] {
            assert_eq!(
                check(&h(typ), &claims()).unwrap_err(),
                DpopError::InvalidType
            );
        }
        let missing = edit(header_for(&es()), |m| _ = m.remove("typ"));
        assert_eq!(
            check(&missing, &claims()).unwrap_err(),
            DpopError::InvalidType
        );
    }

    #[test]
    fn rejects_unsupported_algorithms() {
        for alg in ["none", "HS256", "ES384", "PS256", "es256"] {
            let h = edit(header_for(&es()), |m| {
                _ = m.insert("alg".into(), json!(alg))
            });
            assert_eq!(
                check(&h, &claims()).unwrap_err(),
                DpopError::UnsupportedAlgorithm
            );
        }
        let h = edit(header_for(&es()), |m| _ = m.insert("alg".into(), json!(1)));
        assert_eq!(check(&h, &claims()).unwrap_err(), DpopError::Malformed);
    }

    #[test]
    fn rejects_malformed_structure() {
        for proof in ["", "a.b", "a.b.c.d", "!!.!!.!!"] {
            assert_eq!(
                verify_proof(proof, &validation()).unwrap_err(),
                DpopError::Malformed
            );
        }
        let h = edit(header_for(&es()), |m| {
            _ = m.insert("crit".into(), json!([]))
        });
        assert_eq!(check(&h, &claims()).unwrap_err(), DpopError::Malformed);
        let key = es();
        let input = format!(
            "{}.{}",
            b64::encode("[]"),
            b64::encode(claims().to_string())
        );
        let sig = b64::encode(key.sign_message(input.as_bytes()).unwrap());
        assert_eq!(
            verify_proof(&format!("{input}.{sig}"), &validation()).unwrap_err(),
            DpopError::Malformed
        );
    }

    /// A valid ES256 proof that is exactly `len` bytes long.
    fn proof_of_len(len: usize) -> String {
        let key = es();
        // ES256 signatures are 86 base64url characters; pad the header and the payload.
        for header_pad in 0..4 {
            let header = edit(header_for(&key), |m| {
                _ = m.insert("p".into(), json!("h".repeat(header_pad)))
            });
            let header_len = b64::encode(header.to_string()).len();
            for pad in 0..len {
                let payload = edit(claims(), |m| {
                    _ = m.insert("p".into(), json!("x".repeat(pad)))
                });
                if header_len + 1 + b64::encode(payload.to_string()).len() + 1 + 86 == len {
                    return sign(&header, &payload, &key);
                }
            }
        }
        panic!("no proof of length {len}");
    }

    #[test]
    fn proof_length_limit_is_8192_bytes() {
        let at_limit = proof_of_len(8192);
        assert_eq!(at_limit.len(), 8192);
        assert!(verify_proof(&at_limit, &validation()).is_ok());
        let over = proof_of_len(8193);
        assert_eq!(over.len(), 8193);
        assert_eq!(
            verify_proof(&over, &validation()).unwrap_err(),
            DpopError::Malformed
        );
    }

    #[test]
    fn rejects_missing_or_non_string_alg_and_typ_as_malformed() {
        let no_alg = edit(header_for(&es()), |m| _ = m.remove("alg"));
        assert_eq!(check(&no_alg, &claims()).unwrap_err(), DpopError::Malformed);
        let typ = edit(header_for(&es()), |m| _ = m.insert("typ".into(), json!(1)));
        assert_eq!(check(&typ, &claims()).unwrap_err(), DpopError::Malformed);
    }

    #[test]
    fn rejects_bad_jwk_headers() {
        let key = es();
        let with_jwk = |jwk: Value| edit(header_for(&key), |m| _ = m.insert("jwk".into(), jwk));
        let no_jwk = edit(header_for(&key), |m| _ = m.remove("jwk"));
        assert_eq!(
            check(&no_jwk, &claims()).unwrap_err(),
            DpopError::InvalidKey
        );
        assert_eq!(
            check(&with_jwk(json!("x")), &claims()).unwrap_err(),
            DpopError::InvalidKey
        );
        let private = edit(jwk_of(&key), |m| _ = m.insert("d".into(), json!("AA")));
        assert_eq!(
            check(&with_jwk(private), &claims()).unwrap_err(),
            DpopError::InvalidKey
        );
        let enc = edit(jwk_of(&key), |m| _ = m.insert("use".into(), json!("enc")));
        assert_eq!(
            check(&with_jwk(enc), &claims()).unwrap_err(),
            DpopError::InvalidKey
        );
        // The key type must fit the alg.
        let h = edit(header_for(&key), |m| {
            _ = m.insert("alg".into(), json!("RS256"))
        });
        assert_eq!(check(&h, &claims()).unwrap_err(), DpopError::InvalidKey);
        let rsa_key = rsa();
        let h = edit(header_for(&rsa_key), |m| {
            _ = m.insert("alg".into(), json!("ES256"))
        });
        assert_eq!(
            verify_proof(&sign(&h, &claims(), &rsa_key), &validation()).unwrap_err(),
            DpopError::InvalidKey
        );
    }

    #[test]
    fn rejects_bad_signatures() {
        // Signed with another key than the one in `jwk`.
        let proof = sign(&header_for(&es()), &claims(), &rsa());
        assert_eq!(
            verify_proof(&proof, &validation()).unwrap_err(),
            DpopError::InvalidSignature
        );
        // Tampered payload.
        let key = es();
        let good = sign(&header_for(&key), &claims(), &key);
        let parts: Vec<&str> = good.split('.').collect();
        let other =
            b64::encode(edit(claims(), |m| _ = m.insert("jti".into(), json!("id-2"))).to_string());
        let tampered = format!("{}.{other}.{}", parts[0], parts[2]);
        assert_eq!(
            verify_proof(&tampered, &validation()).unwrap_err(),
            DpopError::InvalidSignature
        );
    }

    #[test]
    fn requires_claims() {
        for name in ["jti", "htm", "htu", "iat"] {
            let payload = edit(claims(), |m| _ = m.remove(name));
            assert_eq!(
                check(&header_for(&es()), &payload).unwrap_err(),
                DpopError::MissingClaim(name)
            );
        }
        let payload = edit(claims(), |m| _ = m.insert("jti".into(), json!("")));
        assert_eq!(
            check(&header_for(&es()), &payload).unwrap_err(),
            DpopError::MissingClaim("jti")
        );
    }

    #[test]
    fn rejects_wrongly_typed_claims() {
        let cases = [
            ("jti", json!(1)),
            ("htm", json!(null)),
            ("htu", json!(["x"])),
            ("iat", json!("1700000000")),
            ("iat", json!(-0.5)),
            ("iat", json!(-1)),
            ("iat", json!(u64::MAX)),
            ("nonce", json!(1)),
        ];
        for (name, value) in cases {
            let payload = edit(claims(), |m| _ = m.insert(name.into(), value));
            assert_eq!(
                check(&header_for(&es()), &payload).unwrap_err(),
                DpopError::Malformed,
                "{name}"
            );
        }
    }

    #[test]
    fn checks_method_case_sensitively() {
        let payload = edit(claims(), |m| _ = m.insert("htm".into(), json!("post")));
        assert_eq!(
            check(&header_for(&es()), &payload).unwrap_err(),
            DpopError::MethodMismatch
        );
    }

    #[test]
    fn checks_the_uri_ignoring_query_and_fragment() {
        let htu = |s: &str| edit(claims(), |m| _ = m.insert("htu".into(), json!(s)));
        for ok in [
            "https://example.com/token?a=b",
            "HTTPS://EXAMPLE.com:443/token#frag",
        ] {
            assert!(check(&header_for(&es()), &htu(ok)).is_ok(), "{ok}");
        }
        for bad in [
            "https://example.com/other",
            "https://example.com/token/",
            "http://example.com/token",
            "https://example.com:8443/token",
            "not a uri",
        ] {
            assert_eq!(
                check(&header_for(&es()), &htu(bad)).unwrap_err(),
                DpopError::UriMismatch,
                "{bad}"
            );
        }
    }

    #[test]
    fn checks_iat_with_leeway_on_both_sides() {
        let iat = |secs: i64| edit(claims(), |m| _ = m.insert("iat".into(), json!(secs)));
        for ok in [T - 60, T + 60, T] {
            assert!(check(&header_for(&es()), &iat(ok)).is_ok(), "{ok}");
        }
        for bad in [T - 61, T + 61] {
            assert_eq!(
                check(&header_for(&es()), &iat(bad)).unwrap_err(),
                DpopError::IatOutOfRange
            );
        }
        let mut v = validation();
        v.iat_leeway = Duration::MAX;
        assert!(verify_proof(&sign(&header_for(&es()), &iat(0), &es()), &v).is_ok());
    }

    #[test]
    fn accepts_a_fractional_iat_rounded_down() {
        #[expect(clippy::cast_precision_loss, reason = "T is small")]
        let iat = T as f64 + 0.5;
        let payload = edit(claims(), |m| _ = m.insert("iat".into(), json!(iat)));
        let proof = check(&header_for(&es()), &payload).unwrap();
        assert_eq!(proof.issued_at().unix_timestamp(), T);
    }

    #[test]
    fn checks_the_access_token_hash() {
        let token = "Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU";
        let with_ath = |ath: Value| edit(claims(), |m| _ = m.insert("ath".into(), ath));
        let mut v = validation();
        v.access_token = Some(token);
        let sign_ok = |payload: &Value| sign(&header_for(&es()), payload, &es());

        let good = with_ath(json!(access_token_hash(token)));
        assert!(verify_proof(&sign_ok(&good), &v).is_ok());
        assert_eq!(
            verify_proof(&sign_ok(&claims()), &v).unwrap_err(),
            DpopError::MissingClaim("ath")
        );
        let bad = with_ath(json!(access_token_hash("other")));
        assert_eq!(
            verify_proof(&sign_ok(&bad), &v).unwrap_err(),
            DpopError::AccessTokenHashMismatch
        );
        // Without an access token, `ath` is not checked.
        assert!(verify_proof(&sign_ok(&bad), &validation()).is_ok());
    }

    #[test]
    fn access_token_hash_matches_rfc_9449() {
        // RFC 9449 section 7.1 example.
        assert_eq!(
            access_token_hash("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"),
            "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo"
        );
    }

    #[test]
    fn returns_the_nonce_without_checking_it() {
        let payload = edit(claims(), |m| _ = m.insert("nonce".into(), json!("n-1")));
        assert_eq!(
            check(&header_for(&es()), &payload).unwrap().nonce(),
            Some("n-1")
        );
    }

    #[test]
    fn normalizes_htu() {
        let cases = [
            (
                "HTTPS://Example.com:443/token?x#y",
                Some("https://example.com/token"),
            ),
            ("http://example.com:80/a/b", Some("http://example.com/a/b")),
            ("http://example.com:443/a", Some("http://example.com:443/a")),
            ("https://example.com", Some("https://example.com/")),
            ("https://example.com?q=1", Some("https://example.com/")),
            (
                "https://example.com:8443/t",
                Some("https://example.com:8443/t"),
            ),
            ("https://[::1]:8443/t", Some("https://[::1]:8443/t")),
            ("https://[::1]/t", Some("https://[::1]/t")),
            (
                "https://example.com/Path%2F",
                Some("https://example.com/Path%2F"),
            ),
            ("ftp://example.com/", None),
            ("/token", None),
            ("https://", None),
            ("https:///token", None),
            ("https://user@example.com/", None),
            ("https://example.com:99999/", None),
            ("https://example.com:x/", None),
            ("https://exa mple.com/", None),
            ("", None),
        ];
        for (input, expected) in cases {
            assert_eq!(normalize_htu(input).as_deref(), expected, "{input}");
        }
    }
}
