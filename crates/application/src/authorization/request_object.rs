//! Request objects (RFC 9101) at `POST /par`: verification and the conversion of the claims
//! into the parameters of an authorization request.

use komainu_jose::jws::{self, Header};
use komainu_jose::jwt::{self, Validation};
use komainu_jose::{JoseError, VerifyingKey};
use serde_json::{Map, Value};
use time::OffsetDateTime;

use super::AuthorizeParams;
use crate::assertion::{ASSERTION_LEEWAY, fapi2_jws_alg};

/// The longest accepted request object, in bytes. A fixed value, independent of
/// `HttpConfig::max_body_bytes` (the body carries it URL-encoded, so the body limit is
/// usually reached first).
pub(crate) const REQUEST_OBJECT_MAX_LEN: usize = 16 * 1024;
/// The `typ` a request object may carry (RFC 9101 §10.8).
pub(crate) const REQUEST_OBJECT_TYP: &str = "oauth-authz-req+jwt";
/// FAPI 2.0 Message Signing §5.3.1: `nbf` at most this far in the past.
pub(crate) const REQUEST_OBJECT_MAX_AGE: time::Duration = time::Duration::minutes(60);
/// FAPI 2.0 Message Signing §5.3.1: `exp - nbf` at most this.
pub(crate) const REQUEST_OBJECT_MAX_LIFETIME: time::Duration = time::Duration::minutes(60);

/// Why a request object was refused. `description()` is the `error_description`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RequestObjectError {
    /// A JWE (five segments).
    Encrypted,
    /// Too long, not a JWS, or unreadable claims.
    Malformed,
    /// `alg` is not `RS256` or `ES256` (only `ES256` for `fapi2`).
    AlgorithmNotAllowed,
    /// `typ` is present and is not `oauth-authz-req+jwt`.
    Typ,
    /// The client has no usable keys.
    NoKeys,
    /// No key can verify the signature.
    KeyNotFound,
    /// The signature does not verify.
    Signature,
    /// `iss` is missing or is not the client.
    Issuer,
    /// `aud` is missing or does not contain the issuer.
    Audience,
    /// `exp` is missing or past.
    Expired,
    /// `nbf` or `iat` is in the future.
    NotYetValid,
    /// `nbf` is missing.
    MissingNbf,
    /// `nbf` is more than [`REQUEST_OBJECT_MAX_AGE`] in the past.
    TooOld,
    /// `exp - nbf` is more than [`REQUEST_OBJECT_MAX_LIFETIME`].
    LifetimeTooLong,
    /// The `client_id` claim is missing or is not the client.
    ClientId,
    /// A `request` or `request_uri` claim.
    NestedRequest,
    /// A parameter claim has the wrong type.
    ClaimType,
    /// The client changed while the keys were fetched (returned by the service only).
    ClientChanged,
}

impl RequestObjectError {
    /// The `error_description`.
    pub(crate) fn description(&self) -> &'static str {
        match self {
            Self::Encrypted => "encrypted request objects are not supported",
            Self::Malformed => "request object is malformed",
            Self::AlgorithmNotAllowed => "request object alg is not allowed",
            Self::Typ => "request object typ is not allowed",
            Self::NoKeys => "the client has no usable keys for request objects",
            Self::KeyNotFound | Self::Signature => "request object signature is invalid",
            Self::Issuer => "request object iss must be the client_id",
            Self::Audience => "request object aud must be the issuer",
            Self::Expired => "request object is expired",
            Self::NotYetValid => "request object is not yet valid",
            Self::MissingNbf => "request object nbf is missing",
            Self::TooOld => "request object nbf is too old",
            Self::LifetimeTooLong => "request object lifetime is too long",
            Self::ClientId => "request object client_id does not match the client",
            Self::NestedRequest => "request object must not contain request or request_uri",
            Self::ClaimType => "request object claim has the wrong type",
            Self::ClientChanged => "the client changed during the request",
        }
    }
}

/// RFC 7515 §4.1.9: ignore a leading `application/` and the case.
fn typ_matches(a: &str, b: &str) -> bool {
    fn strip(s: &str) -> &str {
        const PREFIX: &str = "application/";
        match s.get(..PREFIX.len()) {
            Some(head) if head.eq_ignore_ascii_case(PREFIX) => &s[PREFIX.len()..],
            _ => s,
        }
    }
    strip(a).eq_ignore_ascii_case(strip(b))
}

/// Checks the shape, `alg` and `typ` of `token` before any key is fetched.
/// `fapi2`: only ES256 is allowed.
pub(crate) fn check_header(token: &str, fapi2: bool) -> Result<(), RequestObjectError> {
    if token.matches('.').count() == 4 {
        return Err(RequestObjectError::Encrypted);
    }
    let header: Header = jws::peek_header(token, REQUEST_OBJECT_MAX_LEN).map_err(|e| match e {
        JoseError::UnsupportedAlgorithm => RequestObjectError::AlgorithmNotAllowed,
        _ => RequestObjectError::Malformed,
    })?;
    if fapi2 && header.algorithm() != fapi2_jws_alg() {
        return Err(RequestObjectError::AlgorithmNotAllowed);
    }
    if header
        .typ()
        .is_some_and(|typ| !typ_matches(typ, REQUEST_OBJECT_TYP))
    {
        return Err(RequestObjectError::Typ);
    }
    Ok(())
}

/// Calls `check_header(token, fapi2)` first (rows 1-4), then verifies `token` with `keys` and
/// turns its claims into the parameters of the request.
/// `client_id` is the authenticated client; `issuer` is the server's issuer (no trailing `/`,
/// the value the client assertion audience uses).
pub(crate) fn verify(
    token: &str,
    fapi2: bool,
    keys: &[VerifyingKey],
    client_id: &str,
    issuer: &str,
    now: OffsetDateTime,
) -> Result<AuthorizeParams, RequestObjectError> {
    check_header(token, fapi2)?;
    let validation = Validation::new(client_id, issuer)
        .leeway(ASSERTION_LEEWAY.unsigned_abs())
        .max_token_len(REQUEST_OBJECT_MAX_LEN);
    let decoded =
        jwt::decode::<Map<String, Value>>(token, keys, &validation, now).map_err(|e| match e {
            JoseError::KeyNotFound => RequestObjectError::KeyNotFound,
            JoseError::InvalidSignature | JoseError::AlgorithmMismatch => {
                RequestObjectError::Signature
            }
            JoseError::InvalidIssuer | JoseError::MissingClaim("iss") => RequestObjectError::Issuer,
            JoseError::InvalidAudience | JoseError::MissingClaim("aud") => {
                RequestObjectError::Audience
            }
            JoseError::Expired | JoseError::MissingClaim("exp") => RequestObjectError::Expired,
            JoseError::NotYetValid | JoseError::InvalidClaim("iat") => {
                RequestObjectError::NotYetValid
            }
            _ => RequestObjectError::Malformed,
        })?;
    let registered = decoded.claims.registered;
    let claims = decoded.claims.custom;
    let (Some(nbf), Some(exp)) = (registered.nbf, registered.exp) else {
        return Err(RequestObjectError::MissingNbf);
    };
    if now - nbf > REQUEST_OBJECT_MAX_AGE {
        return Err(RequestObjectError::TooOld);
    }
    if exp - nbf > REQUEST_OBJECT_MAX_LIFETIME {
        return Err(RequestObjectError::LifetimeTooLong);
    }
    if claims.get("client_id").and_then(Value::as_str) != Some(client_id) {
        return Err(RequestObjectError::ClientId);
    }
    if claims.contains_key("request") || claims.contains_key("request_uri") {
        return Err(RequestObjectError::NestedRequest);
    }
    to_params(&claims)
}

/// A string claim; an empty string is "absent", as in a form.
fn string_claim(
    claims: &Map<String, Value>,
    name: &str,
) -> Result<Option<String>, RequestObjectError> {
    match claims.get(name) {
        None => Ok(None),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(RequestObjectError::ClaimType),
    }
}

fn to_params(claims: &Map<String, Value>) -> Result<AuthorizeParams, RequestObjectError> {
    let authorization_details = match claims.get("authorization_details") {
        Some(details @ Value::Array(_)) => Some(details.to_string()),
        _ => string_claim(claims, "authorization_details")?,
    };
    let resources = match claims.get("resource") {
        None => Vec::new(),
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .ok_or(RequestObjectError::ClaimType)?,
        Some(_) => return Err(RequestObjectError::ClaimType),
    };
    // OpenID Connect Core 1.0 §6.1 allows a JSON number; `validate_request` checks the range.
    let max_age = match claims.get("max_age") {
        Some(Value::Number(seconds)) => Some(seconds.to_string()),
        _ => string_claim(claims, "max_age")?,
    };
    Ok(AuthorizeParams {
        response_type: string_claim(claims, "response_type")?,
        redirect_uri: string_claim(claims, "redirect_uri")?,
        scope: string_claim(claims, "scope")?,
        state: string_claim(claims, "state")?,
        code_challenge: string_claim(claims, "code_challenge")?,
        code_challenge_method: string_claim(claims, "code_challenge_method")?,
        authorization_details,
        dpop_jkt: string_claim(claims, "dpop_jkt")?,
        response_mode: string_claim(claims, "response_mode")?,
        nonce: string_claim(claims, "nonce")?,
        max_age,
        acr_values: string_claim(claims, "acr_values")?,
        prompt: string_claim(claims, "prompt")?,
        login_hint: string_claim(claims, "login_hint")?,
        issuer_state: string_claim(claims, "issuer_state")?,
        resources,
        ..AuthorizeParams::default()
    })
}

#[cfg(test)]
mod tests {
    use komainu_jose::jws::SignOptions;
    use komainu_jose::jwt::{Audience, Claims, RegisteredClaims};
    use komainu_jose::{Kid, RsaKeySize, SigningKey};
    use serde_json::json;

    use super::*;

    const CLIENT: &str = "client-1";
    const ISSUER: &str = "https://as.example.com";
    const NOW: i64 = 1_800_000_000;

    fn at(secs: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(secs).unwrap()
    }

    fn enc_bytes(bytes: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    fn key() -> SigningKey {
        SigningKey::generate_es256()
            .unwrap()
            .with_kid(Kid::try_new("k1".to_owned()).unwrap())
    }

    /// A request object that satisfies every row.
    struct Spec {
        registered: RegisteredClaims,
        custom: Map<String, Value>,
        typ: Option<&'static str>,
    }

    fn spec() -> Spec {
        let Value::Object(custom) = json!({
            "client_id": CLIENT,
            "response_type": "code",
            "redirect_uri": "https://app.example.com/cb",
            "scope": "read",
            "state": "xyz",
            "code_challenge": "challenge",
            "code_challenge_method": "S256",
        }) else {
            unreachable!()
        };
        Spec {
            registered: RegisteredClaims {
                iss: Some(CLIENT.into()),
                aud: Some(Audience::One(ISSUER.into())),
                exp: Some(at(NOW + 300)),
                nbf: Some(at(NOW)),
                ..RegisteredClaims::default()
            },
            custom,
            typ: Some(REQUEST_OBJECT_TYP),
        }
    }

    fn sign(spec: &Spec, key: &SigningKey) -> String {
        let mut options = SignOptions::new();
        if let Some(typ) = spec.typ {
            options = options.typ(typ);
        }
        jwt::encode(
            &Claims {
                registered: spec.registered.clone(),
                custom: spec.custom.clone(),
            },
            key,
            &options,
        )
        .unwrap()
    }

    fn run(
        spec: &Spec,
        key: &SigningKey,
        fapi2: bool,
    ) -> Result<AuthorizeParams, RequestObjectError> {
        run_token(&sign(spec, key), key, fapi2)
    }

    fn run_token(
        token: &str,
        key: &SigningKey,
        fapi2: bool,
    ) -> Result<AuthorizeParams, RequestObjectError> {
        verify(
            token,
            fapi2,
            &[key.verifying_key()],
            CLIENT,
            ISSUER,
            at(NOW),
        )
    }

    /// Runs `spec` after `change` and returns the error.
    fn refused(change: impl FnOnce(&mut Spec)) -> RequestObjectError {
        let key = key();
        let mut spec = spec();
        change(&mut spec);
        run(&spec, &key, false).unwrap_err()
    }

    #[test]
    fn a_valid_request_object_becomes_the_parameters() {
        let key = key();
        let params = run(&spec(), &key, true).unwrap();
        assert_eq!(params.response_type.as_deref(), Some("code"));
        assert_eq!(
            params.redirect_uri.as_deref(),
            Some("https://app.example.com/cb")
        );
        assert_eq!(params.scope.as_deref(), Some("read"));
        assert_eq!(params.state.as_deref(), Some("xyz"));
        assert_eq!(params.code_challenge.as_deref(), Some("challenge"));
        assert_eq!(params.code_challenge_method.as_deref(), Some("S256"));
        assert!(params.client_id.is_none() && params.request.is_none());
        assert!(params.request_uri.is_none() && params.duplicated.is_empty());
        assert!(params.resources.is_empty());
    }

    #[test]
    fn typ_may_be_absent_or_written_either_way() {
        let key = key();
        for typ in [
            None,
            Some("oauth-authz-req+jwt"),
            Some("application/oauth-authz-req+jwt"),
            Some("OAuth-Authz-Req+JWT"),
        ] {
            let mut spec = spec();
            spec.typ = typ;
            assert!(run(&spec, &key, false).is_ok(), "{typ:?}");
        }
    }

    #[test]
    fn row_1_a_five_segment_token_is_encrypted() {
        assert_eq!(
            check_header("a.b.c.d.e", false),
            Err(RequestObjectError::Encrypted)
        );
    }

    #[test]
    fn row_2_malformed_tokens() {
        let key = key();
        for token in ["eyJ", "a.b.c", "", "a.b"] {
            assert_eq!(
                run_token(token, &key, false).unwrap_err(),
                RequestObjectError::Malformed,
                "{token}"
            );
        }
        let long = format!("{}.{}.{}", "a".repeat(REQUEST_OBJECT_MAX_LEN), "b", "c");
        assert_eq!(
            check_header(&long, false),
            Err(RequestObjectError::Malformed)
        );
        // Claims that are not an object, a `cty` header and a repeated claim are malformed too.
        let token = jws::sign(b"[1]", &key, &SignOptions::new().typ(REQUEST_OBJECT_TYP)).unwrap();
        assert_eq!(
            run_token(&token, &key, false).unwrap_err(),
            RequestObjectError::Malformed
        );
        let valid = |extra: &str| {
            format!(
                r#"{{"iss":"{CLIENT}","aud":"{ISSUER}","exp":{},"nbf":{NOW},"client_id":"{CLIENT}"{extra}}}"#,
                NOW + 300
            )
        };
        let signed = |claims: &str| {
            jws::sign(
                claims.as_bytes(),
                &key,
                &SignOptions::new().typ(REQUEST_OBJECT_TYP),
            )
            .unwrap()
        };
        assert!(run_token(&signed(&valid("")), &key, false).is_ok());
        // A repeated claim.
        assert_eq!(
            run_token(&signed(&valid(r#","scope":"a","scope":"b""#)), &key, false).unwrap_err(),
            RequestObjectError::Malformed
        );
        // A `cty` header: `SignOptions` cannot set it, so sign by hand with p256.
        use base64::Engine;
        use p256::ecdsa::signature::Signer;
        use p256::pkcs8::DecodePrivateKey;
        let enc = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        let pem = key.to_pkcs8_pem().unwrap();
        let p256_key = p256::ecdsa::SigningKey::from_pkcs8_pem(pem.expose_secret_ref()).unwrap();
        let input = format!(
            "{}.{}",
            enc(r#"{"alg":"ES256","kid":"k1","typ":"oauth-authz-req+jwt","cty":"JWT"}"#),
            enc(&valid(""))
        );
        let sig: p256::ecdsa::Signature = p256_key.sign(input.as_bytes());
        let token = format!("{input}.{}", enc_bytes(&sig.to_bytes()));
        assert_eq!(
            run_token(&token, &key, false).unwrap_err(),
            RequestObjectError::Malformed
        );
    }

    #[test]
    fn row_3_alg_none_and_fapi2_rs256() {
        use base64::Engine;
        let enc = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
        let none = format!("{}.{}.c2ln", enc(r#"{"alg":"none"}"#), enc("{}"));
        assert_eq!(
            check_header(&none, false),
            Err(RequestObjectError::AlgorithmNotAllowed)
        );
        let rsa = SigningKey::generate_rsa(RsaKeySize::Bits2048).unwrap();
        let token = sign(&spec(), &rsa);
        assert_eq!(
            check_header(&token, true),
            Err(RequestObjectError::AlgorithmNotAllowed)
        );
        assert_eq!(check_header(&token, false), Ok(()));
        assert!(run_token(&token, &rsa, false).is_ok());
        assert_eq!(
            run_token(&token, &rsa, true).unwrap_err(),
            RequestObjectError::AlgorithmNotAllowed
        );
    }

    #[test]
    fn row_4_typ() {
        for typ in ["JWT", "at+jwt", "application/jwt"] {
            assert_eq!(
                refused(|s| s.typ = Some(typ)),
                RequestObjectError::Typ,
                "{typ}"
            );
        }
    }

    #[test]
    fn rows_6_and_7_keys_and_signature() {
        let key = key();
        let token = sign(&spec(), &key);
        let other = SigningKey::generate_es256()
            .unwrap()
            .with_kid(Kid::try_new("other".to_owned()).unwrap());
        assert_eq!(
            verify(
                &token,
                false,
                &[other.verifying_key()],
                CLIENT,
                ISSUER,
                at(NOW)
            )
            .unwrap_err(),
            RequestObjectError::KeyNotFound
        );
        // Same `kid`, another key.
        let same_kid = SigningKey::generate_es256()
            .unwrap()
            .with_kid(Kid::try_new("k1".to_owned()).unwrap());
        assert_eq!(
            verify(
                &token,
                false,
                &[same_kid.verifying_key()],
                CLIENT,
                ISSUER,
                at(NOW)
            )
            .unwrap_err(),
            RequestObjectError::Signature
        );
        assert_eq!(
            verify(&token, false, &[], CLIENT, ISSUER, at(NOW)).unwrap_err(),
            RequestObjectError::KeyNotFound
        );
    }

    #[test]
    fn row_8_iss() {
        assert_eq!(
            refused(|s| s.registered.iss = None),
            RequestObjectError::Issuer
        );
        assert_eq!(
            refused(|s| s.registered.iss = Some("other".into())),
            RequestObjectError::Issuer
        );
    }

    #[test]
    fn row_9_aud() {
        assert_eq!(
            refused(|s| s.registered.aud = None),
            RequestObjectError::Audience
        );
        assert_eq!(
            refused(|s| s.registered.aud = Some(Audience::One("https://other.example".into()))),
            RequestObjectError::Audience
        );
        // A trailing slash is another issuer.
        assert_eq!(
            refused(|s| s.registered.aud = Some(Audience::One(format!("{ISSUER}/")))),
            RequestObjectError::Audience
        );
        let key = key();
        let mut spec = spec();
        spec.registered.aud = Some(Audience::Many(vec![
            "https://other.example".into(),
            ISSUER.into(),
        ]));
        assert!(run(&spec, &key, false).is_ok());
    }

    #[test]
    fn row_10_exp_with_leeway() {
        assert_eq!(
            refused(|s| s.registered.exp = None),
            RequestObjectError::Expired
        );
        // `now >= exp + 60` is expired.
        assert_eq!(
            refused(|s| s.registered.exp = Some(at(NOW - 60))),
            RequestObjectError::Expired
        );
        let key = key();
        let mut spec = spec();
        spec.registered.exp = Some(at(NOW - 59));
        assert!(run(&spec, &key, false).is_ok());
    }

    #[test]
    fn row_11_nbf_and_iat_in_the_future() {
        let key = key();
        let mut spec = spec();
        spec.registered.nbf = Some(at(NOW + 60));
        spec.registered.exp = Some(at(NOW + 360));
        assert!(run(&spec, &key, false).is_ok());
        spec.registered.nbf = Some(at(NOW + 61));
        assert_eq!(
            run(&spec, &key, false).unwrap_err(),
            RequestObjectError::NotYetValid
        );
        let mut spec = self::spec();
        spec.registered.iat = Some(at(NOW + 60));
        assert!(run(&spec, &key, false).is_ok());
        spec.registered.iat = Some(at(NOW + 61));
        assert_eq!(
            run(&spec, &key, false).unwrap_err(),
            RequestObjectError::NotYetValid
        );
    }

    #[test]
    fn row_12_nbf_is_required() {
        assert_eq!(
            refused(|s| s.registered.nbf = None),
            RequestObjectError::MissingNbf
        );
    }

    #[test]
    fn row_13_nbf_age_boundary() {
        let key = key();
        let mut spec = spec();
        spec.registered.nbf = Some(at(NOW - 3600));
        spec.registered.exp = Some(at(NOW));
        assert!(run(&spec, &key, false).is_ok());
        spec.registered.nbf = Some(at(NOW - 3601));
        assert_eq!(
            run(&spec, &key, false).unwrap_err(),
            RequestObjectError::TooOld
        );
    }

    #[test]
    fn row_14_lifetime_boundary() {
        let key = key();
        let mut spec = spec();
        spec.registered.exp = Some(at(NOW + 3600));
        assert!(run(&spec, &key, false).is_ok());
        spec.registered.exp = Some(at(NOW + 3601));
        assert_eq!(
            run(&spec, &key, false).unwrap_err(),
            RequestObjectError::LifetimeTooLong
        );
    }

    #[test]
    fn row_15_client_id_claim() {
        assert_eq!(
            refused(|s| {
                s.custom.remove("client_id");
            }),
            RequestObjectError::ClientId
        );
        assert_eq!(
            refused(|s| {
                s.custom.insert("client_id".into(), json!("other"));
            }),
            RequestObjectError::ClientId
        );
        assert_eq!(
            refused(|s| {
                s.custom.insert("client_id".into(), json!(1));
            }),
            RequestObjectError::ClientId
        );
    }

    #[test]
    fn row_16_nested_request() {
        for name in ["request", "request_uri"] {
            assert_eq!(
                refused(|s| {
                    s.custom.insert(name.into(), json!("x"));
                }),
                RequestObjectError::NestedRequest,
                "{name}"
            );
        }
    }

    #[test]
    fn row_17_claim_types() {
        for (name, value) in [
            ("scope", json!(["a"])),
            ("response_type", json!(1)),
            ("state", json!(null)),
            ("resource", json!([1])),
            ("resource", json!({})),
            ("authorization_details", json!({})),
            ("authorization_details", json!(1)),
        ] {
            assert_eq!(
                refused(|s| {
                    s.custom.insert(name.into(), value.clone());
                }),
                RequestObjectError::ClaimType,
                "{name}"
            );
        }
    }

    #[test]
    fn registered_claims_of_the_wrong_type_follow_the_jwt_layer() {
        let key = key();
        let raw = |payload: Value| {
            let token = jws::sign(
                payload.to_string().as_bytes(),
                &key,
                &SignOptions::new().typ(REQUEST_OBJECT_TYP),
            )
            .unwrap();
            run_token(&token, &key, false).unwrap_err()
        };
        let base = || {
            json!({
                "iss": CLIENT, "aud": ISSUER, "exp": NOW + 300, "nbf": NOW, "client_id": CLIENT,
            })
        };
        for (name, value, expected) in [
            ("iat", json!("x"), RequestObjectError::NotYetValid),
            ("iss", json!(1), RequestObjectError::Malformed),
            ("aud", json!(1), RequestObjectError::Malformed),
            ("exp", json!("x"), RequestObjectError::Malformed),
            ("nbf", json!("x"), RequestObjectError::Malformed),
        ] {
            let mut payload = base();
            payload[name] = value;
            assert_eq!(raw(payload), expected, "{name}");
        }
    }

    #[test]
    fn authentication_claims() {
        let key = key();
        let mut spec = spec();
        for name in ["nonce", "acr_values", "prompt", "login_hint"] {
            spec.custom.insert(name.into(), json!(name));
        }
        for (claim, expected) in [
            (json!(60), Some("60")),
            (json!(-1), Some("-1")),
            (json!(1.5), Some("1.5")),
            (json!("007"), Some("007")),
            (json!(""), None),
        ] {
            spec.custom.insert("max_age".into(), claim);
            let params = run(&spec, &key, false).unwrap();
            assert_eq!(params.max_age.as_deref(), expected);
            assert_eq!(params.nonce.as_deref(), Some("nonce"));
            assert_eq!(params.acr_values.as_deref(), Some("acr_values"));
            assert_eq!(params.prompt.as_deref(), Some("prompt"));
            assert_eq!(params.login_hint.as_deref(), Some("login_hint"));
        }
        for name in ["nonce", "max_age", "acr_values", "prompt", "login_hint"] {
            assert_eq!(
                refused(|s| {
                    s.custom.insert(name.into(), json!(true));
                }),
                RequestObjectError::ClaimType,
                "{name}"
            );
        }
    }

    #[test]
    fn claims_to_parameters() {
        let key = key();
        let mut spec = spec();
        spec.custom.insert("scope".into(), json!(""));
        spec.custom.insert("dpop_jkt".into(), json!("jkt"));
        spec.custom.insert("issuer_state".into(), json!("st"));
        spec.custom.insert(
            "resource".into(),
            json!(["https://a.example", "", "https://b.example"]),
        );
        spec.custom
            .insert("authorization_details".into(), json!([{"type": "t"}]));
        spec.custom.insert("unknown".into(), json!({"a": 1}));
        spec.registered.sub = Some("whoever".into());
        spec.registered.jti = Some("j".into());
        let params = run(&spec, &key, false).unwrap();
        assert_eq!(params.scope, None);
        assert_eq!(params.dpop_jkt.as_deref(), Some("jkt"));
        assert_eq!(params.issuer_state.as_deref(), Some("st"));
        assert_eq!(
            params.resources,
            ["https://a.example", "", "https://b.example"]
        );
        assert_eq!(
            params.authorization_details.as_deref(),
            Some(r#"[{"type":"t"}]"#)
        );

        let mut spec = self::spec();
        spec.custom
            .insert("resource".into(), json!("https://a.example"));
        spec.custom
            .insert("authorization_details".into(), json!("[]"));
        let params = run(&spec, &key, false).unwrap();
        assert_eq!(params.resources, ["https://a.example"]);
        assert_eq!(params.authorization_details.as_deref(), Some("[]"));

        let mut spec = self::spec();
        spec.custom.insert("resource".into(), json!([]));
        assert!(run(&spec, &key, false).unwrap().resources.is_empty());
    }
}
