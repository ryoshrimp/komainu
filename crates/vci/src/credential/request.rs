//! Parsing of the Credential Request (OID4VCI 1.0 section 8.2).

use axum::http::{HeaderMap, header};
use komainu_jose::jwe::{CompressionAlgorithm, ContentEncryptionAlgorithm, EncryptionKey};
use serde_json::{Map, Value};

use super::notification::NotificationEvent;

/// The largest request body that is read.
pub(crate) const MAX_BODY_BYTES: usize = 65536;

/// How the request names what to issue.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Selector {
    /// `credential_identifier`.
    Identifier(String),
    /// `credential_configuration_id`.
    Configuration(String),
}

/// The members of the request this endpoint uses.
#[derive(Debug)]
pub(crate) struct CredentialRequest {
    pub(crate) selector: Selector,
    /// The value of `proofs`, if the member is there.
    pub(crate) proofs: Option<Value>,
    /// The value of `credential_response_encryption`, if the member is there.
    pub(crate) response_encryption: Option<ResponseEncryptionParams>,
}

/// The recipient's key and `enc`. The shape and the JWK have been checked.
#[derive(Debug, Clone)]
pub(crate) struct ResponseEncryptionParams {
    /// `EncryptionKey::from_jwk(jwk, None)`.
    pub(crate) key: EncryptionKey,
    pub(crate) enc: ContentEncryptionAlgorithm,
    /// The `zip` the Wallet asked for.
    pub(crate) zip: Option<CompressionAlgorithm>,
}

/// The members of a Deferred Credential Request.
#[derive(Debug)]
pub(crate) struct DeferredCredentialRequest {
    pub(crate) transaction_id: String,
    pub(crate) response_encryption: Option<ResponseEncryptionParams>,
}

/// The `error` of a request that cannot be served.
pub(crate) type ErrorCode = &'static str;

/// The media type of `Content-Type`, without parameters.
fn media_type(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::trim)
}

/// `Content-Type` is `application/json`, ignoring parameters and case.
pub(crate) fn is_json(headers: &HeaderMap) -> bool {
    media_type(headers).is_some_and(|t| t.eq_ignore_ascii_case("application/json"))
}

/// `Content-Type` is `application/jwt`, ignoring parameters and case.
pub(crate) fn is_jwt(headers: &HeaderMap) -> bool {
    media_type(headers).is_some_and(|t| t.eq_ignore_ascii_case("application/jwt"))
}

/// The `credential_response_encryption` member: an object with a `jwk` object, a string `enc`
/// the library knows and a usable key, and an optional string `zip` the library knows. Other
/// members are ignored.
fn response_encryption(
    members: &mut Map<String, Value>,
) -> Result<Option<ResponseEncryptionParams>, ErrorCode> {
    const INVALID: ErrorCode = "invalid_encryption_parameters";
    let Some(value) = members.remove("credential_response_encryption") else {
        return Ok(None);
    };
    let Value::Object(object) = value else {
        return Err(INVALID);
    };
    let (Some(jwk @ Value::Object(_)), Some(Value::String(enc))) =
        (object.get("jwk"), object.get("enc"))
    else {
        return Err(INVALID);
    };
    let enc = enc.parse().map_err(|_| INVALID)?;
    let key = EncryptionKey::from_jwk(&jwk.to_string(), None).map_err(|_| INVALID)?;
    let zip = match object.get("zip") {
        None => None,
        Some(Value::String(zip)) => Some(zip.parse().map_err(|_| INVALID)?),
        Some(_) => return Err(INVALID),
    };
    Ok(Some(ResponseEncryptionParams { key, enc, zip }))
}

/// Steps 3 to 5 of the processing order: a JSON object, the shape of the response encryption,
/// exactly one of the two selectors.
pub(crate) fn parse(body: &[u8]) -> Result<CredentialRequest, ErrorCode> {
    let Ok(Value::Object(mut members)) = serde_json::from_slice::<Value>(body) else {
        return Err("invalid_credential_request");
    };
    let response_encryption = response_encryption(&mut members)?;
    let identifier = members.remove("credential_identifier");
    let configuration = members.remove("credential_configuration_id");
    let selector = match (identifier, configuration) {
        (Some(id), None) => Selector::Identifier(non_empty_string(id)?),
        (None, Some(id)) => Selector::Configuration(non_empty_string(id)?),
        _ => return Err("invalid_credential_request"),
    };
    Ok(CredentialRequest {
        selector,
        proofs: members.remove("proofs"),
        response_encryption,
    })
}

fn non_empty_string(value: Value) -> Result<String, ErrorCode> {
    match value {
        Value::String(s) if !s.is_empty() => Ok(s),
        _ => Err("invalid_credential_request"),
    }
}

/// The proofs of a `proofs` member.
pub(crate) enum Proofs<'a> {
    /// `jwt`: 1 to `max_jwt` strings.
    Jwt(Vec<&'a str>),
    /// `attestation`: exactly one string (OID4VCI 1.0 Appendix F.3).
    Attestation(&'a str),
}

/// The `proofs` member: an object with the one key `jwt` (a non-empty array of at most `max_jwt`
/// strings) or `attestation` (an array of exactly one string).
pub(crate) fn proofs(proofs: &Value, max_jwt: usize) -> Result<Proofs<'_>, ErrorCode> {
    const INVALID: ErrorCode = "invalid_credential_request";
    fn strings(list: &Value) -> Result<Vec<&str>, ErrorCode> {
        list.as_array()
            .ok_or(INVALID)?
            .iter()
            .map(|p| p.as_str().ok_or(INVALID))
            .collect()
    }
    let Value::Object(object) = proofs else {
        return Err(INVALID);
    };
    if let Some(list) = single_member(object, "jwt") {
        let list = strings(list)?;
        if list.is_empty() || list.len() > max_jwt {
            return Err(INVALID);
        }
        Ok(Proofs::Jwt(list))
    } else if let Some(list) = single_member(object, "attestation") {
        match strings(list)?.as_slice() {
            [one] => Ok(Proofs::Attestation(one)),
            _ => Err(INVALID),
        }
    } else {
        Err(INVALID)
    }
}

/// The value of `name` when it is the only member.
fn single_member<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    if object.len() == 1 {
        object.get(name)
    } else {
        None
    }
}

/// Steps 4 to 6 of a Deferred Credential Request: a JSON object, the shape of the response
/// encryption, and the `transaction_id` string.
pub(crate) fn parse_deferred(body: &[u8]) -> Result<DeferredCredentialRequest, ErrorCode> {
    let Ok(Value::Object(mut members)) = serde_json::from_slice::<Value>(body) else {
        return Err("invalid_credential_request");
    };
    let response_encryption = response_encryption(&mut members)?;
    match members.remove("transaction_id") {
        Some(Value::String(transaction_id)) => Ok(DeferredCredentialRequest {
            transaction_id,
            response_encryption,
        }),
        _ => Err("invalid_credential_request"),
    }
}

/// `id` has the shape of a `transaction_id` or `notification_id`: 43 characters of base64url.
pub(crate) fn is_id(id: &str) -> bool {
    id.len() == 43
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The members of a Notification Request.
pub(crate) struct NotificationRequest {
    pub(crate) id: String,
    pub(crate) event: NotificationEvent,
    pub(crate) description: Option<String>,
}

/// Steps 4 to 7 of a Notification Request: a JSON object with a `notification_id` string, a known
/// `event`, and an optional `event_description` of the characters the specification allows
/// (%x20-21 / %x23-5B / %x5D-7E).
pub(crate) fn parse_notification(body: &[u8]) -> Result<NotificationRequest, ErrorCode> {
    const INVALID: ErrorCode = "invalid_notification_request";
    let Ok(Value::Object(mut members)) = serde_json::from_slice::<Value>(body) else {
        return Err(INVALID);
    };
    let Some(Value::String(id)) = members.remove("notification_id") else {
        return Err(INVALID);
    };
    let event = match members.remove("event") {
        Some(Value::String(e)) => match e.as_str() {
            "credential_accepted" => NotificationEvent::CredentialAccepted,
            "credential_failure" => NotificationEvent::CredentialFailure,
            "credential_deleted" => NotificationEvent::CredentialDeleted,
            _ => return Err(INVALID),
        },
        _ => return Err(INVALID),
    };
    let description = match members.remove("event_description") {
        None => None,
        Some(Value::String(d))
            if d.bytes()
                .all(|b| (0x20..=0x7E).contains(&b) && b != b'"' && b != b'\\') =>
        {
            Some(d)
        }
        Some(_) => return Err(INVALID),
    };
    Ok(NotificationRequest {
        id,
        event,
        description,
    })
}
