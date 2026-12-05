//! Parsing of the Credential Request (OID4VCI 1.0 section 8.2).

use axum::http::{HeaderMap, header};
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
}

/// The `error` of a request that cannot be served.
pub(crate) type ErrorCode = &'static str;

/// `Content-Type` is `application/json`, ignoring parameters and case.
pub(crate) fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
}

/// Steps 3 to 5 of the processing order: a JSON object, no response encryption, exactly one of
/// the two selectors.
pub(crate) fn parse(body: &[u8]) -> Result<CredentialRequest, ErrorCode> {
    let Ok(Value::Object(mut members)) = serde_json::from_slice::<Value>(body) else {
        return Err("invalid_credential_request");
    };
    if members.contains_key("credential_response_encryption") {
        return Err("invalid_encryption_parameters");
    }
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
    })
}

fn non_empty_string(value: Value) -> Result<String, ErrorCode> {
    match value {
        Value::String(s) if !s.is_empty() => Ok(s),
        _ => Err("invalid_credential_request"),
    }
}

/// The `jwt` proofs of a `proofs` member: an object with the one key `jwt`, whose value is a
/// non-empty array of at most `max` strings.
pub(crate) fn jwt_proofs(proofs: &Value, max: usize) -> Result<Vec<&str>, ErrorCode> {
    let Value::Object(object) = proofs else {
        return Err("invalid_credential_request");
    };
    let Some(Value::Array(list)) = single_member(object, "jwt") else {
        return Err("invalid_credential_request");
    };
    if list.is_empty() || list.len() > max {
        return Err("invalid_credential_request");
    }
    list.iter()
        .map(|p| p.as_str().ok_or("invalid_credential_request"))
        .collect()
}

/// The value of `name` when it is the only member.
fn single_member<'a>(object: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    if object.len() == 1 {
        object.get(name)
    } else {
        None
    }
}

/// Steps 4 to 6 of a Deferred Credential Request: a JSON object, no response encryption, and the
/// `transaction_id` string.
pub(crate) fn parse_deferred(body: &[u8]) -> Result<String, ErrorCode> {
    let Ok(Value::Object(mut members)) = serde_json::from_slice::<Value>(body) else {
        return Err("invalid_credential_request");
    };
    if members.contains_key("credential_response_encryption") {
        return Err("invalid_encryption_parameters");
    }
    match members.remove("transaction_id") {
        Some(Value::String(id)) => Ok(id),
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
