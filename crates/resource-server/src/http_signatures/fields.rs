//! The value of a field component (RFC 9421 §2.1).

use axum::http::{HeaderMap, HeaderName};
use sfv::{Dictionary, Parser};

use super::base::BaseError;
use super::component::{ComponentId, serialize_entry};

/// Fields whose value is a Dictionary, the only ones `sf` and `key` accept.
pub(crate) const DICTIONARY_FIELDS: [&str; 5] = [
    "content-digest",
    "repr-digest",
    "signature",
    "signature-input",
    "accept-signature",
];

fn trim_ows(value: &str) -> &str {
    value.trim_matches([' ', '\t'])
}

/// The values of the field, each without the SP and HTAB around it.
fn values<'a>(headers: &'a HeaderMap, id: &ComponentId) -> Result<Vec<&'a str>, BaseError> {
    let name = HeaderName::from_bytes(id.name().as_bytes())
        .map_err(|_| BaseError::Malformed("component"))?;
    let mut values = Vec::new();
    for value in headers.get_all(&name) {
        let value = value
            .to_str()
            .map_err(|_| BaseError::Malformed("field value"))?;
        values.push(trim_ows(value));
    }
    if values.is_empty() {
        return Err(BaseError::NotFound(id.to_string()));
    }
    Ok(values)
}

fn parse_dictionary(joined: &str) -> Result<Dictionary, BaseError> {
    Parser::new(joined)
        .parse::<Dictionary>()
        .map_err(|_| BaseError::Malformed("structured field"))
}

/// The value of the field component `id` (without `req` handling: the caller picks the
/// headers) as it appears in the signature base.
pub(crate) fn field_value(headers: &HeaderMap, id: &ComponentId) -> Result<String, BaseError> {
    let values = values(headers, id)?;
    if id.has_bs() {
        let parts: Vec<String> = values
            .iter()
            .map(|v| sfv::ItemSerializer::new().bare_item(v.as_bytes()).finish())
            .collect();
        return Ok(parts.join(", "));
    }
    let joined = values.join(", ");
    let wants_dictionary = id.has_sf() || id.key_member().is_some();
    if !wants_dictionary {
        return Ok(joined);
    }
    if !DICTIONARY_FIELDS.contains(&id.name()) {
        return Err(BaseError::Unsupported(id.to_string()));
    }
    let dictionary = parse_dictionary(&joined)?;
    if let Some(member) = id.key_member() {
        let entry = dictionary
            .get(member)
            .ok_or_else(|| BaseError::NotFound(id.to_string()))?;
        return Ok(serialize_entry(entry));
    }
    let mut serializer = sfv::DictSerializer::new();
    serializer.members(dictionary.iter());
    Ok(serializer.finish().unwrap_or_default())
}
