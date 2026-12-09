use std::fmt;

use serde_json::{Map, Value};

use super::resource_uri::ResourceUri;

/// Why an `authorization_details` value was rejected (RFC 9396 §2, §5).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidAuthorizationDetails {
    /// Longer than [`AuthorizationDetails::MAX_BYTES`].
    #[error("authorization_details is too large")]
    TooLarge,
    #[error("authorization_details is not JSON")]
    NotJson,
    #[error("authorization_details is not a JSON array")]
    NotArray,
    #[error("authorization_details is empty")]
    Empty,
    /// More than [`AuthorizationDetails::MAX_ELEMENTS`] elements.
    #[error("authorization_details has too many elements")]
    TooManyElements,
    #[error("authorization_details element is not a JSON object")]
    NotObject,
    #[error("authorization_details element has no type")]
    MissingType,
    /// `type`, `locations`, `actions`, `datatypes`, `identifier` or `privileges`.
    #[error("authorization_details field `{name}` is invalid")]
    InvalidField { name: &'static str },
}

/// The `type` of an authorization details element (RFC 9396 §2): 1 to 255 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AuthorizationDetailType(String);

impl AuthorizationDetailType {
    pub fn try_new(value: impl Into<String>) -> Result<Self, InvalidAuthorizationDetails> {
        let value: String = value.into();
        if value.is_empty() || value.len() > 255 {
            return Err(InvalidAuthorizationDetails::InvalidField { name: "type" });
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// One element. Holds the JSON object as given, after the common fields are checked.
///
/// `Debug` prints only the type: the content may be personal data.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthorizationDetail {
    object: Map<String, Value>,
    type_: AuthorizationDetailType,
    locations: Vec<ResourceUri>,
}

impl fmt::Debug for AuthorizationDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationDetail")
            .field("type", &self.type_.as_str())
            .finish_non_exhaustive()
    }
}

fn string_array(
    value: &Value,
    name: &'static str,
) -> Result<Vec<String>, InvalidAuthorizationDetails> {
    let invalid = || InvalidAuthorizationDetails::InvalidField { name };
    value
        .as_array()
        .ok_or_else(invalid)?
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or_else(invalid))
        .collect()
}

impl AuthorizationDetail {
    /// Checks the common fields of RFC 9396 §2.2 only; other members are left to the policy.
    pub fn from_object(object: Map<String, Value>) -> Result<Self, InvalidAuthorizationDetails> {
        let type_ = match object.get("type") {
            None => return Err(InvalidAuthorizationDetails::MissingType),
            Some(Value::String(s)) => AuthorizationDetailType::try_new(s.as_str())?,
            Some(_) => return Err(InvalidAuthorizationDetails::InvalidField { name: "type" }),
        };
        let mut locations = Vec::new();
        if let Some(value) = object.get("locations") {
            for s in string_array(value, "locations")? {
                locations.push(ResourceUri::try_new(s).map_err(|_| {
                    InvalidAuthorizationDetails::InvalidField { name: "locations" }
                })?);
            }
        }
        for name in ["actions", "datatypes", "privileges"] {
            if let Some(value) = object.get(name) {
                string_array(value, name)?;
            }
        }
        if let Some(value) = object.get("identifier")
            && !value.is_string()
        {
            return Err(InvalidAuthorizationDetails::InvalidField { name: "identifier" });
        }
        Ok(Self {
            object,
            type_,
            locations,
        })
    }

    pub fn detail_type(&self) -> &AuthorizationDetailType {
        &self.type_
    }

    pub fn locations(&self) -> &[ResourceUri] {
        &self.locations
    }

    pub fn as_object(&self) -> &Map<String, Value> {
        &self.object
    }
}

/// The elements of an `authorization_details` parameter. Empty means "none".
///
/// `Debug` prints only the types of the elements.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct AuthorizationDetails(Vec<AuthorizationDetail>);

impl fmt::Debug for AuthorizationDetails {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|d| d.type_.as_str()))
            .finish()
    }
}

impl AuthorizationDetails {
    pub const MAX_ELEMENTS: usize = 10;
    pub const MAX_BYTES: usize = 2048;

    /// From the raw parameter value. Rejects an empty array.
    ///
    /// Checks in this order: bytes, JSON, array, empty, element count, each element.
    pub fn parse(raw: &str) -> Result<Self, InvalidAuthorizationDetails> {
        if raw.len() > Self::MAX_BYTES {
            return Err(InvalidAuthorizationDetails::TooLarge);
        }
        let value: Value =
            serde_json::from_str(raw).map_err(|_| InvalidAuthorizationDetails::NotJson)?;
        let Value::Array(items) = value else {
            return Err(InvalidAuthorizationDetails::NotArray);
        };
        if items.is_empty() {
            return Err(InvalidAuthorizationDetails::Empty);
        }
        if items.len() > Self::MAX_ELEMENTS {
            return Err(InvalidAuthorizationDetails::TooManyElements);
        }
        Self::from_items(items)
    }

    /// From stored JSON. The limits are not checked.
    pub fn from_json(value: Value) -> Result<Self, InvalidAuthorizationDetails> {
        match value {
            Value::Array(items) => Self::from_items(items),
            _ => Err(InvalidAuthorizationDetails::NotArray),
        }
    }

    fn from_items(items: Vec<Value>) -> Result<Self, InvalidAuthorizationDetails> {
        items
            .into_iter()
            .map(|item| match item {
                Value::Object(object) => AuthorizationDetail::from_object(object),
                _ => Err(InvalidAuthorizationDetails::NotObject),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    /// A JSON array.
    pub fn to_json(&self) -> Value {
        Value::Array(
            self.0
                .iter()
                .map(|d| Value::Object(d.object.clone()))
                .collect(),
        )
    }

    pub fn none() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &AuthorizationDetail> {
        self.0.iter()
    }

    /// From checked elements (for example the result of narrowing).
    pub fn from_details(details: Vec<AuthorizationDetail>) -> Self {
        Self(details)
    }

    /// The `locations` of all elements, unique, in first-seen order.
    pub fn locations(&self) -> Vec<ResourceUri> {
        let mut out: Vec<ResourceUri> = Vec::new();
        for location in self.0.iter().flat_map(|d| d.locations.iter()) {
            if !out.contains(location) {
                out.push(location.clone());
            }
        }
        out
    }

    /// The types, unique and sorted (for audit).
    pub fn types(&self) -> Vec<&AuthorizationDetailType> {
        let mut out: Vec<&AuthorizationDetailType> = self.0.iter().map(|d| &d.type_).collect();
        out.sort();
        out.dedup();
        out
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn parse(value: Value) -> Result<AuthorizationDetails, InvalidAuthorizationDetails> {
        AuthorizationDetails::parse(&value.to_string())
    }

    fn invalid(name: &'static str) -> InvalidAuthorizationDetails {
        InvalidAuthorizationDetails::InvalidField { name }
    }

    #[test]
    fn type_length_is_1_to_255_bytes() {
        assert!(AuthorizationDetailType::try_new("a").is_ok());
        assert!(AuthorizationDetailType::try_new("a".repeat(255)).is_ok());
        assert_eq!(AuthorizationDetailType::try_new(""), Err(invalid("type")));
        assert_eq!(
            AuthorizationDetailType::try_new("a".repeat(256)),
            Err(invalid("type"))
        );
    }

    #[test]
    fn element_type_rules() {
        assert_eq!(
            parse(json!([{}])),
            Err(InvalidAuthorizationDetails::MissingType)
        );
        assert_eq!(parse(json!([{"type": 1}])), Err(invalid("type")));
        assert_eq!(parse(json!([{"type": ""}])), Err(invalid("type")));
        assert!(parse(json!([{"type": "payment"}])).is_ok());
    }

    #[test]
    fn locations_rules() {
        assert!(parse(json!([{"type": "t", "locations": ["https://rs.example/a"]}])).is_ok());
        for bad in [
            json!("https://rs.example/a"),
            json!([1]),
            json!(["not a uri"]),
            json!(["https://rs.example/a#frag"]),
        ] {
            assert_eq!(
                parse(json!([{"type": "t", "locations": bad}])),
                Err(invalid("locations"))
            );
        }
    }

    #[test]
    fn string_array_fields() {
        for name in ["actions", "datatypes", "privileges"] {
            assert!(parse(json!([{"type": "t", name: ["a", "b"]}])).is_ok());
            assert_eq!(parse(json!([{"type": "t", name: "a"}])), Err(invalid(name)));
            assert_eq!(parse(json!([{"type": "t", name: [1]}])), Err(invalid(name)));
        }
    }

    #[test]
    fn identifier_must_be_string() {
        assert!(parse(json!([{"type": "t", "identifier": "x"}])).is_ok());
        assert_eq!(
            parse(json!([{"type": "t", "identifier": 1}])),
            Err(invalid("identifier"))
        );
    }

    #[test]
    fn other_members_are_not_checked() {
        assert!(parse(json!([{"type": "t", "instructedAmount": {"amount": 1}}])).is_ok());
    }

    #[test]
    fn parse_checks_in_order() {
        // bytes before JSON
        assert_eq!(
            AuthorizationDetails::parse(&"x".repeat(AuthorizationDetails::MAX_BYTES + 1)),
            Err(InvalidAuthorizationDetails::TooLarge)
        );
        assert_eq!(
            AuthorizationDetails::parse(&"x".repeat(AuthorizationDetails::MAX_BYTES)),
            Err(InvalidAuthorizationDetails::NotJson)
        );
        assert_eq!(
            AuthorizationDetails::parse("{}"),
            Err(InvalidAuthorizationDetails::NotArray)
        );
        assert_eq!(
            AuthorizationDetails::parse("[]"),
            Err(InvalidAuthorizationDetails::Empty)
        );
        // element count before element contents
        let eleven = vec![json!(1); AuthorizationDetails::MAX_ELEMENTS + 1];
        assert_eq!(
            parse(Value::Array(eleven)),
            Err(InvalidAuthorizationDetails::TooManyElements)
        );
        let ten = vec![json!({"type": "t"}); AuthorizationDetails::MAX_ELEMENTS];
        assert!(parse(Value::Array(ten)).is_ok());
        assert_eq!(
            parse(json!(["x"])),
            Err(InvalidAuthorizationDetails::NotObject)
        );
    }

    #[test]
    fn json_round_trip() {
        let value = json!([
            {"type": "a", "locations": ["https://rs.example/a"], "extra": {"n": 1}},
            {"type": "b"}
        ]);
        let details = parse(value.clone()).unwrap();
        assert_eq!(details.to_json(), value);
        assert_eq!(
            AuthorizationDetails::from_json(details.to_json()),
            Ok(details)
        );
        assert_eq!(
            AuthorizationDetails::from_json(json!({})),
            Err(InvalidAuthorizationDetails::NotArray)
        );
    }

    #[test]
    fn from_json_does_not_check_limits() {
        let many = vec![json!({"type": "t"}); AuthorizationDetails::MAX_ELEMENTS + 1];
        assert!(AuthorizationDetails::from_json(Value::Array(many)).is_ok());
        assert!(
            AuthorizationDetails::from_json(json!([]))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn none_is_empty() {
        let none = AuthorizationDetails::none();
        assert!(none.is_empty());
        assert_eq!(none.to_json(), json!([]));
    }

    #[test]
    fn locations_are_unique_in_first_seen_order() {
        let details = parse(json!([
            {"type": "a", "locations": ["https://b.example", "https://a.example"]},
            {"type": "b", "locations": ["https://a.example", "https://c.example"]},
            {"type": "c"}
        ]))
        .unwrap();
        let locations = details.locations();
        let got: Vec<&str> = locations.iter().map(|l| l.as_str()).collect();
        assert_eq!(
            got,
            [
                "https://b.example",
                "https://a.example",
                "https://c.example"
            ]
        );
    }

    #[test]
    fn types_are_unique_and_sorted() {
        let details = parse(json!([{"type": "b"}, {"type": "a"}, {"type": "b"}])).unwrap();
        let got: Vec<&str> = details.types().into_iter().map(|t| t.as_str()).collect();
        assert_eq!(got, ["a", "b"]);
    }

    #[test]
    fn debug_prints_only_types() {
        let details = parse(json!([
            {"type": "payment", "identifier": "SECRET-ID", "instructedAmount": {"amount": "SECRET-123"}}
        ]))
        .unwrap();
        let text = format!("{details:?}");
        assert!(text.contains("payment"));
        assert!(!text.contains("SECRET"));
        let element = format!("{:?}", details.iter().next().unwrap());
        assert!(element.contains("payment"));
        assert!(!element.contains("SECRET"));
    }
}
