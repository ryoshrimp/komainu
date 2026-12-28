//! Component identifiers (RFC 9421 §2).

use std::fmt;

use sfv::{BareItem, Item, ListEntry, Parameters};

use super::error::{ConfigError, SignatureError};

/// The derived components this crate supports.
pub(crate) const DERIVED: [&str; 8] = [
    "@method",
    "@target-uri",
    "@authority",
    "@scheme",
    "@request-target",
    "@path",
    "@query",
    "@status",
];

/// A signature algorithm of RFC 9421 §3.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureAlgorithm {
    /// `ecdsa-p256-sha256` (§3.3.4): ECDSA P-256 with SHA-256, the 64-byte `r || s` form.
    EcdsaP256Sha256,
}

impl SignatureAlgorithm {
    /// `"ecdsa-p256-sha256"`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EcdsaP256Sha256 => "ecdsa-p256-sha256",
        }
    }
}

/// A component identifier (RFC 9421 §2): a name and its parameters, in the order they were
/// added or received.
#[derive(Debug, Clone)]
pub struct ComponentId {
    name: String,
    params: Parameters,
}

/// Two identifiers are equal when the names are equal and they have the same parameters with
/// the same values, in any order.
impl PartialEq for ComponentId {
    fn eq(&self, other: &Self) -> bool {
        // `IndexMap` equality ignores the order.
        self.name == other.name && self.params == other.params
    }
}

impl Eq for ComponentId {}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c)
}

fn string_item(value: &str) -> Option<BareItem> {
    sfv::String::from_string(value.to_owned())
        .ok()
        .map(BareItem::String)
}

impl ComponentId {
    /// `name` is a derived component (`@method`, `@target-uri`, `@authority`, `@scheme`,
    /// `@request-target`, `@path`, `@query`, `@status`) or a field name. A field name is
    /// lower-cased.
    ///
    /// # Errors
    /// `ConfigError::InvalidComponent` for an empty name, a field name with characters outside
    /// RFC 9110 `token`, or a name starting with `@` that is not in the list above
    /// (`@query-param` included).
    pub fn new(name: &str) -> Result<Self, ConfigError> {
        if name.is_empty() {
            return Err(ConfigError::InvalidComponent("empty name"));
        }
        let name = if name.starts_with('@') {
            if !DERIVED.contains(&name) {
                return Err(ConfigError::InvalidComponent(
                    "unsupported derived component",
                ));
            }
            name.to_owned()
        } else {
            if !name.chars().all(is_token_char) {
                return Err(ConfigError::InvalidComponent("invalid field name"));
            }
            name.to_ascii_lowercase()
        };
        Ok(Self {
            name,
            params: Parameters::new(),
        })
    }

    fn is_field(&self) -> bool {
        !self.name.starts_with('@')
    }

    fn has(&self, param: &str) -> bool {
        self.params.contains_key(param)
    }

    fn set(mut self, param: &sfv::KeyRef, value: BareItem) -> Self {
        self.params.insert(param.to_owned(), value);
        self
    }

    /// Adds `sf` (§2.1.1). Only for a field.
    ///
    /// # Errors
    /// `ConfigError::InvalidComponent` for a derived component, or with `bs`.
    pub fn sf(self) -> Result<Self, ConfigError> {
        if !self.is_field() {
            return Err(ConfigError::InvalidComponent("sf is only for fields"));
        }
        if self.has("bs") {
            return Err(ConfigError::InvalidComponent("bs cannot be used with sf"));
        }
        Ok(self.set(sfv::key_ref("sf"), BareItem::Boolean(true)))
    }

    /// Adds `key="<member>"` (§2.1.2). Only for a field; `member` must be an sf-key.
    ///
    /// # Errors
    /// `ConfigError::InvalidComponent` for a derived component, a `member` that is not an
    /// sf-key, or with `bs`.
    pub fn key(self, member: &str) -> Result<Self, ConfigError> {
        if !self.is_field() {
            return Err(ConfigError::InvalidComponent("key is only for fields"));
        }
        if self.has("bs") {
            return Err(ConfigError::InvalidComponent("bs cannot be used with key"));
        }
        if sfv::KeyRef::from_str(member).is_err() {
            return Err(ConfigError::InvalidComponent("key member is not an sf-key"));
        }
        let value = string_item(member)
            .ok_or(ConfigError::InvalidComponent("key member is not an sf-key"))?;
        Ok(self.set(sfv::key_ref("key"), value))
    }

    /// Adds `bs` (§2.1.3). Only for a field, not with `sf` or `key`.
    ///
    /// # Errors
    /// `ConfigError::InvalidComponent` for a derived component, or with `sf` or `key`.
    pub fn bs(self) -> Result<Self, ConfigError> {
        if !self.is_field() {
            return Err(ConfigError::InvalidComponent("bs is only for fields"));
        }
        if self.has("sf") || self.has("key") {
            return Err(ConfigError::InvalidComponent(
                "bs cannot be used with sf or key",
            ));
        }
        Ok(self.set(sfv::key_ref("bs"), BareItem::Boolean(true)))
    }

    /// Adds `req` (§2.4).
    pub fn req(self) -> Self {
        self.set(sfv::key_ref("req"), BareItem::Boolean(true))
    }

    /// The name, such as `@method` or `content-digest`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether it has `req`.
    pub fn is_req(&self) -> bool {
        self.has("req")
    }

    pub(crate) fn is_derived(&self) -> bool {
        !self.is_field()
    }

    pub(crate) fn has_sf(&self) -> bool {
        self.has("sf")
    }

    pub(crate) fn has_bs(&self) -> bool {
        self.has("bs")
    }

    /// The `key` member, if the identifier has `key`.
    pub(crate) fn key_member(&self) -> Option<&str> {
        self.params
            .get("key")
            .and_then(BareItem::as_string)
            .map(sfv::StringRef::as_str)
    }

    /// Builds an identifier from an item of a received `Signature-Input` (RFC 9421 §2.1: names
    /// are lower case, and only `sf`, `key`, `bs`, `req` and `tr` are parameters).
    pub(crate) fn from_received(item: &Item) -> Result<Self, SignatureError> {
        const MALFORMED: SignatureError = SignatureError::Malformed("component");
        let name = item.bare_item.as_string().ok_or(MALFORMED)?.as_str();
        if name.is_empty() || name.chars().any(|c| c.is_ascii_uppercase()) {
            return Err(MALFORMED);
        }
        let id = Self {
            name: name.to_owned(),
            params: item.params.clone(),
        };
        if name.starts_with('@') {
            // `@query-param` and every other name outside the table.
            if !DERIVED.contains(&name) {
                return Err(SignatureError::UnsupportedComponent(id.to_string()));
            }
        } else if !name.chars().all(is_token_char) {
            return Err(MALFORMED);
        }
        for (key, value) in &item.params {
            match key.as_str() {
                "key" if value.as_string().is_some() => {}
                "sf" | "bs" | "req" | "tr" if value.as_boolean() == Some(true) => {}
                _ => return Err(MALFORMED),
            }
        }
        if id.has("tr") {
            return Err(SignatureError::UnsupportedComponent(id.to_string()));
        }
        if id.is_derived() && (id.has("sf") || id.has("key") || id.has("bs")) {
            return Err(SignatureError::UnsupportedComponent(id.to_string()));
        }
        if id.has("bs") && (id.has("sf") || id.has("key")) {
            return Err(MALFORMED);
        }
        Ok(id)
    }

    /// The identifier as an `sfv` item (a String with the parameters).
    /// Row 5 for a request: `req`, `@status` and `sf` or `key` on a field that is not a
    /// Dictionary cannot be used in a request signature.
    pub(crate) fn check_request_context(&self) -> Result<(), SignatureError> {
        let dictionary_param = self.has("sf") || self.has("key");
        let not_dictionary = dictionary_param
            && !self.is_derived()
            && !crate::http_signatures::fields::DICTIONARY_FIELDS.contains(&self.name());
        if self.is_req() || self.name == "@status" || not_dictionary {
            return Err(SignatureError::UnsupportedComponent(self.to_string()));
        }
        Ok(())
    }

    pub(crate) fn to_item(&self) -> Item {
        // `name` is visible ASCII by construction.
        let bare = string_item(&self.name).unwrap_or_else(|| BareItem::String(Default::default()));
        Item::with_params(bare, self.params.clone())
    }
}

/// Serializes one list member (an Item or an Inner List) in the canonical form of RFC 9651.
pub(crate) fn serialize_entry(entry: &ListEntry) -> String {
    let mut serializer = sfv::ListSerializer::new();
    serializer.members(std::iter::once(entry));
    serializer
        .finish()
        .expect("a list with one member serializes")
}

/// The serialized form used in `Signature-Input` and the signature base, such as
/// `"@method"` or `"signature";req;key="sig1"`. Parameters are in the order they were added
/// (`ComponentId::new("signature")?.req().key("sig1")?` gives the example) or received.
impl fmt::Display for ComponentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&serialize_entry(&ListEntry::Item(self.to_item())))
    }
}

#[cfg(test)]
mod tests {
    use sfv::{Dictionary, KeyRef, ListEntry, Parser};

    use super::*;

    // The three sfv operations that the signature code relies on (design §3.1).
    #[test]
    fn sfv_inner_list_reserializes() {
        let text = "(\"@method\" \"@path\");created=1;keyid=\"k\"";
        let dict: Dictionary = Parser::new(&format!("sig={text}")).parse().unwrap();
        let entry = dict.get("sig").unwrap();
        assert!(matches!(entry, ListEntry::InnerList(_)));
        assert_eq!(serialize_entry(entry), text);
    }

    #[test]
    fn sfv_dictionary_member_value_serializes() {
        let dict: Dictionary = Parser::new("a=1, b=:AQ==:;p").parse().unwrap();
        assert_eq!(serialize_entry(dict.get("b").unwrap()), ":AQ==:;p");
    }

    #[test]
    fn sfv_key_check() {
        assert!(KeyRef::from_str("Sig").is_err());
        assert!(KeyRef::from_str("sig-1").is_ok());
    }

    #[test]
    fn new_validates_names() {
        assert_eq!(
            ComponentId::new("@foo"),
            Err(ConfigError::InvalidComponent(
                "unsupported derived component"
            ))
        );
        assert!(matches!(
            ComponentId::new("@query-param"),
            Err(ConfigError::InvalidComponent(_))
        ));
        assert!(matches!(
            ComponentId::new(""),
            Err(ConfigError::InvalidComponent(_))
        ));
        assert!(matches!(
            ComponentId::new("bad name"),
            Err(ConfigError::InvalidComponent(_))
        ));
        assert_eq!(
            ComponentId::new("Content-Digest").unwrap().name(),
            "content-digest"
        );
        for name in DERIVED {
            assert_eq!(ComponentId::new(name).unwrap().name(), name);
        }
    }

    #[test]
    fn parameters_are_checked() {
        assert!(matches!(
            ComponentId::new("@method").unwrap().sf(),
            Err(ConfigError::InvalidComponent(_))
        ));
        assert!(ComponentId::new("@method").unwrap().key("a").is_err());
        assert!(ComponentId::new("@method").unwrap().bs().is_err());
        assert!(ComponentId::new("x").unwrap().key("A").is_err());
        assert!(ComponentId::new("x").unwrap().sf().unwrap().bs().is_err());
        assert!(ComponentId::new("x").unwrap().bs().unwrap().sf().is_err());
        assert!(
            ComponentId::new("x")
                .unwrap()
                .bs()
                .unwrap()
                .key("a")
                .is_err()
        );
    }

    #[test]
    fn display_and_equality() {
        let id = ComponentId::new("signature")
            .unwrap()
            .req()
            .key("sig1")
            .unwrap();
        assert_eq!(id.to_string(), "\"signature\";req;key=\"sig1\"");
        assert!(id.is_req());
        let other = ComponentId::new("signature")
            .unwrap()
            .key("sig1")
            .unwrap()
            .req();
        assert_eq!(other.to_string(), "\"signature\";key=\"sig1\";req");
        assert_eq!(id, other);
        assert_ne!(id, ComponentId::new("signature").unwrap().req());
        assert_eq!(
            ComponentId::new("@method").unwrap().to_string(),
            "\"@method\""
        );
        assert_eq!(
            ComponentId::new("X-A").unwrap().sf().unwrap().to_string(),
            "\"x-a\";sf"
        );
    }

    fn received(text: &str) -> Result<ComponentId, SignatureError> {
        let list: sfv::List = Parser::new(text).parse().unwrap();
        let ListEntry::Item(item) = &list[0] else {
            panic!("not an item")
        };
        ComponentId::from_received(item)
    }

    #[test]
    fn received_identifiers() {
        assert_eq!(received("\"@method\"").unwrap().name(), "@method");
        assert_eq!(
            received("\"content-digest\";key=\"sha-256\"").unwrap(),
            ComponentId::new("content-digest")
                .unwrap()
                .key("sha-256")
                .unwrap()
        );
        assert_eq!(
            received("\"Content-Digest\""),
            Err(SignatureError::Malformed("component"))
        );
        assert!(matches!(
            received("\"@query-param\";name=\"a\""),
            Err(SignatureError::UnsupportedComponent(_))
        ));
        assert!(matches!(
            received("\"@foo\""),
            Err(SignatureError::UnsupportedComponent(_))
        ));
        assert!(matches!(
            received("\"x\";tr"),
            Err(SignatureError::UnsupportedComponent(_))
        ));
        assert!(matches!(
            received("\"@method\";sf"),
            Err(SignatureError::UnsupportedComponent(_))
        ));
        for bad in [
            "\"x\";foo",
            "\"x\";req=?0",
            "\"x\";key=tok",
            "\"x\";sf=1",
            "\"x\";bs;sf",
            "x",
            "\"\"",
            "\"bad name\"",
        ] {
            assert_eq!(
                received(bad),
                Err(SignatureError::Malformed("component")),
                "{bad}"
            );
        }
    }
}
