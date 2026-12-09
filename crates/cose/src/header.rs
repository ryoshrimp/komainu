//! COSE header maps (RFC 9052 §3).

use komainu_jose::CertificateChain;

use crate::algorithm::Algorithm;
use crate::cbor::Value;
use crate::error::CoseError;

/// Header labels defined by RFC 9052 §3.1, RFC 9360 and RFC 9596 that this crate uses.
pub mod label {
    /// `alg`
    pub const ALG: i64 = 1;
    /// `crit`
    pub const CRIT: i64 = 2;
    /// `content type`
    pub const CONTENT_TYPE: i64 = 3;
    /// `kid`
    pub const KID: i64 = 4;
    /// `type` (RFC 9596)
    pub const TYP: i64 = 16;
    /// `x5chain` (RFC 9360)
    pub const X5CHAIN: i64 = 33;
}

/// A header label: an integer or a text string (RFC 9052 §3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Label {
    /// An integer label.
    Int(i64),
    /// A text label.
    Text(String),
}

impl From<i64> for Label {
    fn from(n: i64) -> Self {
        Label::Int(n)
    }
}

impl From<&str> for Label {
    fn from(s: &str) -> Self {
        Label::Text(s.to_owned())
    }
}

impl From<String> for Label {
    fn from(s: String) -> Self {
        Label::Text(s)
    }
}

impl Label {
    fn to_value(&self) -> Value {
        match self {
            Label::Int(n) => Value::from(*n),
            Label::Text(s) => Value::from(s.as_str()),
        }
    }

    fn from_value(value: &Value) -> Result<Self, CoseError> {
        match value {
            Value::Integer(n) => n
                .as_i64()
                .map(Label::Int)
                .ok_or(CoseError::Malformed("header label")),
            Value::Text(s) => Ok(Label::Text(s.clone())),
            _ => Err(CoseError::Malformed("header label")),
        }
    }
}

/// A header map (RFC 9052 §3) in insertion order. Each label appears at most once.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeaderMap {
    entries: Vec<(Label, Value)>,
}

impl HeaderMap {
    /// An empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets `label` to `value`, replacing and returning any earlier value.
    pub fn insert(&mut self, label: impl Into<Label>, value: Value) -> Option<Value> {
        let label = label.into();
        match self.entries.iter_mut().find(|(l, _)| *l == label) {
            Some((_, v)) => Some(std::mem::replace(v, value)),
            None => {
                self.entries.push((label, value));
                None
            }
        }
    }

    /// The value of `label`.
    pub fn get(&self, label: &Label) -> Option<&Value> {
        self.entries
            .iter()
            .find(|(l, _)| l == label)
            .map(|(_, v)| v)
    }

    /// Removes `label`, returning its value.
    pub fn remove(&mut self, label: &Label) -> Option<Value> {
        let index = self.entries.iter().position(|(l, _)| l == label)?;
        Some(self.entries.remove(index).1)
    }

    /// The entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&Label, &Value)> {
        self.entries.iter().map(|(l, v)| (l, v))
    }

    /// The number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` if there are no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `alg`. `Ok(None)` if absent; `Err(UnsupportedAlgorithm)` if not an integer or not
    /// a supported value.
    pub fn algorithm(&self) -> Result<Option<Algorithm>, CoseError> {
        let Some(value) = self.get(&Label::Int(label::ALG)) else {
            return Ok(None);
        };
        value
            .as_integer()
            .and_then(|n| n.as_i64())
            .and_then(Algorithm::from_value)
            .map(Some)
            .ok_or(CoseError::UnsupportedAlgorithm)
    }

    /// Sets `kid` (a byte string).
    pub fn set_kid(&mut self, kid: impl Into<Vec<u8>>) {
        self.insert(label::KID, Value::Bytes(kid.into()));
    }

    /// `kid`. `None` if absent or not a byte string.
    pub fn kid(&self) -> Option<&[u8]> {
        self.get(&Label::Int(label::KID))?.as_bytes()
    }

    /// Sets `x5chain`: one certificate as a byte string, more as an array of byte strings
    /// (RFC 9360 §2).
    pub fn set_x5chain(&mut self, chain: &CertificateChain) {
        let certificates = chain.certificates();
        let value = match certificates {
            [only] => Value::Bytes(only.clone()),
            _ => Value::Array(certificates.iter().cloned().map(Value::Bytes).collect()),
        };
        self.insert(label::X5CHAIN, value);
    }

    /// `x5chain`: a byte string, or an array of one or more byte strings.
    /// `Err(InvalidHeader)` for another shape (including an empty array),
    /// `Err(Jose(..))` if a certificate cannot be read.
    pub fn x5chain(&self) -> Result<Option<CertificateChain>, CoseError> {
        let Some(value) = self.get(&Label::Int(label::X5CHAIN)) else {
            return Ok(None);
        };
        const INVALID: CoseError = CoseError::InvalidHeader("x5chain");
        let certificates: Vec<&[u8]> = match value {
            Value::Bytes(b) => vec![b],
            Value::Array(items) if !items.is_empty() => items
                .iter()
                .map(|item| item.as_bytes().ok_or(INVALID))
                .collect::<Result<_, _>>()?,
            _ => return Err(INVALID),
        };
        Ok(Some(CertificateChain::from_der(certificates)?))
    }

    /// The map as a CBOR value.
    pub fn to_value(&self) -> Value {
        Value::Map(
            self.entries
                .iter()
                .map(|(l, v)| (l.to_value(), v.clone()))
                .collect(),
        )
    }

    /// Reads the entries of a decoded header map. Labels must be integers (fitting `i64`) or
    /// text, and must not repeat.
    pub(crate) fn from_entries(entries: &[(Value, Value)]) -> Result<Self, CoseError> {
        let mut map = HeaderMap::new();
        for (key, value) in entries {
            let label = Label::from_value(key)?;
            if map.insert(label, value.clone()).is_some() {
                return Err(crate::cbor::CborError::DuplicateKey.into());
            }
        }
        Ok(map)
    }
}
