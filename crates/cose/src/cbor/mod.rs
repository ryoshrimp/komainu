//! CBOR (RFC 8949): a value type, deterministic encoding and strict decoding.
//!
//! Only what komainu needs is supported: integers, byte and text strings, arrays, maps, tags,
//! booleans and `null`. Floating-point numbers, `undefined`, other simple values and
//! indefinite-length items are rejected when decoding.

mod decode;
mod encode;

/// The deepest nesting of arrays, maps and tags that `Value::from_slice` accepts.
pub const MAX_DEPTH: usize = 32;

/// The CBOR tag for an encoded CBOR data item (RFC 8949 §3.4.5.1).
pub const ENCODED_CBOR_TAG: u64 = 24;

/// A CBOR integer: `-2^64 ..= 2^64 - 1` (major types 0 and 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Integer(i128);

impl Integer {
    /// The value as `i128`.
    pub const fn get(self) -> i128 {
        self.0
    }

    /// The value as `i64`, if it fits.
    pub fn as_i64(self) -> Option<i64> {
        i64::try_from(self.0).ok()
    }

    /// The value as `u64`, if it fits.
    pub fn as_u64(self) -> Option<u64> {
        u64::try_from(self.0).ok()
    }
}

macro_rules! integer_from {
    ($($t:ty),*) => {$(
        impl From<$t> for Integer {
            fn from(n: $t) -> Self {
                Integer(i128::from(n))
            }
        }
    )*};
}
integer_from!(u8, u16, u32, u64, i8, i16, i32, i64);

impl TryFrom<i128> for Integer {
    type Error = CborError;

    fn try_from(n: i128) -> Result<Self, CborError> {
        if (-(1i128 << 64)..(1i128 << 64)).contains(&n) {
            Ok(Integer(n))
        } else {
            Err(CborError::IntegerOutOfRange)
        }
    }
}

/// A CBOR data item, limited to what this crate supports: no floating-point numbers,
/// no `undefined` and no other simple values.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value {
    /// Major types 0 and 1.
    Integer(Integer),
    /// Major type 2.
    Bytes(Vec<u8>),
    /// Major type 3. Always valid UTF-8.
    Text(String),
    /// Major type 4.
    Array(Vec<Value>),
    /// Major type 5, in insertion order. `to_vec` sorts the keys.
    Map(Vec<(Value, Value)>),
    /// Major type 6: tag number and content.
    Tag(u64, Box<Value>),
    /// `false` or `true` (simple values 20 and 21).
    Bool(bool),
    /// `null` (simple value 22).
    Null,
}

impl Value {
    /// Encodes with Core Deterministic Encoding (RFC 8949 §4.2.1): shortest heads,
    /// definite lengths, map keys sorted by their encoded bytes.
    ///
    /// Fails with [`CborError::DuplicateKey`] if a map has two keys with the same encoding.
    pub fn to_vec(&self) -> Result<Vec<u8>, CborError> {
        let mut out = Vec::new();
        encode::encode(self, &mut out)?;
        Ok(out)
    }

    /// Decodes exactly one data item that fills `bytes`.
    ///
    /// Non-shortest heads and map keys that are not in deterministic order are accepted.
    /// Trailing bytes, floating-point numbers, simple values other than `false`, `true` and
    /// `null`, indefinite lengths, invalid UTF-8, duplicate map keys (compared by their encoded
    /// bytes) and nesting deeper than [`MAX_DEPTH`] are rejected.
    pub fn from_slice(bytes: &[u8]) -> Result<Value, CborError> {
        decode::decode(bytes)
    }

    /// `24(h'<value encoded>')`: the value as an encoded CBOR data item (tag 24).
    pub fn embed(value: &Value) -> Result<Value, CborError> {
        Ok(Value::Tag(
            ENCODED_CBOR_TAG,
            Box::new(Value::Bytes(value.to_vec()?)),
        ))
    }

    /// The inverse of [`Value::embed`].
    ///
    /// Fails with [`CborError::NotEmbeddedCbor`] unless this is tag 24 around a byte string, and
    /// with the decoding error if the byte string is not a single valid data item.
    pub fn unembed(&self) -> Result<Value, CborError> {
        match self {
            Value::Tag(ENCODED_CBOR_TAG, inner) => match inner.as_ref() {
                Value::Bytes(bytes) => Value::from_slice(bytes),
                _ => Err(CborError::NotEmbeddedCbor),
            },
            _ => Err(CborError::NotEmbeddedCbor),
        }
    }

    /// `Some` if this is an integer.
    pub fn as_integer(&self) -> Option<Integer> {
        match self {
            Value::Integer(n) => Some(*n),
            _ => None,
        }
    }

    /// `Some` if this is a byte string.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// `Some` if this is a text string.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }

    /// `Some` if this is an array.
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }

    /// `Some` if this is a map.
    pub fn as_map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Value::Map(m) => Some(m),
            _ => None,
        }
    }

    /// `Some` if this is a boolean.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Whether this is `null`.
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    /// The value for `key` in a map (the first match); `None` if this is not a map.
    pub fn get(&self, key: &Value) -> Option<&Value> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
}

impl From<Integer> for Value {
    fn from(n: Integer) -> Self {
        Value::Integer(n)
    }
}

macro_rules! value_from_int {
    ($($t:ty),*) => {$(
        impl From<$t> for Value {
            fn from(n: $t) -> Self {
                Value::Integer(Integer::from(n))
            }
        }
    )*};
}
value_from_int!(i64, u64, i32, u32);

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::Text(s.to_owned())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::Text(s)
    }
}

impl From<Vec<u8>> for Value {
    fn from(b: Vec<u8>) -> Self {
        Value::Bytes(b)
    }
}

impl From<&[u8]> for Value {
    fn from(b: &[u8]) -> Self {
        Value::Bytes(b.to_vec())
    }
}

impl From<Vec<Value>> for Value {
    fn from(a: Vec<Value>) -> Self {
        Value::Array(a)
    }
}

/// Errors from encoding or decoding CBOR.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CborError {
    /// The input ended inside a data item, or a declared length exceeds the remaining input.
    #[error("unexpected end of input")]
    UnexpectedEnd,
    /// There are bytes after the data item.
    #[error("bytes after the data item")]
    TrailingBytes,
    /// The input is not well-formed CBOR.
    #[error("malformed CBOR: {0}")]
    Malformed(&'static str),
    /// The input is well-formed CBOR that this crate does not support.
    #[error("unsupported CBOR: {0}")]
    Unsupported(&'static str),
    /// A text string is not valid UTF-8.
    #[error("text is not valid UTF-8")]
    InvalidUtf8,
    /// A map has two keys with the same encoding.
    #[error("duplicate map key")]
    DuplicateKey,
    /// Arrays, maps and tags are nested deeper than [`MAX_DEPTH`].
    #[error("nested deeper than {MAX_DEPTH}")]
    TooDeep,
    /// An integer is outside `-2^64 ..= 2^64 - 1`.
    #[error("integer out of the CBOR range")]
    IntegerOutOfRange,
    /// The value is not tag 24 around a byte string.
    #[error("not an encoded CBOR data item (tag 24 with a byte string)")]
    NotEmbeddedCbor,
}
