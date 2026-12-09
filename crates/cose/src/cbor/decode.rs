use super::{CborError, Integer, MAX_DEPTH, Value};

pub(super) fn decode(bytes: &[u8]) -> Result<Value, CborError> {
    let mut decoder = Decoder { rest: bytes };
    let value = decoder.item(0)?;
    if decoder.rest.is_empty() {
        Ok(value)
    } else {
        Err(CborError::TrailingBytes)
    }
}

struct Decoder<'a> {
    rest: &'a [u8],
}

impl<'a> Decoder<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        if n > self.rest.len() {
            return Err(CborError::UnexpectedEnd);
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    /// Reads the argument for additional information 24..=27.
    fn argument(&mut self, info: u8) -> Result<u64, CborError> {
        let len = 1usize << (info - 24);
        let bytes = self.take(len)?;
        Ok(bytes.iter().fold(0u64, |acc, b| acc << 8 | u64::from(*b)))
    }

    /// Converts a declared count of items of at least `unit` bytes each into a `usize`,
    /// failing if the remaining input cannot hold them.
    fn count(&self, n: u64, unit: u64) -> Result<usize, CborError> {
        let needed = u128::from(n) * u128::from(unit);
        if needed > self.rest.len() as u128 {
            return Err(CborError::UnexpectedEnd);
        }
        Ok(n as usize)
    }

    fn item(&mut self, depth: usize) -> Result<Value, CborError> {
        if depth > MAX_DEPTH {
            return Err(CborError::TooDeep);
        }
        let initial = self.take(1)?[0];
        let (major, info) = (initial >> 5, initial & 0x1f);
        if major == 7 {
            return self.simple(info);
        }
        let arg = match info {
            0..=23 => u64::from(info),
            24..=27 => self.argument(info)?,
            28..=30 => return Err(CborError::Malformed("reserved additional information")),
            _ => {
                return Err(match major {
                    2..=5 => CborError::Unsupported("indefinite length"),
                    _ => CborError::Malformed("indefinite length is not allowed here"),
                });
            }
        };
        match major {
            0 => Ok(Value::Integer(Integer(i128::from(arg)))),
            1 => Ok(Value::Integer(Integer(-1 - i128::from(arg)))),
            2 => {
                let len = self.count(arg, 1)?;
                Ok(Value::Bytes(self.take(len)?.to_vec()))
            }
            3 => {
                let len = self.count(arg, 1)?;
                let text = String::from_utf8(self.take(len)?.to_vec())
                    .map_err(|_| CborError::InvalidUtf8)?;
                Ok(Value::Text(text))
            }
            4 => {
                let len = self.count(arg, 1)?;
                let mut items = Vec::with_capacity(len.min(1024));
                for _ in 0..len {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let len = self.count(arg, 2)?;
                let mut entries = Vec::with_capacity(len.min(1024));
                for _ in 0..len {
                    let key = self.item(depth + 1)?;
                    let value = self.item(depth + 1)?;
                    entries.push((key, value));
                }
                check_duplicate_keys(&entries)?;
                Ok(Value::Map(entries))
            }
            _ => Ok(Value::Tag(arg, Box::new(self.item(depth + 1)?))),
        }
    }

    fn simple(&mut self, info: u8) -> Result<Value, CborError> {
        match info {
            20 => Ok(Value::Bool(false)),
            21 => Ok(Value::Bool(true)),
            22 => Ok(Value::Null),
            0..=19 | 23 => Err(CborError::Unsupported("simple value")),
            24 => {
                if self.take(1)?[0] < 32 {
                    Err(CborError::Malformed("simple value below 32 in two bytes"))
                } else {
                    Err(CborError::Unsupported("simple value"))
                }
            }
            25..=27 => {
                self.take(1 << (info - 24))?;
                Err(CborError::Unsupported("floating-point number"))
            }
            28..=30 => Err(CborError::Malformed("reserved additional information")),
            _ => Err(CborError::Malformed(
                "break outside an indefinite-length item",
            )),
        }
    }
}

/// Fails if two keys of the map have the same deterministic encoding.
fn check_duplicate_keys(entries: &[(Value, Value)]) -> Result<(), CborError> {
    let mut keys = entries
        .iter()
        .map(|(k, _)| k.to_vec())
        .collect::<Result<Vec<_>, _>>()?;
    keys.sort();
    if keys.windows(2).any(|w| w[0] == w[1]) {
        return Err(CborError::DuplicateKey);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(arrays: usize) -> Vec<u8> {
        let mut bytes = vec![0x81; arrays];
        bytes.push(0x00);
        bytes
    }

    #[test]
    fn depth_32_is_accepted_and_33_is_not() {
        assert!(decode(&nested(MAX_DEPTH)).is_ok());
        assert_eq!(decode(&nested(MAX_DEPTH + 1)), Err(CborError::TooDeep));
    }

    #[test]
    fn tags_and_maps_count_towards_depth() {
        // 32 tags around 0 is fine, 33 is too deep.
        let tags = |n: usize| [vec![0xc1; n], vec![0x00]].concat();
        assert!(decode(&tags(MAX_DEPTH)).is_ok());
        assert_eq!(decode(&tags(MAX_DEPTH + 1)), Err(CborError::TooDeep));
        // A map value counts the same as an array element.
        let maps = |n: usize| [[0xa1, 0x00].repeat(n), vec![0x00]].concat();
        assert!(decode(&maps(MAX_DEPTH)).is_ok());
        assert_eq!(decode(&maps(MAX_DEPTH + 1)), Err(CborError::TooDeep));
    }

    #[test]
    fn declared_counts_are_checked_before_allocating() {
        // Array of 2^64 - 1 items, map of 2^64 - 1 entries, 4 GiB byte string.
        for bytes in [
            &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
            &[0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0x5a, 0xff, 0xff, 0xff, 0xff],
        ] {
            assert_eq!(decode(bytes), Err(CborError::UnexpectedEnd));
        }
        // A map needs two bytes per entry.
        assert_eq!(decode(&[0xa1, 0x00]), Err(CborError::UnexpectedEnd));
    }
}
