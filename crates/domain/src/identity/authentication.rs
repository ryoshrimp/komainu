//! How and when a resource owner authenticated (`auth_time`, `acr`, `amr`).

use ddd_toolkit::ValueObject;
use time::OffsetDateTime;

use crate::error::DomainError;

/// 1-255 characters of %x21, %x23-5B or %x5D-7E (no space, `"` or `\`).
#[derive(ValueObject, PartialOrd, Ord)]
#[value_object(validate = validate_acr, error = DomainError)]
pub struct Acr(String);

fn validate_acr(value: &Acr) -> Result<(), DomainError> {
    validate_reference(&value.0, 255, "acr", "length must be 1 to 255")
}

/// An authentication method reference: 1-64 characters of the same set as [`Acr`].
/// Not limited to the values registered by RFC 8176.
#[derive(ValueObject, PartialOrd, Ord)]
#[value_object(validate = validate_amr, error = DomainError)]
pub struct Amr(String);

fn validate_amr(value: &Amr) -> Result<(), DomainError> {
    validate_reference(&value.0, 64, "amr", "length must be 1 to 64")
}

fn validate_reference(
    s: &str,
    max: usize,
    field: &'static str,
    length_reason: &'static str,
) -> Result<(), DomainError> {
    // Every allowed character is one byte, so the byte length is the character count.
    if s.is_empty() || s.len() > max {
        return Err(DomainError::invalid(field, length_reason));
    }
    if !s
        .bytes()
        .all(|c| matches!(c, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
    {
        return Err(DomainError::invalid(field, "invalid character"));
    }
    Ok(())
}

impl Acr {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Amr {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The authentication of a resource owner, as the authenticating party reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationContext {
    auth_time: OffsetDateTime,
    acr: Option<Acr>,
    amr: Vec<Amr>,
}

impl AuthenticationContext {
    /// The largest number of `amr` values.
    const MAX_AMR: usize = 10;

    /// `amr` has 0 to 10 values without duplicates; their order is kept.
    pub fn try_new(
        auth_time: OffsetDateTime,
        acr: Option<Acr>,
        amr: Vec<Amr>,
    ) -> Result<Self, DomainError> {
        if amr.len() > Self::MAX_AMR {
            return Err(DomainError::invalid("amr", "too many values"));
        }
        if amr.iter().enumerate().any(|(i, v)| amr[..i].contains(v)) {
            return Err(DomainError::invalid("amr", "duplicate value"));
        }
        Ok(Self {
            auth_time,
            acr,
            amr,
        })
    }

    /// When the resource owner authenticated.
    pub fn auth_time(&self) -> OffsetDateTime {
        self.auth_time
    }

    /// The authentication context class reference.
    pub fn acr(&self) -> Option<&Acr> {
        self.acr.as_ref()
    }

    /// The authentication methods, in the order they were reported.
    pub fn amr(&self) -> &[Amr] {
        &self.amr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amr(n: usize) -> Vec<Amr> {
        (0..n)
            .map(|i| Amr::try_new(format!("m{i}")).unwrap())
            .collect()
    }

    #[test]
    fn acr_and_amr_characters_and_lengths() {
        assert!(Acr::try_new("a".repeat(255)).is_ok());
        assert!(Acr::try_new("a".repeat(256)).is_err());
        assert!(Amr::try_new("a".repeat(64)).is_ok());
        assert!(Amr::try_new("a".repeat(65)).is_err());
        for bad in ["", "a b", "a\"b", "a\\b", "a\u{7f}", "é"] {
            assert!(Acr::try_new(bad.to_owned()).is_err(), "{bad:?}");
            assert!(Amr::try_new(bad.to_owned()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn amr_is_at_most_ten_unique_values() {
        let t = OffsetDateTime::UNIX_EPOCH;
        assert_eq!(
            AuthenticationContext::try_new(t, None, amr(10))
                .unwrap()
                .amr(),
            amr(10)
        );
        assert!(AuthenticationContext::try_new(t, None, amr(11)).is_err());
        let twice = [amr(1), amr(1)].concat();
        assert!(AuthenticationContext::try_new(t, None, twice).is_err());
    }
}
