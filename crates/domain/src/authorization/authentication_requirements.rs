//! What an authorization request asks of the authentication of the resource owner
//! (OpenID Connect Core 1.0 §3.1.2.1, RFC 9470).

use std::fmt;
use std::str::FromStr;

use crate::Acr;
use crate::error::DomainError;

/// `max_age`: 0 to 2147483647 seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaxAge(u32);

impl MaxAge {
    /// The largest accepted number of seconds.
    pub const MAX_SECONDS: u32 = 2_147_483_647;

    pub fn try_new(seconds: u32) -> Result<Self, DomainError> {
        if seconds > Self::MAX_SECONDS {
            return Err(DomainError::invalid("max_age", "too large"));
        }
        Ok(Self(seconds))
    }

    pub fn as_seconds(&self) -> u32 {
        self.0
    }
}

/// The `prompt` values the server interprets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prompt {
    None,
    Login,
}

impl Prompt {
    /// The string stored in databases and exchanged in wire formats.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Login => "login",
        }
    }
}

impl FromStr for Prompt {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "none" => Ok(Self::None),
            "login" => Ok(Self::Login),
            _ => Err(DomainError::invalid("prompt", "unknown value")),
        }
    }
}

/// `login_hint`: 1-255 characters without control characters. It is personal data, so
/// `Debug` does not print it.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginHint(String);

impl LoginHint {
    pub fn try_new(value: String) -> Result<Self, DomainError> {
        if !(1..=255).contains(&value.chars().count()) {
            return Err(DomainError::invalid(
                "login_hint",
                "length must be 1 to 255",
            ));
        }
        if value.chars().any(char::is_control) {
            return Err(DomainError::invalid("login_hint", "control character"));
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for LoginHint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LoginHint([REDACTED])")
    }
}

/// The authentication parameters of an authorization request. The default asks for
/// nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthenticationRequirements {
    pub max_age: Option<MaxAge>,
    /// In the requested order; only the first of duplicates is kept.
    pub acr_values: Vec<Acr>,
    /// Without duplicates; `Prompt::None`, if present, is the only value.
    pub prompt: Vec<Prompt>,
    pub login_hint: Option<LoginHint>,
}

impl AuthenticationRequirements {
    /// `prompt=none`: no screen may be shown.
    pub fn is_silent(&self) -> bool {
        self.prompt.contains(&Prompt::None)
    }

    /// `prompt=login`: the user must sign in again.
    pub fn requires_login(&self) -> bool {
        self.prompt.contains(&Prompt::Login)
    }

    /// `prompt=login` or `max_age`: the request cares how recent the sign-in is.
    pub fn reauthenticate(&self) -> bool {
        self.requires_login() || self.max_age.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_age_and_login_hint_bounds() {
        assert_eq!(MaxAge::try_new(0).unwrap().as_seconds(), 0);
        assert!(MaxAge::try_new(MaxAge::MAX_SECONDS).is_ok());
        assert!(MaxAge::try_new(MaxAge::MAX_SECONDS + 1).is_err());
        assert!(LoginHint::try_new("é".repeat(255)).is_ok());
        for bad in [String::new(), "a".repeat(256), "a\nb".to_owned()] {
            assert!(LoginHint::try_new(bad).is_err());
        }
        let hint = LoginHint::try_new("alice@example.com".to_owned()).unwrap();
        assert_eq!(format!("{hint:?}"), "LoginHint([REDACTED])");
    }

    #[test]
    fn prompt_round_trips_and_drives_the_flags() {
        for prompt in [Prompt::None, Prompt::Login] {
            assert_eq!(prompt.as_str().parse::<Prompt>(), Ok(prompt));
        }
        assert!("consent".parse::<Prompt>().is_err());
        let mut requirements = AuthenticationRequirements::default();
        assert!(!requirements.reauthenticate());
        requirements.max_age = Some(MaxAge::try_new(0).unwrap());
        assert!(requirements.reauthenticate());
        requirements.max_age = None;
        requirements.prompt = vec![Prompt::Login];
        assert!(requirements.requires_login() && requirements.reauthenticate());
        requirements.prompt = vec![Prompt::None];
        assert!(requirements.is_silent() && !requirements.reauthenticate());
    }
}
