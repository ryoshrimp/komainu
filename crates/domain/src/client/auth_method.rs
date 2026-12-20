use std::net::IpAddr;
use std::str::FromStr;

use super::kinds::ExtensionName;
use crate::error::DomainError;

/// How the client authenticates at the token endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TokenEndpointAuthMethod {
    ClientSecretBasic,
    ClientSecretPost,
    None,
    /// RFC 7523 §2.2.
    PrivateKeyJwt,
    /// RFC 8705 §2.1: PKI mutual TLS.
    TlsClientAuth,
    /// RFC 8705 §2.2: self-signed certificate mutual TLS.
    SelfSignedTlsClientAuth,
    /// A method added through `ExtensionClientAuth`.
    Extension(ExtensionName),
}

impl TokenEndpointAuthMethod {
    pub fn as_str(&self) -> &str {
        match self {
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
            Self::None => "none",
            Self::PrivateKeyJwt => "private_key_jwt",
            Self::TlsClientAuth => "tls_client_auth",
            Self::SelfSignedTlsClientAuth => "self_signed_tls_client_auth",
            Self::Extension(name) => name.as_str(),
        }
    }
}

impl TokenEndpointAuthMethod {
    /// Parses an untrusted name, accepting only the built-in methods. Extension names are
    /// rejected as `unknown value` until the application checks them against a registry.
    pub fn parse_builtin(s: &str) -> Result<Self, DomainError> {
        match s.parse()? {
            Self::Extension(_) => Err(DomainError::invalid(
                "token_endpoint_auth_method",
                "unknown value",
            )),
            method => Ok(method),
        }
    }
}

impl FromStr for TokenEndpointAuthMethod {
    type Err = DomainError;
    fn from_str(s: &str) -> Result<Self, DomainError> {
        match s {
            "client_secret_basic" => Ok(Self::ClientSecretBasic),
            "client_secret_post" => Ok(Self::ClientSecretPost),
            "none" => Ok(Self::None),
            "private_key_jwt" => Ok(Self::PrivateKeyJwt),
            "tls_client_auth" => Ok(Self::TlsClientAuth),
            "self_signed_tls_client_auth" => Ok(Self::SelfSignedTlsClientAuth),
            _ => ExtensionName::new(s)
                .map(Self::Extension)
                .map_err(|_| DomainError::invalid("token_endpoint_auth_method", "unknown value")),
        }
    }
}

/// The certificate field a `tls_client_auth` client is identified by (RFC 8705 §2.1.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TlsClientAuthSubject {
    /// `tls_client_auth_subject_dn`: the expected subject DN (RFC 4514 string).
    SubjectDn(String),
    /// `tls_client_auth_san_dns`: a dNSName SAN.
    SanDns(String),
    /// `tls_client_auth_san_uri`: a uniformResourceIdentifier SAN.
    SanUri(String),
    /// `tls_client_auth_san_ip`: an iPAddress SAN.
    SanIp(IpAddr),
    /// `tls_client_auth_san_email`: an rfc822Name SAN.
    SanEmail(String),
}

impl TlsClientAuthSubject {
    /// The client metadata member, such as `tls_client_auth_subject_dn`.
    pub const MEMBERS: [&'static str; 5] = [
        "tls_client_auth_subject_dn",
        "tls_client_auth_san_dns",
        "tls_client_auth_san_uri",
        "tls_client_auth_san_ip",
        "tls_client_auth_san_email",
    ];

    /// Builds one from a member name of `MEMBERS` and its value.
    pub fn new(member: &str, value: &str) -> Result<Self, DomainError> {
        let index = Self::MEMBERS
            .iter()
            .position(|m| *m == member)
            .ok_or(DomainError::invalid(
                "tls_client_auth_subject",
                "unknown member",
            ))?;
        Self::build(index, value)
    }

    fn build(index: usize, value: &str) -> Result<Self, DomainError> {
        let member = Self::MEMBERS[index];
        let bad = |reason: &'static str| DomainError::InvalidValue {
            field: member,
            reason,
        };
        let printable = |v: &str| v.bytes().all(|b| (0x21..=0x7e).contains(&b));
        match index {
            0 => {
                if value.is_empty() || value.len() > 1024 {
                    return Err(bad("must be 1 to 1024 bytes"));
                }
                if value.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}') {
                    return Err(bad("must not contain control characters"));
                }
                Ok(Self::SubjectDn(value.to_owned()))
            }
            1 => {
                let label_ok = |l: &str| {
                    (1..=63).contains(&l.len())
                        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                };
                if value.is_empty()
                    || value.len() > 253
                    || !value.is_ascii()
                    || !value.split('.').all(label_ok)
                {
                    return Err(bad("must be a DNS name without wildcard"));
                }
                Ok(Self::SanDns(value.to_owned()))
            }
            2 => {
                let scheme_ok = value.split_once(':').is_some_and(|(scheme, _)| {
                    let mut chars = scheme.chars();
                    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
                        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                });
                if value.len() > 2048 || !printable(value) || !scheme_ok {
                    return Err(bad("must be a URI"));
                }
                Ok(Self::SanUri(value.to_owned()))
            }
            3 => value
                .parse::<IpAddr>()
                .map(Self::SanIp)
                .map_err(|_| bad("must be an IP address")),
            _ => {
                let mut parts = value.split('@');
                let valid = value.len() <= 320
                    && printable(value)
                    && matches!(
                        (parts.next(), parts.next(), parts.next()),
                        (Some(l), Some(d), None) if !l.is_empty() && !d.is_empty()
                    );
                if !valid {
                    return Err(bad("must be an email address"));
                }
                Ok(Self::SanEmail(value.to_owned()))
            }
        }
    }

    fn index(&self) -> usize {
        match self {
            Self::SubjectDn(_) => 0,
            Self::SanDns(_) => 1,
            Self::SanUri(_) => 2,
            Self::SanIp(_) => 3,
            Self::SanEmail(_) => 4,
        }
    }

    /// The member name.
    pub fn member(&self) -> &'static str {
        Self::MEMBERS[self.index()]
    }

    /// The stored kind: "subject_dn", "san_dns", "san_uri", "san_ip", "san_email".
    pub fn kind(&self) -> &'static str {
        match self {
            Self::SubjectDn(_) => "subject_dn",
            Self::SanDns(_) => "san_dns",
            Self::SanUri(_) => "san_uri",
            Self::SanIp(_) => "san_ip",
            Self::SanEmail(_) => "san_email",
        }
    }

    /// Builds one from a stored kind and value.
    pub fn from_stored(kind: &str, value: &str) -> Result<Self, DomainError> {
        let index = ["subject_dn", "san_dns", "san_uri", "san_ip", "san_email"]
            .iter()
            .position(|k| *k == kind)
            .ok_or(DomainError::invalid(
                "tls_client_auth_subject",
                "unknown kind",
            ))?;
        Self::build(index, value)
    }

    /// The value as a string (an IP address in `IpAddr`'s `Display` form).
    pub fn value(&self) -> String {
        match self {
            Self::SubjectDn(v) | Self::SanDns(v) | Self::SanUri(v) | Self::SanEmail(v) => v.clone(),
            Self::SanIp(ip) => ip.to_string(),
        }
    }
}
