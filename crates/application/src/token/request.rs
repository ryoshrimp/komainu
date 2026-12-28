use std::fmt;

use komainu_domain::{
    AuthorizationDetails, ClientId, GrantId, Jkt, OpaqueToken, ResourceUri, ScopeSet, Secret,
    Subject, X5tS256,
};
use serde::Serialize;
use serde::ser::{SerializeMap, Serializer};
use time::OffsetDateTime;

use super::access_jwt::SenderBinding;
use super::extension::PresentedClientCredentials;
use crate::support::{collect_params, collect_repeated};

/// Client credentials as presented to the token endpoint (parsed by the HTTP layer).
#[derive(Debug)]
#[non_exhaustive]
pub enum ClientAuthentication {
    /// `Authorization: Basic`, already URL-decoded.
    Basic {
        client_id: String,
        secret: Secret<String>,
    },
    /// `client_id` and `client_secret` in the body.
    Post {
        client_id: String,
        secret: Secret<String>,
    },
    /// Only `client_id` in the body (public clients).
    PublicId { client_id: String },
    /// `client_assertion_type` is the jwt-bearer URN and `client_assertion` is present.
    /// `client_id` is the body's `client_id`, if any.
    Assertion {
        client_id: Option<String>,
        assertion: Secret<String>,
    },
    /// Credentials of a method registered through `ExtensionClientAuth`.
    Extension(PresentedClientCredentials),
    /// No credentials.
    None,
}

/// Form parameters of `POST /token`. Empty values are treated as absent, except for `resource`.
#[derive(Clone, Default)]
pub struct TokenRequest {
    pub grant_type: Option<String>,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub refresh_token: Option<String>,
    pub code_verifier: Option<String>,
    /// `assertion` of the jwt-bearer grant.
    pub assertion: Option<String>,
    /// `authorization_details` (RFC 9396), the raw JSON. Not shown by `Debug`.
    pub authorization_details: Option<String>,
    /// `pre-authorized_code` of the Pre-Authorized Code grant (OID4VCI 1.0 §3.5).
    pub pre_authorized_code: Option<String>,
    /// `tx_code` of the Pre-Authorized Code grant.
    pub tx_code: Option<String>,
    /// `device_code` of the Device Authorization Grant (RFC 8628 §3.4). Not shown by `Debug`.
    pub device_code: Option<String>,
    /// Every `resource` (RFC 8707), in order. Unlike the others, empty values are kept and
    /// repetition is allowed.
    pub resources: Vec<String>,
    /// Names of the above parameters that appeared more than once.
    pub duplicated: Vec<&'static str>,
    /// The value of the `DPoP` header (RFC 9449), if the HTTP layer found exactly one.
    pub dpop_proof: Option<String>,
    /// Every form parameter except `grant_type`, `client_id`, `client_secret`,
    /// `client_assertion`, `client_assertion_type` and the credentials of extension client
    /// authentication (see `without_extension_parameters`), in order. Not shown by `Debug`
    /// except the names.
    pub extension_parameters: Vec<(String, String)>,
}

impl TokenRequest {
    /// Sets the value of the `DPoP` header. The form (`from_pairs`) never sets it.
    #[must_use]
    pub fn with_dpop_proof(mut self, proof: String) -> Self {
        self.dpop_proof = Some(proof);
        self
    }

    /// `client_id` and `client_secret` are not read here (the HTTP layer extracts them).
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        let pairs: Vec<(String, String)> = pairs.into_iter().collect();
        let resources = collect_repeated(&pairs, "resource");
        let extension_parameters = pairs
            .iter()
            .filter(|(name, _)| {
                !matches!(
                    name.as_str(),
                    "grant_type"
                        | "client_id"
                        | "client_secret"
                        | "client_assertion"
                        | "client_assertion_type"
                )
            })
            .cloned()
            .collect();
        let (
            [
                grant_type,
                code,
                redirect_uri,
                scope,
                refresh_token,
                code_verifier,
                assertion,
                authorization_details,
                pre_authorized_code,
                tx_code,
                device_code,
            ],
            duplicated,
        ) = collect_params(
            pairs,
            [
                "grant_type",
                "code",
                "redirect_uri",
                "scope",
                "refresh_token",
                "code_verifier",
                "assertion",
                "authorization_details",
                "pre-authorized_code",
                "tx_code",
                "device_code",
            ],
        );
        Self {
            grant_type,
            code,
            redirect_uri,
            scope,
            refresh_token,
            code_verifier,
            assertion,
            authorization_details,
            pre_authorized_code,
            tx_code,
            device_code,
            resources,
            duplicated,
            dpop_proof: None,
            extension_parameters,
        }
    }

    /// Removes the named parameters from `extension_parameters`: the credentials of extension
    /// client authentication are not for the grant.
    #[must_use]
    pub fn without_extension_parameters(mut self, names: &[String]) -> Self {
        self.extension_parameters
            .retain(|(name, _)| !names.contains(name));
        self
    }
}

/// Prints `Some([REDACTED])` or `None`.
struct Redacted<'a>(&'a Option<String>);

impl fmt::Debug for Redacted<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(_) => f.write_str("Some([REDACTED])"),
            None => f.write_str("None"),
        }
    }
}

impl fmt::Debug for TokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRequest")
            .field("grant_type", &self.grant_type)
            .field("code", &Redacted(&self.code))
            .field("redirect_uri", &self.redirect_uri)
            .field("scope", &self.scope)
            .field("refresh_token", &Redacted(&self.refresh_token))
            .field("code_verifier", &Redacted(&self.code_verifier))
            .field("assertion", &Redacted(&self.assertion))
            .field(
                "authorization_details",
                &Redacted(&self.authorization_details),
            )
            .field("pre_authorized_code", &Redacted(&self.pre_authorized_code))
            .field("tx_code", &Redacted(&self.tx_code))
            .field("device_code", &Redacted(&self.device_code))
            .field("resources", &self.resources)
            .field("duplicated", &self.duplicated)
            .field("dpop_proof", &Redacted(&self.dpop_proof))
            .field(
                "extension_parameters",
                &self
                    .extension_parameters
                    .iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Successful token response.
#[derive(Debug)]
pub struct TokenResponse {
    pub access_token: OpaqueToken,
    /// "Bearer", or "DPoP" when the request carried a DPoP proof (RFC 9449). A token bound to a
    /// certificate (RFC 8705 §3) is "Bearer".
    pub token_type: &'static str,
    pub expires_in: u64,
    pub refresh_token: Option<OpaqueToken>,
    /// Always included, even when identical to the request.
    pub scope: ScopeSet,
    /// The audience of the access token (not part of the JSON response).
    pub audiences: Vec<ResourceUri>,
    /// The elements of the access token (RFC 9396). Empty when there is none.
    pub authorization_details: AuthorizationDetails,
}

/// What a valid access token stands for.
#[derive(Debug, Clone)]
pub struct AccessTokenInfo {
    pub grant_id: GrantId,
    pub client_id: ClientId,
    /// None for `client_credentials`.
    pub subject: Option<Subject>,
    pub scope: ScopeSet,
    /// The token's audience (RFC 8707), in issue order. Empty when none was given.
    pub audiences: Vec<ResourceUri>,
    /// The token's `authorization_details` (RFC 9396). Empty when there is none.
    pub authorization_details: AuthorizationDetails,
    pub issued_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    /// The thumbprint of the key the token is bound to (RFC 9449). `None` for a Bearer token.
    pub dpop_jkt: Option<Jkt>,
    /// The thumbprint of the certificate the token is bound to (RFC 8705). `None` when it is not.
    pub x5t_s256: Option<X5tS256>,
}

/// The `token_type_hint` values (RFC 7009 §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenTypeHint {
    AccessToken,
    RefreshToken,
}

impl TokenTypeHint {
    /// Parses "access_token" / "refresh_token". Anything else is `None` (treated as no hint).
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "access_token" => Some(Self::AccessToken),
            "refresh_token" => Some(Self::RefreshToken),
            _ => None,
        }
    }
}

/// Form parameters of `POST /revoke`. Empty values are treated as absent.
#[derive(Clone, Default)]
pub struct RevocationRequest {
    pub token: Option<String>,
    /// The raw value; interpreted with [`TokenTypeHint::parse`].
    pub token_type_hint: Option<String>,
    /// Names of the above parameters that appeared more than once.
    pub duplicated: Vec<&'static str>,
}

impl RevocationRequest {
    /// `client_id` and `client_secret` are not read here (the HTTP layer extracts them).
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        let ([token, token_type_hint], duplicated) =
            collect_params(pairs, ["token", "token_type_hint"]);
        Self {
            token,
            token_type_hint,
            duplicated,
        }
    }
}

impl fmt::Debug for RevocationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevocationRequest")
            .field("token", &Redacted(&self.token))
            .field("token_type_hint", &self.token_type_hint)
            .field("duplicated", &self.duplicated)
            .finish()
    }
}

/// Parameters of `POST /introspect` (RFC 7662 §2.1), without client credentials.
/// `Debug` is written by hand, as for `RevocationRequest`: `token` is shown as `Redacted`.
#[derive(Clone, Default)]
pub struct IntrospectionRequest {
    pub token: Option<String>,
    /// Accepted and ignored (RFC 7662 §2.1: the server may ignore the hint).
    pub token_type_hint: Option<String>,
    /// Names of parameters that appeared more than once.
    pub duplicated: Vec<&'static str>,
}

impl IntrospectionRequest {
    /// Same rules as [`RevocationRequest::from_pairs`]: unknown parameters are ignored,
    /// an empty value counts as absent.
    pub fn from_pairs(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        let ([token, token_type_hint], duplicated) =
            collect_params(pairs, ["token", "token_type_hint"]);
        Self {
            token,
            token_type_hint,
            duplicated,
        }
    }
}

impl fmt::Debug for IntrospectionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntrospectionRequest")
            .field("token", &Redacted(&self.token))
            .field("token_type_hint", &self.token_type_hint)
            .field("duplicated", &self.duplicated)
            .finish()
    }
}

/// The answer of `TokenService::introspect` (RFC 7662 §2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::large_enum_variant,
    reason = "boxing the public variant would be a breaking change"
)]
pub enum Introspection {
    /// `{"active": false}`.
    Inactive,
    Active(IntrospectedToken),
}

/// The answer of `TokenService::introspect_jwt` (RFC 9701).
#[derive(Debug, Clone)]
pub struct SignedIntrospection {
    /// The same value `introspect` would return; the JWT's `token_introspection` claim is its
    /// JSON form. Kept so the caller can count active and inactive answers.
    pub introspection: Introspection,
    /// The signed JWT (JWS Compact Serialization).
    pub jwt: String,
}

/// The RFC 7662 §2.2 response members. Keys are written in this order; absent values are left out.
impl Serialize for Introspection {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let token = match self {
            Self::Inactive => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("active", &false)?;
                return map.end();
            }
            Self::Active(token) => token,
        };
        let scope = token.scope.to_string();
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("active", &true)?;
        if !scope.is_empty() {
            map.serialize_entry("scope", &scope)?;
        }
        map.serialize_entry("client_id", token.client_id.as_inner())?;
        match &token.dpop_jkt {
            Some(_) => map.serialize_entry("token_type", "DPoP")?,
            None => map.serialize_entry("token_type", "Bearer")?,
        }
        map.serialize_entry("exp", &token.expires_at.unix_timestamp())?;
        map.serialize_entry("iat", &token.issued_at.unix_timestamp())?;
        map.serialize_entry("sub", &token.subject)?;
        match token.audiences.as_slice() {
            [] => {}
            [one] => map.serialize_entry("aud", one)?,
            many => map.serialize_entry("aud", many)?,
        }
        map.serialize_entry("iss", &token.issuer)?;
        if let Some(jti) = &token.jti {
            map.serialize_entry("jti", jti)?;
        }
        if !token.authorization_details.is_empty() {
            map.serialize_entry(
                "authorization_details",
                &token.authorization_details.to_json(),
            )?;
        }
        let binding = match (&token.dpop_jkt, &token.x5t_s256) {
            (Some(jkt), _) => SenderBinding::Dpop(jkt),
            (None, Some(x5t)) => SenderBinding::Certificate(x5t),
            (None, None) => SenderBinding::None,
        };
        if let Some(cnf) = binding.confirmation() {
            map.serialize_entry("cnf", &cnf)?;
        }
        map.end()
    }
}

/// What an active access token stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntrospectedToken {
    pub scope: ScopeSet,
    pub client_id: ClientId,
    /// The user's id, or the client id when the grant has no user (client_credentials).
    pub subject: String,
    pub issued_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    /// `ApplicationConfig::issuer` without a trailing `/`.
    pub issuer: String,
    /// The stored audiences of the token, in their stored order. A token with no audience is
    /// inactive, so this is never empty in an active answer.
    pub audiences: Vec<String>,
    /// The token's `authorization_details` (RFC 9396). Empty when there is none.
    pub authorization_details: AuthorizationDetails,
    /// The presented JWT's `jti`. `None` for an opaque token.
    pub jti: Option<String>,
    /// The thumbprint of the key the token is bound to (RFC 9449). `None` for a Bearer token.
    pub dpop_jkt: Option<Jkt>,
    /// The thumbprint of the certificate the token is bound to (RFC 8705 §3.1). `None` when it is
    /// not.
    pub x5t_s256: Option<X5tS256>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token(scope: &str, audiences: &[&str], jti: Option<&str>) -> Introspection {
        Introspection::Active(IntrospectedToken {
            scope: if scope.is_empty() {
                ScopeSet::empty()
            } else {
                ScopeSet::parse(scope).unwrap()
            },
            client_id: ClientId::try_new("c1".to_owned()).unwrap(),
            subject: "u1".to_owned(),
            issued_at: OffsetDateTime::from_unix_timestamp(1_000).unwrap(),
            expires_at: OffsetDateTime::from_unix_timestamp(2_000).unwrap(),
            issuer: "https://as.example.com".to_owned(),
            audiences: audiences.iter().map(|a| (*a).to_owned()).collect(),
            authorization_details: AuthorizationDetails::none(),
            jti: jti.map(str::to_owned),
            dpop_jkt: None,
            x5t_s256: None,
        })
    }

    fn json(introspection: &Introspection) -> String {
        serde_json::to_string(introspection).unwrap()
    }

    #[test]
    fn inactive_is_only_active_false() {
        assert_eq!(json(&Introspection::Inactive), r#"{"active":false}"#);
    }

    #[test]
    fn empty_scope_audience_and_missing_jti_are_left_out() {
        assert_eq!(
            json(&token("", &[], None)),
            r#"{"active":true,"client_id":"c1","token_type":"Bearer","exp":2000,"iat":1000,"sub":"u1","iss":"https://as.example.com"}"#
        );
    }

    #[test]
    fn one_audience_is_a_string_and_keys_keep_their_order() {
        assert_eq!(
            json(&token("read write", &["https://api.example"], Some("j1"))),
            r#"{"active":true,"scope":"read write","client_id":"c1","token_type":"Bearer","exp":2000,"iat":1000,"sub":"u1","aud":"https://api.example","iss":"https://as.example.com","jti":"j1"}"#
        );
    }

    #[test]
    fn several_audiences_are_an_array() {
        let got = json(&token(
            "read",
            &["https://a.example", "https://b.example"],
            None,
        ));
        assert_eq!(
            got,
            r#"{"active":true,"scope":"read","client_id":"c1","token_type":"Bearer","exp":2000,"iat":1000,"sub":"u1","aud":["https://a.example","https://b.example"],"iss":"https://as.example.com"}"#
        );
    }
}
