use std::collections::BTreeSet;

use super::auth_method::TokenEndpointAuthMethod;
use super::client::Client;
use super::kinds::{AccessTokenFormat, ClientOrigin, ClientType, GrantType, ResponseMode};
use super::security_profile::SecurityProfile;
use crate::error::DomainError;
use crate::{Origin, RedirectUri, ResourceUri};

impl Client {
    /// The redirect URI rules of the client invariants, callable before a client is built.
    /// Errors from here are the ones to map to `invalid_redirect_uri`.
    /// `allow_private_use` false rejects every private-use URI (`RedirectUri::is_private_use`)
    /// of a public client with
    /// `ClientInvariant("private-use redirect_uri schemes are not allowed")`.
    /// The client invariants call this with `true`, so stored clients stay valid.
    pub fn check_redirect_uris(
        client_type: ClientType,
        grant_types: &[GrantType],
        redirect_uris: &[RedirectUri],
        allow_private_use: bool,
    ) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        if grant_types.contains(&GrantType::AuthorizationCode) {
            let n = redirect_uris.len();
            if !(1..=10).contains(&n) {
                return Err(violation("redirect_uris must contain 1 to 10 entries"));
            }
            let unique: BTreeSet<&str> = redirect_uris.iter().map(RedirectUri::match_key).collect();
            if unique.len() != n {
                return Err(violation("redirect_uris must not contain duplicates"));
            }
        } else if !redirect_uris.is_empty() {
            return Err(violation(
                "redirect_uris requires the authorization_code grant",
            ));
        }
        for uri in redirect_uris {
            match uri.scheme() {
                "https" => {}
                // RFC 9700 §2.6: `http` is only for native apps (public clients) on the
                // loopback interface; a confidential client must use `https`.
                "http" if uri.is_loopback() && client_type == ClientType::Public => {}
                "http" => return Err(violation("redirect_uri scheme or host is not allowed")),
                scheme if client_type == ClientType::Public => {
                    if uri.is_private_use() && !allow_private_use {
                        return Err(violation(
                            "private-use redirect_uri schemes are not allowed",
                        ));
                    }
                    // RFC 8252 §7.1: private-use schemes are reverse domain names.
                    if !scheme.contains('.') {
                        return Err(violation(
                            "private-use redirect_uri scheme must contain a period",
                        ));
                    }
                }
                _ => return Err(violation("redirect_uri scheme or host is not allowed")),
            }
        }
        Ok(())
    }

    pub(super) fn check_invariants(&self) -> Result<(), DomainError> {
        self.check_origin()?;
        self.check_grant_types_present()?;
        self.check_keys_required()?;
        self.check_response_modes()?;
        self.check_tls_client_auth_subject()?;
        self.check_type_and_auth_method()?;
        self.check_grants_and_scopes()?;
        self.check_registered_redirect_uris()?;
        self.check_origins_and_frame_ancestors()?;
        self.check_access_token()?;
        self.check_authorization_details_types()?;
        self.check_introspection()?;
        self.check_fapi()?;
        Ok(())
    }

    /// Where the client came from, including the metadata document rules.
    fn check_origin(&self) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        let url_id = self.id.is_metadata_document_url();
        if (self.origin == ClientOrigin::MetadataDocument) && !url_id {
            return Err(violation(
                "a metadata document client needs a URL client_id",
            ));
        }
        if url_id
            && !matches!(
                self.origin,
                ClientOrigin::MetadataDocument | ClientOrigin::Admin
            )
        {
            return Err(violation(
                "only metadata document and admin clients have a URL client_id",
            ));
        }
        if self.origin == ClientOrigin::MetadataDocument {
            if self.secret_hash.is_some() {
                return Err(violation("metadata document client must not have a secret"));
            }
            if !matches!(
                self.auth_method,
                TokenEndpointAuthMethod::None | TokenEndpointAuthMethod::PrivateKeyJwt
            ) {
                return Err(violation(
                    "metadata document client must use none or private_key_jwt",
                ));
            }
            if self.skip_consent {
                return Err(violation("metadata document client must not skip consent"));
            }
            if self.introspection.allowed {
                return Err(violation(
                    "metadata document client must not introspect tokens",
                ));
            }
            if !self.allowed_origins.is_empty() {
                return Err(violation(
                    "metadata document client must not have allowed_origins",
                ));
            }
            if self.supports_grant(&GrantType::JwtBearer) {
                return Err(violation("metadata document client cannot use jwt-bearer"));
            }
            if self.metadata_document.is_none() {
                return Err(violation("metadata document client requires its state"));
            }
        }
        Ok(())
    }

    /// At least one grant type.
    fn check_grant_types_present(&self) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        if self.grant_types.is_empty() {
            return Err(violation("grant_types must not be empty"));
        }
        Ok(())
    }

    /// Settings that need `keys`.
    fn check_keys_required(&self) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        if self.introspection.encryption.is_some() && self.keys.is_none() {
            return Err(violation("introspection encryption requires keys"));
        }
        if self.authorization.require_signed_request_object && self.keys.is_none() {
            return Err(violation("require_signed_request_object requires keys"));
        }
        Ok(())
    }

    /// `response_modes`.
    fn check_response_modes(&self) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        if let Some(modes) = &self.authorization.response_modes {
            if modes.is_empty() {
                return Err(violation("response_modes must not be empty"));
            }
            let unique: BTreeSet<&ResponseMode> = modes.iter().collect();
            if unique.len() != modes.len() {
                return Err(violation("response_modes must not contain duplicates"));
            }
        }
        Ok(())
    }

    /// The `tls_client_auth` subject.
    fn check_tls_client_auth_subject(&self) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        let is_tls_client_auth = self.auth_method == TokenEndpointAuthMethod::TlsClientAuth;
        if is_tls_client_auth && self.tls_client_auth_subject.is_none() {
            return Err(violation(
                "tls_client_auth client requires a tls_client_auth subject",
            ));
        }
        if !is_tls_client_auth && self.tls_client_auth_subject.is_some() {
            return Err(violation(
                "a tls_client_auth subject is only for tls_client_auth clients",
            ));
        }
        Ok(())
    }

    /// Client type, authentication method, secret and keys.
    fn check_type_and_auth_method(&self) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        match self.client_type {
            ClientType::Confidential => match &self.auth_method {
                TokenEndpointAuthMethod::ClientSecretBasic
                | TokenEndpointAuthMethod::ClientSecretPost => {
                    if self.secret_hash.is_none() {
                        return Err(violation("confidential client requires a secret"));
                    }
                    if self.keys.is_some() && self.introspection.encryption.is_none() {
                        return Err(violation("secret authentication must not have keys"));
                    }
                }
                TokenEndpointAuthMethod::PrivateKeyJwt => {
                    if self.secret_hash.is_some() {
                        return Err(violation("private_key_jwt client must not have a secret"));
                    }
                    if self.keys.is_none() {
                        return Err(violation("private_key_jwt client requires keys"));
                    }
                }
                TokenEndpointAuthMethod::TlsClientAuth => {
                    if self.secret_hash.is_some() {
                        return Err(violation("tls_client_auth client must not have a secret"));
                    }
                }
                TokenEndpointAuthMethod::SelfSignedTlsClientAuth => {
                    if self.secret_hash.is_some() {
                        return Err(violation(
                            "self_signed_tls_client_auth client must not have a secret",
                        ));
                    }
                    if self.keys.is_none() {
                        return Err(violation(
                            "self_signed_tls_client_auth client requires keys",
                        ));
                    }
                }
                TokenEndpointAuthMethod::Extension(_) => {
                    if self.secret_hash.is_some() {
                        return Err(violation("extension auth client must not have a secret"));
                    }
                }
                TokenEndpointAuthMethod::None => {
                    return Err(violation("confidential client must authenticate"));
                }
            },
            ClientType::Public => {
                if self.secret_hash.is_some() {
                    return Err(violation("public client must not have a secret"));
                }
                if self.keys.is_some() {
                    return Err(violation("public client must not have keys"));
                }
                if self.auth_method != TokenEndpointAuthMethod::None {
                    return Err(violation("public client must use auth method none"));
                }
                if self.supports_grant(&GrantType::ClientCredentials) {
                    return Err(violation("public client cannot use client_credentials"));
                }
                if self.supports_grant(&GrantType::JwtBearer) {
                    return Err(violation("public client cannot use jwt-bearer"));
                }
            }
        }
        Ok(())
    }

    /// Grant dependencies and scopes.
    fn check_grants_and_scopes(&self) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        if self.supports_grant(&GrantType::RefreshToken)
            && !self.supports_grant(&GrantType::AuthorizationCode)
            && !self.supports_grant(&GrantType::DeviceCode)
        {
            return Err(violation(
                "refresh_token requires the authorization_code or device_code grant",
            ));
        }
        if self.supports_grant(&GrantType::DeviceCode) && self.origin != ClientOrigin::Admin {
            return Err(violation(
                "device_code is only allowed for clients registered by an administrator",
            ));
        }
        if !self.default_scopes.is_subset(&self.allowed_scopes) {
            return Err(violation(
                "default_scopes must be a subset of allowed_scopes",
            ));
        }
        Ok(())
    }

    /// Redirect URIs.
    fn check_registered_redirect_uris(&self) -> Result<(), DomainError> {
        let grant_types: Vec<GrantType> = self.grant_types.iter().cloned().collect();
        Self::check_redirect_uris(self.client_type, &grant_types, &self.redirect_uris, true)
    }

    /// `allowed_origins` and `frame_ancestors`.
    fn check_origins_and_frame_ancestors(&self) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        if self.client_type == ClientType::Confidential && !self.allowed_origins.is_empty() {
            return Err(violation(
                "allowed_origins are only allowed for public clients",
            ));
        }
        if self.allowed_origins.len() > 10 {
            return Err(violation("allowed_origins must contain at most 10 entries"));
        }
        let unique: BTreeSet<&str> = self.allowed_origins.iter().map(Origin::as_str).collect();
        if unique.len() != self.allowed_origins.len() {
            return Err(violation("allowed_origins must not contain duplicates"));
        }
        if self.origin != ClientOrigin::Admin && !self.frame_ancestors.is_empty() {
            return Err(violation(
                "frame_ancestors are only allowed for clients registered by an administrator",
            ));
        }
        if self.frame_ancestors.len() > 10 {
            return Err(violation("frame_ancestors must contain at most 10 entries"));
        }
        let unique: BTreeSet<&str> = self.frame_ancestors.iter().map(Origin::as_str).collect();
        if unique.len() != self.frame_ancestors.len() {
            return Err(violation("frame_ancestors must not contain duplicates"));
        }
        Ok(())
    }

    /// Access token audiences and format.
    fn check_access_token(&self) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        if self.access_token.audiences.len() > Self::MAX_ACCESS_TOKEN_AUDIENCES {
            return Err(violation(
                "access_token_audiences must contain at most 10 entries",
            ));
        }
        if self.access_token.format == AccessTokenFormat::Jwt
            && self.access_token.audiences.is_empty()
        {
            return Err(violation(
                "access_token_audiences must contain 1 to 10 entries",
            ));
        }
        let unique: BTreeSet<&str> = self
            .access_token
            .audiences
            .iter()
            .map(ResourceUri::as_str)
            .collect();
        if unique.len() != self.access_token.audiences.len() {
            return Err(violation(
                "access_token_audiences must not contain duplicates",
            ));
        }
        Ok(())
    }

    /// `authorization_details_types`.
    fn check_authorization_details_types(&self) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        if self.authorization_details_types.len() > Self::MAX_AUTHORIZATION_DETAILS_TYPES {
            return Err(violation(
                "authorization_details_types must contain at most 20 entries",
            ));
        }
        Ok(())
    }

    /// Introspection.
    fn check_introspection(&self) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        if self.introspection.allowed && self.client_type == ClientType::Public {
            return Err(violation(
                "introspection_allowed requires a confidential client",
            ));
        }
        if self.introspection.allowed && !(1..=10).contains(&self.introspection.resources.len()) {
            return Err(violation(
                "introspection_resources must contain 1 to 10 entries",
            ));
        }
        if !self.introspection.allowed && !self.introspection.resources.is_empty() {
            return Err(violation(
                "introspection_resources require introspection_allowed",
            ));
        }
        let unique: BTreeSet<&str> = self
            .introspection
            .resources
            .iter()
            .map(ResourceUri::as_str)
            .collect();
        if unique.len() != self.introspection.resources.len() {
            return Err(violation(
                "introspection_resources must not contain duplicates",
            ));
        }
        Ok(())
    }

    /// The FAPI 2.0 profile.
    fn check_fapi(&self) -> Result<(), DomainError> {
        let violation = DomainError::ClientInvariant;
        if self.security_profile == Some(SecurityProfile::Fapi2) {
            if self.supports_grant(&GrantType::DeviceCode) {
                return Err(violation("fapi2 client must not use the device_code grant"));
            }
            if !SecurityProfile::FAPI2_AUTH_METHODS.contains(&self.auth_method) {
                return Err(violation(
                    "fapi2 client must use private_key_jwt, tls_client_auth or self_signed_tls_client_auth",
                ));
            }
            if !self.access_token.dpop_bound && !self.access_token.tls_client_certificate_bound {
                return Err(violation(
                    "fapi2 client must have dpop_bound_access_tokens or tls_client_certificate_bound_access_tokens",
                ));
            }
            if self.authorization.require_pushed_requests
                != SecurityProfile::FAPI2_REQUIRE_PUSHED_AUTHORIZATION_REQUESTS
            {
                return Err(violation(
                    "fapi2 client must require pushed authorization requests",
                ));
            }
            if self.access_token.signing_alg != SecurityProfile::FAPI2_SIGNING_ALG {
                return Err(violation(
                    "fapi2 client must use ES256 for access_token_signing_alg",
                ));
            }
            if self.introspection.signed_response_alg != SecurityProfile::FAPI2_SIGNING_ALG {
                return Err(violation(
                    "fapi2 client must use ES256 for introspection_signed_response_alg",
                ));
            }
            if self.authorization.signed_response_alg != SecurityProfile::FAPI2_SIGNING_ALG {
                return Err(violation(
                    "fapi2 client must use ES256 for authorization_signed_response_alg",
                ));
            }
        }
        Ok(())
    }
}
