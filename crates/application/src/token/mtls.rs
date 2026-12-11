//! Client authentication with a TLS client certificate (RFC 8705 §2).

use komainu_domain::{Client, ClientId, ClientKeys, TlsClientAuthSubject, TokenEndpointAuthMethod};
use komainu_jose::JwkSet;
use komainu_jose::x509::{
    CertificateIdentity, CertificateProfile, DistinguishedName, validate_chain,
};

use super::{Endpoint, TokenError, TokenService, key_failure_reason};
use crate::assertion::jwks::{Freshness, KeyResolveError};
use crate::client_certificate::ClientCertificate;
use crate::context::RequestContext;
use crate::port::{StoreError, UnitOfWork};

/// Why `authenticate_certificate` did not accept.
enum Rejected {
    /// 401 `invalid_client`, audited with this reason.
    Reason(&'static str),
    Store(StoreError),
}

impl From<&'static str> for Rejected {
    fn from(reason: &'static str) -> Self {
        Self::Reason(reason)
    }
}

impl From<StoreError> for Rejected {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl TokenService {
    /// RFC 8705 §2. `method` is `TlsClientAuth` or `SelfSignedTlsClientAuth`. On rejection the
    /// failure is audited in a new unit of work.
    pub(crate) async fn authenticate_certificate(
        &self,
        ctx: &RequestContext,
        client_id: &str,
        method: TokenEndpointAuthMethod,
        _endpoint: Endpoint,
    ) -> Result<(Box<dyn UnitOfWork>, Client), TokenError> {
        match self.verify_certificate(ctx, client_id, &method).await {
            Ok(authenticated) => Ok(authenticated),
            Err(Rejected::Store(e)) => Err(TokenError::Server(e)),
            Err(Rejected::Reason(reason)) => {
                self.fail_authentication(ctx, method.as_str(), Some(client_id), Some(reason))
                    .await?;
                Err(TokenError::InvalidClient {
                    basic_attempted: false,
                })
            }
        }
    }

    /// The checks of RFC 8705 §2 in order. No transaction is open while `jwks_uri` is fetched;
    /// the client is read again in the request's unit of work, which is returned.
    async fn verify_certificate(
        &self,
        ctx: &RequestContext,
        client_id: &str,
        method: &TokenEndpointAuthMethod,
    ) -> Result<(Box<dyn UnitOfWork>, Client), Rejected> {
        let deps = &self.deps;
        let Some(certificate) = ctx.client_certificate.as_deref() else {
            return Err("no_client_certificate".into());
        };
        let Ok(id) = ClientId::try_new(client_id.to_owned()) else {
            return Err("unknown_client".into());
        };
        let client = {
            // Read only: dropped (rolled back) before the keys are fetched.
            let mut uow = deps.store.begin().await?;
            uow.clients().find(&id).await?
        };
        let Some(client) = client else {
            return Err("unknown_client".into());
        };
        if !client.is_active() {
            return Err("client_disabled".into());
        }
        if client.auth_method() != *method {
            return Err("client_changed".into());
        }
        let now = deps.clock.now();
        if *method == TokenEndpointAuthMethod::TlsClientAuth {
            self.check_tls_client_auth(ctx, certificate, &client)?;
        } else {
            if now < certificate.chain().not_before() || now > certificate.chain().not_after() {
                return Err("certificate_expired".into());
            }
            self.check_self_signed(&client, certificate).await?;
        }
        let mut uow = deps.store.begin().await?;
        let current = uow.clients().find(&id).await?;
        match current {
            Some(current)
                if current.is_active()
                    && current.auth_method() == client.auth_method()
                    && current.keys() == client.keys()
                    && current.tls_client_auth_subject() == client.tls_client_auth_subject() =>
            {
                Ok((uow, current))
            }
            _ => Err("client_changed".into()),
        }
    }

    /// Rows 3 to 5: the chain leads to a trust anchor and the leaf matches the registered
    /// attribute.
    fn check_tls_client_auth(
        &self,
        ctx: &RequestContext,
        certificate: &ClientCertificate,
        client: &Client,
    ) -> Result<(), Rejected> {
        let config = &self.deps.config;
        let Some(anchors) = &config.tls_client_auth_trust_anchors else {
            return Err("no_trust_anchors".into());
        };
        if let Err(error) = validate_chain(
            certificate.chain(),
            anchors,
            CertificateProfile::TlsClient,
            self.deps.clock.now(),
        ) {
            tracing::debug!(request_id = %ctx.request_id, %error, "client certificate rejected");
            return Err("untrusted_certificate".into());
        }
        let matches = (|| {
            let identity = CertificateIdentity::of_leaf(certificate.chain()).ok()?;
            Some(match client.tls_client_auth_subject()? {
                TlsClientAuthSubject::SubjectDn(dn) => {
                    identity.subject_matches(&DistinguishedName::parse(dn).ok()?)
                }
                TlsClientAuthSubject::SanDns(name) => identity.has_dns_name(name),
                TlsClientAuthSubject::SanUri(uri) => identity.has_uri(uri),
                TlsClientAuthSubject::SanIp(ip) => identity.has_ip(*ip),
                TlsClientAuthSubject::SanEmail(email) => identity.has_email(email),
            })
        })()
        .unwrap_or(false);
        if matches {
            Ok(())
        } else {
            Err("subject_mismatch".into())
        }
    }

    /// Rows 7 to 9: the leaf is one of the `x5c` certificates of the client's keys (RFC 8705
    /// §2.2.2).
    async fn check_self_signed(
        &self,
        client: &Client,
        certificate: &ClientCertificate,
    ) -> Result<(), Rejected> {
        let jwks = &self.deps.jwks;
        let leaf = certificate.leaf_der();
        let holds = |set: &JwkSet| set.certificates().iter().any(|der| der == leaf);
        match client.keys() {
            Some(ClientKeys::Jwks(doc)) => {
                let set = JwkSet::from_json(doc.as_str()).map_err(|_| "invalid_jwks")?;
                if holds(&set) {
                    Ok(())
                } else {
                    Err("certificate_mismatch".into())
                }
            }
            Some(ClientKeys::JwksUri(uri)) => {
                let set = jwks
                    .keys(uri, Freshness::Cached)
                    .await
                    .map_err(|e| key_failure_reason(&e))?;
                if holds(&set) {
                    return Ok(());
                }
                // An unknown certificate may be a rotated one: refetch (at most once a minute).
                match jwks.keys(uri, Freshness::Refresh).await {
                    Err(KeyResolveError::RefetchTooSoon) => Err("certificate_mismatch".into()),
                    Err(e) => Err(key_failure_reason(&e).into()),
                    Ok(set) if holds(&set) => Ok(()),
                    Ok(_) => Err("certificate_mismatch".into()),
                }
            }
            None => Err("invalid_jwks".into()),
        }
    }
}
