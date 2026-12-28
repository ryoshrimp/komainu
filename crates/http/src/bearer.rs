//! Bearer token verification inside the authorization server's process.

use komainu_application::TokenService;
use komainu_resource_server::{
    BearerToken, BoxFuture, Confirmation, TokenVerifier, VerifiedToken, VerifyError,
};

/// [`TokenVerifier`] that calls `TokenService::verify_access_token` in this process.
///
/// Use it with [`BearerLayer`](komainu_resource_server::BearerLayer) when the resource server runs in the same
/// process as the authorization server.
#[derive(Clone)]
pub struct TokenServiceVerifier {
    token: TokenService,
}

impl TokenServiceVerifier {
    /// A verifier backed by `token`.
    pub fn new(token: TokenService) -> Self {
        Self { token }
    }
}

impl TokenVerifier for TokenServiceVerifier {
    fn verify<'a>(
        &'a self,
        token: &'a BearerToken,
    ) -> BoxFuture<'a, Result<Option<VerifiedToken>, VerifyError>> {
        Box::pin(async move {
            let info = self
                .token
                .verify_access_token(token.as_str())
                .await
                .map_err(VerifyError::new)?;
            Ok(info.map(|info| {
                let verified = VerifiedToken::new(
                    info.client_id.as_inner().to_string(),
                    info.scope.iter().map(|t| t.as_str().to_owned()).collect(),
                    info.audiences
                        .iter()
                        .map(|a| a.as_str().to_owned())
                        .collect(),
                    info.expires_at,
                );
                let verified = match info.subject {
                    Some(subject) => verified.with_subject(subject.as_inner().clone()),
                    None => verified,
                };
                let verified = if info.authorization_details.is_empty() {
                    verified
                } else {
                    verified.with_authorization_details(
                        info.authorization_details
                            .iter()
                            .map(|d| d.as_object().clone())
                            .collect(),
                    )
                };
                match (info.dpop_jkt, info.x5t_s256) {
                    (Some(jkt), _) => {
                        verified.with_confirmation(Confirmation::Jkt(jkt.as_str().to_owned()))
                    }
                    (None, Some(x5t)) => {
                        verified.with_confirmation(Confirmation::X5tS256(x5t.as_str().to_owned()))
                    }
                    (None, None) => verified,
                }
            }))
        })
    }
}
