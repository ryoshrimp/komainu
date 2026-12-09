//! Issuing pre-authorized codes (OID4VCI 1.0 §3.5): the use case behind the Credential Offer.

use komainu_domain::{
    ClientId, GrantType, PreAuthorizedCode, PreAuthorizedCodeIssue, Secret, Subject, TxCodeHash,
    TxCodeInputMode,
};
use time::{Duration, OffsetDateTime};

use crate::context::RequestContext;
use crate::deps::Dependencies;
use crate::ids::new_opaque_token;
use crate::port::{SecureRandom, StoreError};
use crate::support::{AuditEventExt, append_all, pre_authorized_code_events};

const OPENID_CREDENTIAL: &str = "openid_credential";
const NUMERIC_DIGITS: &[u8; 10] = b"0123456789";
/// 32 characters without `0`, `1`, `I` and `O`.
const TEXT_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// The shape of the `tx_code` the issuer wants, announced to the wallet (OID4VCI 1.0 §4.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TxCodeSpec {
    /// Characters the code is made of.
    pub input_mode: TxCodeInputMode,
    /// 4 to 8.
    pub length: u8,
    /// At most 300 characters, shown to the user. Not stored by the authorization server.
    pub description: Option<String>,
}

impl TxCodeSpec {
    /// A code of `length` digits.
    pub fn numeric(length: u8) -> Self {
        Self {
            input_mode: TxCodeInputMode::Numeric,
            length,
            description: None,
        }
    }

    /// A code of `length` characters from `A-Z2-9` without `I` and `O`.
    pub fn text(length: u8) -> Self {
        Self {
            input_mode: TxCodeInputMode::Text,
            length,
            description: None,
        }
    }

    /// Sets the text shown to the user.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

/// Input of [`PreAuthorizationService::issue`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PreAuthorizedCodeRequest {
    /// Who the credentials are about.
    pub subject: Subject,
    /// 1 to 10 distinct names the Credential Issuer offers.
    pub credential_configuration_ids: Vec<String>,
    /// `Some` makes the wallet send a `tx_code`.
    pub tx_code: Option<TxCodeSpec>,
    /// 60 to 86400 seconds. `None` uses `ApplicationConfig::pre_authorized_code_ttl`.
    pub ttl: Option<Duration>,
    /// Binds the code to one registered client. `None` accepts any registered client.
    pub client_id: Option<ClientId>,
}

impl PreAuthorizedCodeRequest {
    pub fn new(subject: Subject, credential_configuration_ids: Vec<String>) -> Self {
        Self {
            subject,
            credential_configuration_ids,
            tx_code: None,
            ttl: None,
            client_id: None,
        }
    }

    pub fn with_tx_code(mut self, tx_code: TxCodeSpec) -> Self {
        self.tx_code = Some(tx_code);
        self
    }

    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = Some(ttl);
        self
    }

    pub fn with_client(mut self, client_id: ClientId) -> Self {
        self.client_id = Some(client_id);
        self
    }
}

/// Output of [`PreAuthorizationService::issue`].
#[derive(Debug)]
#[non_exhaustive]
pub struct PreAuthorizedCodeIssued {
    /// 43 base64url characters. Only the hash is stored.
    pub code: Secret<String>,
    /// The `tx_code` to hand to the user over another channel. Only the hash is stored.
    pub tx_code: Option<Secret<String>>,
    /// The hints for the wallet (`tx_code` of the Credential Offer).
    pub tx_code_spec: Option<TxCodeSpec>,
    pub expires_at: OffsetDateTime,
}

/// Errors of [`PreAuthorizationService::issue`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PreAuthorizationError {
    /// No `CredentialDatasets`, or the grant type is disabled.
    #[error("pre-authorized code grant is not enabled")]
    NotEnabled,
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    /// The bound client is unknown, disabled, or does not allow this grant type or
    /// `openid_credential`.
    #[error("unknown client")]
    UnknownClient,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Issues pre-authorized codes.
#[derive(Clone)]
pub struct PreAuthorizationService {
    deps: Dependencies,
}

impl PreAuthorizationService {
    pub fn new(mut deps: Dependencies) -> Self {
        deps.mark_credential_datasets();
        Self { deps }
    }

    /// Stores a new code and returns it once.
    pub async fn issue(
        &self,
        ctx: &RequestContext,
        request: PreAuthorizedCodeRequest,
    ) -> Result<PreAuthorizedCodeIssued, PreAuthorizationError> {
        let deps = &self.deps;
        let Some(datasets) = &deps.credential_datasets else {
            return Err(PreAuthorizationError::NotEnabled);
        };
        if deps
            .config
            .disabled_grant_types
            .contains(&GrantType::PreAuthorizedCode)
        {
            return Err(PreAuthorizationError::NotEnabled);
        }
        let known = datasets.credential_configuration_ids();
        if request
            .credential_configuration_ids
            .iter()
            .any(|id| !known.contains(id))
        {
            return Err(PreAuthorizationError::InvalidInput(
                "credential_configuration_ids",
            ));
        }
        let ttl = request.ttl.unwrap_or(deps.config.pre_authorized_code_ttl);
        if !(Duration::seconds(60)..=Duration::seconds(86400)).contains(&ttl) {
            return Err(PreAuthorizationError::InvalidInput(
                "ttl must be 60 to 86400 seconds",
            ));
        }
        if let Some(spec) = &request.tx_code {
            if !(4..=8).contains(&spec.length) {
                return Err(PreAuthorizationError::InvalidInput(
                    "tx_code length must be 4 to 8",
                ));
            }
            if spec
                .description
                .as_ref()
                .is_some_and(|d| d.chars().count() > 300)
            {
                return Err(PreAuthorizationError::InvalidInput(
                    "tx_code description must be at most 300 characters",
                ));
            }
        }

        let token = new_opaque_token(deps.random.as_ref());
        let tx_code = request
            .tx_code
            .as_ref()
            .map(|spec| generate_tx_code(deps.random.as_ref(), spec));
        let tx_code_hash = match (&request.tx_code, &tx_code) {
            (Some(spec), Some(value)) => Some(
                TxCodeHash::new(value, spec.input_mode, spec.length)
                    .map_err(|_| PreAuthorizationError::InvalidInput("tx_code"))?,
            ),
            _ => None,
        };

        let mut uow = deps.store.begin().await?;
        if let Some(client_id) = &request.client_id {
            let allowed = uow.clients().find(client_id).await?.is_some_and(|client| {
                client.is_active()
                    && client.supports_grant(&GrantType::PreAuthorizedCode)
                    && client
                        .authorization_details_types()
                        .iter()
                        .any(|t| t.as_str() == OPENID_CREDENTIAL)
            });
            if !allowed {
                return Err(PreAuthorizationError::UnknownClient);
            }
        }
        let now = deps.clock.now();
        let mut code = PreAuthorizedCode::issue(
            PreAuthorizedCodeIssue {
                id: token.hash(),
                subject: request.subject.clone(),
                client_id: request.client_id.clone(),
                credential_configuration_ids: request.credential_configuration_ids.clone(),
                tx_code: tx_code_hash,
                ttl,
            },
            now,
        )
        .map_err(|_| PreAuthorizationError::InvalidInput("credential_configuration_ids"))?;
        uow.pre_authorized_codes().insert(&code).await?;
        let mut events = pre_authorized_code_events(deps, ctx, &mut code);
        events = events
            .into_iter()
            .map(|event| {
                event
                    .detail(
                        "credential_configuration_ids",
                        request.credential_configuration_ids.join(","),
                    )
                    .detail("tx_code_required", request.tx_code.is_some().to_string())
                    .detail("expires_at", code.expires_at().to_string())
            })
            .collect();
        append_all(uow.as_mut(), events).await?;
        uow.commit().await?;

        Ok(PreAuthorizedCodeIssued {
            code: Secret::new(token.expose().to_owned()),
            tx_code: tx_code.map(Secret::new),
            tx_code_spec: request.tx_code,
            expires_at: code.expires_at(),
        })
    }
}

/// Uniform over the alphabet: bytes that would bias the choice are drawn again.
fn generate_tx_code(random: &dyn SecureRandom, spec: &TxCodeSpec) -> String {
    let alphabet: &[u8] = match spec.input_mode {
        TxCodeInputMode::Numeric => NUMERIC_DIGITS,
        TxCodeInputMode::Text => TEXT_ALPHABET,
    };
    // The largest multiple of the alphabet size that fits in a byte.
    let limit = 256 - 256 % alphabet.len();
    let mut out = String::with_capacity(spec.length.into());
    let mut byte = [0u8; 1];
    while out.len() < usize::from(spec.length) {
        random.fill_bytes(&mut byte);
        if usize::from(byte[0]) < limit {
            out.push(char::from(alphabet[usize::from(byte[0]) % alphabet.len()]));
        }
    }
    out
}
