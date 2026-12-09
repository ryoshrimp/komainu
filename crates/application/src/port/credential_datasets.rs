use std::sync::Arc;

use komainu_domain::{AuthorizationDetail, AuthorizationDetailType, ClientId, GrantType, Subject};
use serde_json::Value;

use super::BoxFuture;
use super::authorization_details::{
    AuthorizationDetailContext, AuthorizationDetailEnrichContext, AuthorizationDetailEnrichError,
    AuthorizationDetailRejection, AuthorizationDetailStage, AuthorizationDetailsPolicy,
};

/// Decides which datasets a wallet may get for an `openid_credential` element (OID4VCI 1.0
/// section 6.2, `credential_identifiers`).
pub trait CredentialDatasets: Send + Sync + 'static {
    /// The `credential_configuration_id` values the Credential Issuer offers. Called on every
    /// validation, so return a cached list.
    fn credential_configuration_ids(&self) -> Vec<String>;

    /// The `credential_identifiers` for one element of a token about to be issued.
    ///
    /// The result must have 1 to 10 distinct identifiers, each 1 to 64 bytes without control
    /// characters (U+0000..U+001F, U+007F). Anything else is a server error.
    ///
    /// # Errors
    ///
    /// [`CredentialDatasetError::NoDataset`] when the resource owner has no dataset for the
    /// configuration, [`CredentialDatasetError::Unavailable`] when the lookup failed.
    fn credential_identifiers<'a>(
        &'a self,
        request: CredentialDatasetRequest<'a>,
    ) -> BoxFuture<'a, Result<Vec<String>, CredentialDatasetError>>;

    /// Whether to accept the `issuer_state` of an authorization request (OID4VCI 1.0 section
    /// 5.1.3). The default rejects every value.
    ///
    /// Called before the resource owner logs in, so the resource owner is not known yet.
    ///
    /// # Errors
    ///
    /// [`CredentialDatasetError::Unavailable`] when the check failed (`server_error`).
    fn accept_issuer_state<'a>(
        &'a self,
        request: IssuerStateRequest<'a>,
    ) -> BoxFuture<'a, Result<bool, CredentialDatasetError>> {
        let _ = request;
        Box::pin(async { Ok(false) })
    }
}

/// The input of [`CredentialDatasets::accept_issuer_state`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct IssuerStateRequest<'a> {
    /// The client that sent the authorization request.
    pub client_id: &'a ClientId,
    /// The `issuer_state` value: 1 to 512 bytes without control characters.
    pub issuer_state: &'a str,
}

impl<'a> IssuerStateRequest<'a> {
    /// Creates a request, for unit tests of an implementation.
    pub fn new(client_id: &'a ClientId, issuer_state: &'a str) -> Self {
        Self {
            client_id,
            issuer_state,
        }
    }
}

/// The input of [`CredentialDatasets::credential_identifiers`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct CredentialDatasetRequest<'a> {
    /// The resource owner of the grant.
    pub subject: &'a Subject,
    /// The client the token is issued to.
    pub client_id: &'a ClientId,
    /// `credential_configuration_id` of the element.
    pub credential_configuration_id: &'a str,
    /// The whole element as granted (for `claims`).
    pub detail: &'a AuthorizationDetail,
    /// The `issuer_state` of the authorization request the grant came from, if any.
    pub issuer_state: Option<&'a str>,
    /// The grant type the grant originally came from.
    pub grant_type: &'a GrantType,
}

impl<'a> CredentialDatasetRequest<'a> {
    /// Creates a request, for unit tests of an implementation.
    pub fn new(
        subject: &'a Subject,
        client_id: &'a ClientId,
        credential_configuration_id: &'a str,
        detail: &'a AuthorizationDetail,
    ) -> Self {
        Self {
            subject,
            client_id,
            credential_configuration_id,
            detail,
            issuer_state: None,
            grant_type: &GrantType::AuthorizationCode,
        }
    }

    /// Sets [`issuer_state`](Self::issuer_state).
    #[must_use]
    pub fn with_issuer_state(mut self, issuer_state: Option<&'a str>) -> Self {
        self.issuer_state = issuer_state;
        self
    }

    /// Sets [`grant_type`](Self::grant_type). [`new`](Self::new) uses `authorization_code`.
    #[must_use]
    pub fn with_grant_type(mut self, grant_type: &'a GrantType) -> Self {
        self.grant_type = grant_type;
        self
    }
}

/// Why [`CredentialDatasets::credential_identifiers`] gave no identifiers.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialDatasetError {
    /// The resource owner has no dataset for the configuration.
    #[error("no dataset for the credential configuration")]
    NoDataset,
    /// The lookup failed. `Display` is logged; it must not contain personal data.
    #[error("credential dataset lookup failed: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

/// The `authorization_details` policy that adds the `openid_credential` type (OID4VCI 1.0
/// section 5.1.1) to another policy.
///
/// `KomainuBuilder::credential_datasets` builds it around the policy in use. Elements of other
/// types go to the inner policy unchanged.
pub struct CredentialDetailsPolicy {
    inner: Arc<dyn AuthorizationDetailsPolicy>,
    datasets: Arc<dyn CredentialDatasets>,
}

impl std::fmt::Debug for CredentialDetailsPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialDetailsPolicy")
            .finish_non_exhaustive()
    }
}

const MAX_IDENTIFIERS: usize = 10;
const MAX_IDENTIFIER_BYTES: usize = 64;
const INVALID_IDENTIFIERS: &str = "invalid credential_identifiers from CredentialDatasets";

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct FixedMessage(&'static str);

fn failed(message: &'static str) -> AuthorizationDetailEnrichError {
    AuthorizationDetailEnrichError::Failed(Box::new(FixedMessage(message)))
}

fn configuration_id(detail: &AuthorizationDetail) -> Option<&str> {
    detail
        .as_object()
        .get("credential_configuration_id")
        .and_then(Value::as_str)
}

fn identifiers_are_valid(identifiers: &[String]) -> bool {
    (1..=MAX_IDENTIFIERS).contains(&identifiers.len())
        && identifiers.iter().enumerate().all(|(i, id)| {
            !id.is_empty()
                && id.len() <= MAX_IDENTIFIER_BYTES
                && !id.chars().any(|c| c.is_ascii_control())
                && !identifiers[..i].contains(id)
        })
}

impl CredentialDetailsPolicy {
    /// The `type` this policy adds.
    pub const OPENID_CREDENTIAL: &'static str = "openid_credential";

    /// Wraps `inner`. `datasets` supplies the configuration IDs and the identifiers.
    pub fn new(
        inner: Arc<dyn AuthorizationDetailsPolicy>,
        datasets: Arc<dyn CredentialDatasets>,
    ) -> Self {
        Self { inner, datasets }
    }

    fn is_credential(detail: &AuthorizationDetail) -> bool {
        detail.detail_type().as_str() == Self::OPENID_CREDENTIAL
    }

    fn validate_credential(
        &self,
        detail: &AuthorizationDetail,
        ctx: &AuthorizationDetailContext<'_>,
    ) -> bool {
        // These paths take elements without a consent screen.
        if matches!(ctx.stage, AuthorizationDetailStage::TokenRequest { .. }) {
            return false;
        }
        let object = detail.as_object();
        let Some(id) = configuration_id(detail) else {
            return false;
        };
        if !self
            .datasets
            .credential_configuration_ids()
            .iter()
            .any(|known| known == id)
        {
            return false;
        }
        if object.contains_key("credential_identifiers") || object.contains_key("format") {
            return false;
        }
        match object.get("claims") {
            None => true,
            Some(Value::Array(claims)) => !claims.is_empty() && claims.iter().all(Value::is_object),
            Some(_) => false,
        }
    }

    async fn enrich_credential(
        &self,
        detail: &AuthorizationDetail,
        ctx: AuthorizationDetailEnrichContext<'_>,
    ) -> Result<AuthorizationDetail, AuthorizationDetailEnrichError> {
        let (Some(subject), Some(id)) = (ctx.subject, configuration_id(detail)) else {
            return Err(AuthorizationDetailEnrichError::Rejected);
        };
        let request = CredentialDatasetRequest::new(subject, ctx.client_id, id, detail)
            .with_issuer_state(ctx.issuer_state)
            .with_grant_type(ctx.grant_type.unwrap_or(&GrantType::AuthorizationCode));
        let identifiers = match self.datasets.credential_identifiers(request).await {
            Ok(identifiers) => identifiers,
            Err(CredentialDatasetError::NoDataset) => {
                return Err(AuthorizationDetailEnrichError::Rejected);
            }
            Err(CredentialDatasetError::Unavailable(e)) => {
                return Err(AuthorizationDetailEnrichError::Failed(e));
            }
        };
        if identifiers.is_empty() {
            return Err(AuthorizationDetailEnrichError::Rejected);
        }
        if !identifiers_are_valid(&identifiers) {
            return Err(failed(INVALID_IDENTIFIERS));
        }
        let mut object = detail.as_object().clone();
        object.insert(
            "credential_identifiers".to_owned(),
            Value::Array(identifiers.into_iter().map(Value::String).collect()),
        );
        AuthorizationDetail::from_object(object)
            .map_err(|_| failed("cannot build the authorization details element"))
    }
}

impl AuthorizationDetailsPolicy for CredentialDetailsPolicy {
    fn supported_types(&self) -> Vec<AuthorizationDetailType> {
        let mut types = self.inner.supported_types();
        if let Ok(own) = AuthorizationDetailType::try_new(Self::OPENID_CREDENTIAL) {
            types.push(own);
        }
        types
    }

    fn validate(
        &self,
        detail: &AuthorizationDetail,
        ctx: &AuthorizationDetailContext<'_>,
    ) -> Result<(), AuthorizationDetailRejection> {
        if !Self::is_credential(detail) {
            return self.inner.validate(detail, ctx);
        }
        if self.validate_credential(detail, ctx) {
            Ok(())
        } else {
            Err(AuthorizationDetailRejection::new())
        }
    }

    fn contains(&self, granted: &AuthorizationDetail, requested: &AuthorizationDetail) -> bool {
        if !Self::is_credential(granted) {
            return self.inner.contains(granted, requested);
        }
        let same_id = configuration_id(granted).is_some()
            && configuration_id(granted) == configuration_id(requested);
        let claims = match requested.as_object().get("claims") {
            None => true,
            Some(claims) => granted.as_object().get("claims") == Some(claims),
        };
        let locations = requested
            .locations()
            .iter()
            .all(|l| granted.locations().contains(l));
        same_id && claims && locations
    }

    fn describe(&self, detail: &AuthorizationDetail) -> Option<String> {
        if !Self::is_credential(detail) {
            return self.inner.describe(detail);
        }
        configuration_id(detail).map(|id| format!("Credential: {id}"))
    }

    fn enrich<'a>(
        &'a self,
        detail: &'a AuthorizationDetail,
        ctx: AuthorizationDetailEnrichContext<'a>,
    ) -> BoxFuture<'a, Result<AuthorizationDetail, AuthorizationDetailEnrichError>> {
        if Self::is_credential(detail) {
            Box::pin(self.enrich_credential(detail, ctx))
        } else {
            self.inner.enrich(detail, ctx)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    use komainu_domain::GrantType;
    use serde_json::json;

    use super::*;

    fn block_on<F: Future>(future: F) -> F::Output {
        let mut cx = Context::from_waker(Waker::noop());
        match pin!(future).as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("future suspended"),
        }
    }

    fn detail(value: Value) -> AuthorizationDetail {
        let Value::Object(map) = value else {
            panic!("not an object");
        };
        AuthorizationDetail::from_object(map).unwrap()
    }

    enum Outcome {
        Ids(Vec<String>),
        NoDataset,
        Unavailable,
    }

    struct Datasets(Mutex<Outcome>);

    impl Datasets {
        fn new(outcome: Outcome) -> Arc<Self> {
            Arc::new(Self(Mutex::new(outcome)))
        }
    }

    impl CredentialDatasets for Datasets {
        fn credential_configuration_ids(&self) -> Vec<String> {
            vec!["identity_sd_jwt".to_owned()]
        }

        fn credential_identifiers<'a>(
            &'a self,
            _request: CredentialDatasetRequest<'a>,
        ) -> BoxFuture<'a, Result<Vec<String>, CredentialDatasetError>> {
            let result = match &*self.0.lock().unwrap() {
                Outcome::Ids(ids) => Ok(ids.clone()),
                Outcome::NoDataset => Err(CredentialDatasetError::NoDataset),
                Outcome::Unavailable => Err(CredentialDatasetError::Unavailable("down".into())),
            };
            Box::pin(async move { result })
        }
    }

    /// An inner policy that supports `other` and marks what it was asked.
    struct Inner;

    impl AuthorizationDetailsPolicy for Inner {
        fn supported_types(&self) -> Vec<AuthorizationDetailType> {
            vec![AuthorizationDetailType::try_new("other").unwrap()]
        }

        fn validate(
            &self,
            _detail: &AuthorizationDetail,
            _ctx: &AuthorizationDetailContext<'_>,
        ) -> Result<(), AuthorizationDetailRejection> {
            Ok(())
        }

        fn contains(&self, _g: &AuthorizationDetail, _r: &AuthorizationDetail) -> bool {
            true
        }

        fn describe(&self, _detail: &AuthorizationDetail) -> Option<String> {
            Some("inner".to_owned())
        }

        fn enrich<'a>(
            &'a self,
            detail: &'a AuthorizationDetail,
            _ctx: AuthorizationDetailEnrichContext<'a>,
        ) -> BoxFuture<'a, Result<AuthorizationDetail, AuthorizationDetailEnrichError>> {
            Box::pin(async move {
                let mut object = detail.as_object().clone();
                object.insert("enriched".to_owned(), json!(true));
                Ok(AuthorizationDetail::from_object(object).unwrap())
            })
        }
    }

    fn policy(outcome: Outcome) -> CredentialDetailsPolicy {
        CredentialDetailsPolicy::new(Arc::new(Inner), Datasets::new(outcome))
    }

    fn ok_policy() -> CredentialDetailsPolicy {
        policy(Outcome::Ids(vec!["a".to_owned()]))
    }

    fn client() -> ClientId {
        ClientId::try_new("client".to_owned()).unwrap()
    }

    fn valid(element: Value, stage: AuthorizationDetailStage) -> bool {
        let client = client();
        let ctx = AuthorizationDetailContext::new(&client, stage);
        ok_policy().validate(&detail(element), &ctx).is_ok()
    }

    fn credential(extra: Value) -> Value {
        let mut base =
            json!({"type": "openid_credential", "credential_configuration_id": "identity_sd_jwt"});
        base.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        base
    }

    #[test]
    fn validate_accepts_a_good_element_and_rejects_bad_ones() {
        let request = AuthorizationDetailStage::AuthorizationRequest;
        assert!(valid(credential(json!({})), request.clone()));
        assert!(valid(
            credential(json!({"claims": [{"path": ["a"]}]})),
            request.clone()
        ));
        for stage in [
            AuthorizationDetailStage::TokenRequest {
                grant_type: GrantType::ClientCredentials,
            },
            AuthorizationDetailStage::TokenRequest {
                grant_type: GrantType::JwtBearer,
            },
        ] {
            assert!(!valid(credential(json!({})), stage));
        }
        assert!(!valid(
            json!({"type": "openid_credential"}),
            request.clone()
        ));
        assert!(!valid(
            json!({"type": "openid_credential", "credential_configuration_id": 1}),
            request.clone()
        ));
        assert!(!valid(
            json!({"type": "openid_credential", "credential_configuration_id": "unknown"}),
            request.clone()
        ));
        assert!(!valid(
            credential(json!({"credential_identifiers": ["a"]})),
            request.clone()
        ));
        assert!(!valid(
            credential(json!({"format": "dc+sd-jwt"})),
            request.clone()
        ));
        assert!(!valid(credential(json!({"claims": []})), request.clone()));
        assert!(!valid(
            credential(json!({"claims": {"a": 1}})),
            request.clone()
        ));
        assert!(!valid(
            credential(json!({"claims": ["a"]})),
            request.clone()
        ));
    }

    #[test]
    fn contains_compares_id_claims_and_locations() {
        let p = ok_policy();
        let granted = detail(credential(
            json!({"claims": [{"path": ["a"]}], "locations": ["https://i.example/"]}),
        ));
        let same = detail(credential(json!({})));
        assert!(p.contains(&granted, &same));
        let same_claims = detail(credential(json!({"claims": [{"path": ["a"]}]})));
        assert!(p.contains(&granted, &same_claims));
        let other_claims = detail(credential(json!({"claims": [{"path": ["b"]}]})));
        assert!(!p.contains(&granted, &other_claims));
        let other_id =
            detail(json!({"type": "openid_credential", "credential_configuration_id": "other"}));
        assert!(!p.contains(&granted, &other_id));
        let wider = detail(credential(
            json!({"locations": ["https://i.example/", "https://x.example/"]}),
        ));
        assert!(!p.contains(&granted, &wider));
        // Claims requested but not granted.
        let plain = detail(credential(json!({})));
        assert!(!p.contains(&plain, &same_claims));
    }

    #[test]
    fn describe_and_supported_types() {
        let p = ok_policy();
        assert_eq!(
            p.describe(&detail(credential(json!({})))).as_deref(),
            Some("Credential: identity_sd_jwt")
        );
        let types: Vec<_> = p
            .supported_types()
            .iter()
            .map(|t| t.as_str().to_owned())
            .collect();
        assert_eq!(types, ["other", "openid_credential"]);
    }

    #[test]
    fn other_types_go_to_the_inner_policy() {
        let p = ok_policy();
        let client = client();
        let other = detail(json!({"type": "other"}));
        let ctx = AuthorizationDetailContext::new(
            &client,
            AuthorizationDetailStage::AuthorizationRequest,
        );
        // `valid` rejects `other` only if the call is not delegated: the inner policy accepts it,
        // while the credential rules would reject an element without a configuration ID.
        assert!(p.validate(&other, &ctx).is_ok());
        assert!(p.contains(&other, &other));
        assert_eq!(p.describe(&other).as_deref(), Some("inner"));
        let enriched =
            block_on(p.enrich(&other, AuthorizationDetailEnrichContext::new(&client, None)))
                .unwrap();
        assert_eq!(enriched.as_object().get("enriched"), Some(&json!(true)));
    }

    fn enrich(
        outcome: Outcome,
        subject: Option<&Subject>,
    ) -> Result<AuthorizationDetail, AuthorizationDetailEnrichError> {
        let client = client();
        let element = detail(credential(json!({})));
        block_on(policy(outcome).enrich(
            &element,
            AuthorizationDetailEnrichContext::new(&client, subject),
        ))
    }

    fn subject() -> Subject {
        Subject::try_new("alice".to_owned()).unwrap()
    }

    #[test]
    fn enrich_sets_the_identifiers() {
        let s = subject();
        let out = enrich(Outcome::Ids(vec!["a".to_owned(), "b".to_owned()]), Some(&s)).unwrap();
        assert_eq!(
            out.as_object().get("credential_identifiers"),
            Some(&json!(["a", "b"]))
        );
        assert_eq!(
            out.as_object().get("credential_configuration_id"),
            Some(&json!("identity_sd_jwt"))
        );
    }

    #[test]
    fn enrich_maps_port_errors() {
        let s = subject();
        assert!(matches!(
            enrich(Outcome::NoDataset, Some(&s)),
            Err(AuthorizationDetailEnrichError::Rejected)
        ));
        assert!(matches!(
            enrich(Outcome::Ids(vec![]), Some(&s)),
            Err(AuthorizationDetailEnrichError::Rejected)
        ));
        assert!(matches!(
            enrich(Outcome::Unavailable, Some(&s)),
            Err(AuthorizationDetailEnrichError::Failed(_))
        ));
        assert!(matches!(
            enrich(Outcome::Ids(vec!["a".to_owned()]), None),
            Err(AuthorizationDetailEnrichError::Rejected)
        ));
    }

    #[test]
    fn enrich_fails_on_invalid_identifiers() {
        let s = subject();
        let bad: Vec<Vec<String>> = vec![
            (0..11).map(|i| format!("id{i}")).collect(),
            vec![String::new()],
            vec!["x".repeat(256)],
            vec!["x".repeat(65)],
            vec!["a\nb".to_owned()],
            vec!["a\u{7f}".to_owned()],
            vec!["a".to_owned(), "a".to_owned()],
        ];
        for ids in bad {
            let err = enrich(Outcome::Ids(ids), Some(&s)).unwrap_err();
            let AuthorizationDetailEnrichError::Failed(e) = err else {
                panic!("expected Failed");
            };
            assert_eq!(e.to_string(), INVALID_IDENTIFIERS);
        }
        let ten: Vec<String> = (0..10).map(|i| format!("id{i}")).collect();
        assert!(enrich(Outcome::Ids(ten), Some(&s)).is_ok());
        assert!(enrich(Outcome::Ids(vec!["x".repeat(64)]), Some(&s)).is_ok());
    }
}
