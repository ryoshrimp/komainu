//! Verifying the signature of a request.

use std::fmt;
use std::sync::Arc;

use axum::http::{HeaderMap, HeaderName};
use komainu_jose::{Algorithm, JwkSet, Kid, VerifyingKey};
use sfv::{BareItem, Dictionary, InnerList, ListEntry, Parser};
use time::{Duration, OffsetDateTime};

use super::base::{MessageView, RequestView, signature_base};
use super::component::{ComponentId, SignatureAlgorithm};
use super::digest;
use super::error::SignatureError;
use super::keys::{ClientKeyResolver, KeyLookup};
use super::nonce::SignatureNonceCache;
use super::policy::RequestPolicy;
use crate::{Clock, SystemClock};

/// A signature that was verified.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedSignature {
    /// The label in `Signature-Input` and `Signature`.
    pub label: String,
    /// The covered components, in the order of the signature.
    pub components: Vec<ComponentId>,
    /// `created`.
    pub created: OffsetDateTime,
    /// `expires`, if present.
    pub expires: Option<OffsetDateTime>,
    /// `keyid`, if present.
    pub keyid: Option<String>,
    /// `tag`, if present.
    pub tag: Option<String>,
    /// `nonce`, if present.
    pub nonce: Option<String>,
}

/// Verifies the signature of a request.
#[derive(Clone)]
pub struct RequestVerifier {
    policy: RequestPolicy,
    resolver: Arc<dyn ClientKeyResolver>,
    nonces: Option<Arc<dyn SignatureNonceCache>>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for RequestVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestVerifier")
            .field("policy", &self.policy)
            .field("nonce_cache", &self.nonces.is_some())
            .finish()
    }
}

/// The signature parameters that the verifier reads (row 7).
#[derive(Default)]
struct Params {
    created: Option<i64>,
    expires: Option<i64>,
    nonce: Option<String>,
    alg: Option<String>,
    keyid: Option<String>,
    tag: Option<String>,
}

impl Params {
    fn read(inner: &InnerList) -> Result<Self, SignatureError> {
        const MALFORMED: SignatureError = SignatureError::Malformed("signature parameters");
        let mut params = Self::default();
        for (key, value) in &inner.params {
            let integer = || value.as_integer().map(i64::from).ok_or(MALFORMED);
            let string = || {
                value
                    .as_string()
                    .map(|s| s.as_str().to_owned())
                    .ok_or(MALFORMED)
            };
            match key.as_str() {
                "created" => params.created = Some(integer()?),
                "expires" => params.expires = Some(integer()?),
                "nonce" => params.nonce = Some(string()?),
                "alg" => params.alg = Some(string()?),
                "keyid" => params.keyid = Some(string()?),
                "tag" => params.tag = Some(string()?),
                _ => {}
            }
        }
        Ok(params)
    }
}

/// The Dictionary of the header (several lines are joined as one), `None` without the header.
fn read_dictionary(
    headers: &HeaderMap,
    name: &'static str,
) -> Result<Option<Dictionary>, SignatureError> {
    let malformed = SignatureError::Malformed(name);
    let mut values = Vec::new();
    for value in headers.get_all(HeaderName::from_static(name)) {
        values.push(value.to_str().map_err(|_| malformed.clone())?);
    }
    if values.is_empty() {
        return Ok(None);
    }
    Parser::new(&values.join(", "))
        .parse::<Dictionary>()
        .map(Some)
        .map_err(|_| malformed)
}

fn as_duration(duration: std::time::Duration) -> Duration {
    Duration::try_from(duration).unwrap_or(Duration::MAX)
}

fn timestamp(seconds: i64) -> Result<OffsetDateTime, SignatureError> {
    OffsetDateTime::from_unix_timestamp(seconds)
        .map_err(|_| SignatureError::Malformed("signature parameters"))
}

impl RequestVerifier {
    /// A verifier with `policy`, taking client keys from `resolver`.
    pub fn new(policy: RequestPolicy, resolver: Arc<dyn ClientKeyResolver>) -> Self {
        Self {
            policy,
            resolver,
            nonces: None,
            clock: Arc::new(SystemClock),
        }
    }

    /// Refuses a second use of the same `(client_id, nonce)` while the signature could be
    /// accepted. A signature without `nonce` is not checked.
    #[must_use]
    pub fn with_nonce_cache(mut self, cache: Arc<dyn SignatureNonceCache>) -> Self {
        self.nonces = Some(cache);
        self
    }

    /// Default `SystemClock`.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The policy.
    pub fn policy(&self) -> &RequestPolicy {
        &self.policy
    }

    /// Row 3: the label of the signature to verify.
    fn select_label(&self, inputs: &Dictionary) -> Result<String, SignatureError> {
        let mut candidates: Vec<&str> = match (&self.policy.label, &self.policy.tag) {
            (Some(label), _) => inputs
                .contains_key(label.as_str())
                .then_some(label.as_str())
                .into_iter()
                .collect(),
            (None, Some(tag)) => inputs
                .iter()
                .filter(|(_, entry)| {
                    matches!(entry, ListEntry::InnerList(inner)
                        if inner.params.get("tag").and_then(BareItem::as_string)
                            .is_some_and(|t| t.as_str() == tag))
                })
                .map(|(key, _)| key.as_str())
                .collect(),
            (None, None) => inputs.keys().map(|key| key.as_str()).collect(),
        };
        match (candidates.pop(), candidates.is_empty()) {
            (None, _) => Err(SignatureError::MissingSignature),
            (Some(label), true) => Ok(label.to_owned()),
            (Some(_), false) => Err(SignatureError::AmbiguousSignature),
        }
    }

    /// Row 14: the key that the signature of `client_id` is checked with.
    async fn select_key(
        &self,
        client_id: &str,
        keyid: Option<&str>,
    ) -> Result<VerifyingKey, SignatureError> {
        let mut set = self.lookup(client_id, KeyLookup::Cached).await?;
        let key = if let Some(keyid) = keyid {
            let kid = Kid::try_new(keyid.to_owned()).map_err(|_| SignatureError::UnknownKey)?;
            if set.find(&kid).is_none() {
                set = self.lookup(client_id, KeyLookup::Refresh).await?;
            }
            set.find(&kid).ok_or(SignatureError::UnknownKey)?
        } else {
            let mut es256 = set
                .keys()
                .iter()
                .filter(|key| key.algorithm() == Algorithm::Es256);
            match (es256.next(), es256.next()) {
                (Some(key), None) => key,
                _ => return Err(SignatureError::UnknownKey),
            }
        };
        if key.algorithm() != Algorithm::Es256 {
            return Err(SignatureError::UnsupportedAlgorithm);
        }
        Ok(key.clone())
    }

    async fn lookup(
        &self,
        client_id: &str,
        lookup: KeyLookup,
    ) -> Result<Arc<JwkSet>, SignatureError> {
        match self.resolver.keys(client_id, lookup).await {
            Ok(Some(set)) => Ok(set),
            Ok(None) => Err(SignatureError::UnknownKey),
            Err(error) => Err(SignatureError::Unavailable(error.to_string())),
        }
    }

    /// Verifies the request of `client_id`. `body` is the whole body (empty for none).
    ///
    /// # Errors
    /// The `SignatureError` of the first check that fails, in the order of the design's table
    /// (`docs/design/resource-server/http-signatures.md`, "検証の順序とエラー").
    pub async fn verify(
        &self,
        client_id: &str,
        request: &RequestView<'_>,
        body: &[u8],
    ) -> Result<VerifiedSignature, SignatureError> {
        let headers = request.headers();
        let policy = &self.policy;

        // 1, 2
        if !headers.contains_key("signature-input") || !headers.contains_key("signature") {
            return Err(SignatureError::MissingSignature);
        }
        let (Some(inputs), Some(signatures)) = (
            read_dictionary(headers, "signature-input")?,
            read_dictionary(headers, "signature")?,
        ) else {
            return Err(SignatureError::MissingSignature);
        };

        // 3, 4
        let label = self.select_label(&inputs)?;
        let Some(ListEntry::InnerList(inner)) = inputs.get(label.as_str()) else {
            return Err(SignatureError::Malformed("signature-input"));
        };
        if inner
            .items
            .iter()
            .any(|item| item.bare_item.as_string().is_none())
        {
            return Err(SignatureError::Malformed("signature-input"));
        }
        let signature = match signatures.get(label.as_str()) {
            None => return Err(SignatureError::MissingSignature),
            Some(ListEntry::Item(item)) => item
                .bare_item
                .as_byte_sequence()
                .ok_or(SignatureError::Malformed("signature"))?,
            Some(ListEntry::InnerList(_)) => return Err(SignatureError::Malformed("signature")),
        };

        // 5, 6
        let components = inner
            .items
            .iter()
            .map(|item| {
                let id = ComponentId::from_received(item)?;
                id.check_request_context()?;
                Ok(id)
            })
            .collect::<Result<Vec<_>, SignatureError>>()?;
        for (i, id) in components.iter().enumerate() {
            if components[..i].contains(id) {
                return Err(SignatureError::DuplicateComponent(id.to_string()));
            }
        }

        // 7, 8
        let params = Params::read(inner)?;
        // `created` is in whole seconds, so compare at whole seconds: the window then ends at
        // exactly `leeway` seconds, whatever the fraction of the clock.
        let now = self.clock.now();
        let now = now.replace_nanosecond(0).unwrap_or(now);
        let leeway = as_duration(policy.created_leeway);
        let created = timestamp(params.created.ok_or(SignatureError::InvalidTime)?)?;
        let expires = params.expires.map(timestamp).transpose()?;
        if let Some(expires) = expires {
            if expires < created {
                return Err(SignatureError::Malformed("signature parameters"));
            }
            if now > expires + leeway {
                return Err(SignatureError::InvalidTime);
            }
        }
        if (now - created).abs() > leeway {
            return Err(SignatureError::InvalidTime);
        }

        // 9
        if let Some(tag) = &policy.tag
            && params.tag.as_ref() != Some(tag)
        {
            return Err(SignatureError::TagMismatch);
        }

        // 10
        let missing = |id: &ComponentId| {
            (!components.contains(id)).then(|| SignatureError::MissingComponent(id.to_string()))
        };
        let extra = |when: bool, name: &str| {
            when.then(|| ComponentId::new(name).expect("a fixed valid name"))
        };
        let dpop = extra(
            policy.dpop_when_present && headers.contains_key("dpop"),
            "dpop",
        );
        let digest_id = extra(
            policy.content_digest_with_body && !body.is_empty(),
            "content-digest",
        );
        if let Some(error) = policy
            .required
            .iter()
            .chain(dpop.iter())
            .chain(digest_id.iter())
            .find_map(missing)
        {
            return Err(error);
        }

        // 11
        if params
            .alg
            .as_deref()
            .is_some_and(|alg| alg != SignatureAlgorithm::EcdsaP256Sha256.as_str())
        {
            return Err(SignatureError::UnsupportedAlgorithm);
        }

        // 12
        let digest_covered = components.iter().any(|id| id.name() == "content-digest");
        match digest::verify(headers, body) {
            Err(SignatureError::UnsupportedDigest) if !digest_covered => {}
            result => result?,
        }

        // 13
        let base = signature_base(&MessageView::Request(request.clone()), &components, inner)?;

        // 14, 15
        let key = self.select_key(client_id, params.keyid.as_deref()).await?;
        key.verify_message(base.as_bytes(), signature)
            .map_err(|_| SignatureError::InvalidSignature)?;

        // 16
        if let (Some(cache), Some(nonce)) = (&self.nonces, &params.nonce) {
            let expires_at = created + leeway + Duration::SECOND;
            match cache.check_and_record(client_id, nonce, expires_at).await {
                Ok(true) => {}
                Ok(false) => return Err(SignatureError::Replay),
                Err(error) => {
                    return Err(SignatureError::Unavailable(error.to_string()));
                }
            }
        }

        Ok(VerifiedSignature {
            label,
            components,
            created,
            expires,
            keyid: params.keyid,
            tag: params.tag,
            nonce: params.nonce,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::http::{HeaderValue, Method};
    use komainu_jose::{RsaKeySize, SigningKey};

    use super::super::keys::StaticClientKeys;
    use super::super::nonce::InMemorySignatureNonceCache;
    use super::super::sign::RequestSigner;
    use super::*;
    use crate::BoxFuture;

    const T0: i64 = 1_800_000_000;
    const URI: &str = "https://rs.example.com/resource?x=1";

    struct At(i64);

    impl Clock for At {
        fn now(&self) -> OffsetDateTime {
            OffsetDateTime::from_unix_timestamp(self.0).unwrap()
        }
    }

    fn key(kid: &str) -> SigningKey {
        SigningKey::generate_es256()
            .unwrap()
            .with_kid(Kid::try_new(kid.to_owned()).unwrap())
    }

    fn resolver(client: &str, signer_key: &SigningKey) -> Arc<StaticClientKeys> {
        let set = JwkSet::new(vec![signer_key.verifying_key()]).unwrap();
        Arc::new(StaticClientKeys::new().with_client(client, set))
    }

    fn verifier(policy: RequestPolicy, key: &SigningKey) -> RequestVerifier {
        RequestVerifier::new(policy, resolver("c", key)).with_clock(Arc::new(At(T0)))
    }

    /// A request signed at `T0 + offset`, with a body and a nonce.
    fn signed(
        signer: RequestSigner,
        offset: i64,
        nonce: Option<&str>,
    ) -> (HeaderMap, &'static [u8]) {
        let signer = signer.with_clock(Arc::new(At(T0 + offset)));
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("DPoP at"));
        let body: &'static [u8] = b"{\"a\":1}";
        signer
            .sign(&Method::POST, URI, &mut headers, body, nonce)
            .unwrap();
        (headers, body)
    }

    async fn run(
        verifier: &RequestVerifier,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<VerifiedSignature, SignatureError> {
        let view = RequestView::new(&Method::POST, URI, headers).unwrap();
        verifier.verify("c", &view, body).await
    }

    /// Headers with a hand-written `Signature-Input` value for `sig1` and a dummy signature.
    fn crafted(input: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "signature-input",
            HeaderValue::from_str(&format!("sig1={input}")).unwrap(),
        );
        headers.insert("signature", HeaderValue::from_static("sig1=:AAAA:"));
        headers
    }

    async fn crafted_error(
        policy: RequestPolicy,
        headers: &HeaderMap,
        body: &[u8],
    ) -> SignatureError {
        let k = key("k");
        run(&verifier(policy, &k), headers, body).await.unwrap_err()
    }

    #[tokio::test]
    async fn signers_pass_their_policies() {
        let k = key("c1");
        let (h, b) = signed(RequestSigner::new(k.clone()).unwrap(), 0, Some("n1"));
        let v = run(&verifier(RequestPolicy::new(), &k), &h, b)
            .await
            .unwrap();
        assert_eq!(v.label, "sig1");
        assert_eq!(v.keyid.as_deref(), Some("c1"));
        assert_eq!(v.nonce.as_deref(), Some("n1"));
        assert_eq!(v.created.unix_timestamp(), T0);
        let (h, b) = signed(RequestSigner::fapi2(k.clone()).unwrap(), 0, None);
        let v = run(&verifier(RequestPolicy::fapi2(), &k), &h, b)
            .await
            .unwrap();
        assert_eq!(v.tag.as_deref(), Some("fapi-2-request"));
        assert!(v.components.iter().any(|c| c.name() == "content-digest"));
        // The debug output has the policy and whether a nonce cache is set, nothing else.
        let text = format!("{:?}", verifier(RequestPolicy::new(), &k));
        assert!(text.contains("nonce_cache: false") && text.contains("policy"));
    }

    // Row 1
    #[tokio::test]
    async fn row1_missing_headers() {
        let k = key("k");
        let (h, b) = signed(RequestSigner::new(k.clone()).unwrap(), 0, None);
        for name in ["signature", "signature-input"] {
            let mut h = h.clone();
            h.remove(name);
            // Also when the other header is not a Dictionary.
            h.insert(
                if name == "signature" {
                    "signature-input"
                } else {
                    "signature"
                },
                HeaderValue::from_static("!!"),
            );
            assert_eq!(
                run(&verifier(RequestPolicy::new(), &k), &h, b).await,
                Err(SignatureError::MissingSignature)
            );
        }
    }

    // Row 2
    #[tokio::test]
    async fn row2_not_dictionaries() {
        let k = key("k");
        let (h, b) = signed(RequestSigner::new(k.clone()).unwrap(), 0, None);
        let v = verifier(RequestPolicy::new(), &k);
        let mut bad = h.clone();
        bad.insert("signature-input", HeaderValue::from_static("(("));
        assert_eq!(
            run(&v, &bad, b).await,
            Err(SignatureError::Malformed("signature-input"))
        );
        let mut bad = h.clone();
        bad.insert("signature", HeaderValue::from_static("(("));
        assert_eq!(
            run(&v, &bad, b).await,
            Err(SignatureError::Malformed("signature"))
        );
    }

    // Row 3
    #[tokio::test]
    async fn row3_label_selection() {
        let k = key("k");
        let two = |a: &str, b: &str| {
            let mut h = HeaderMap::new();
            h.insert(
                "signature-input",
                HeaderValue::from_str(&format!("sig1={a}, sig2={b}")).unwrap(),
            );
            h.insert(
                "signature",
                HeaderValue::from_static("sig1=:AAAA:, sig2=:AAAA:"),
            );
            h
        };
        let plain = r#"("@method");created=1800000000"#;
        // Two signatures and no label or tag.
        assert_eq!(
            crafted_error(RequestPolicy::new(), &two(plain, plain), b"").await,
            SignatureError::AmbiguousSignature
        );
        // The label picks one; a missing label is no signature.
        assert_eq!(
            crafted_error(
                RequestPolicy::new().with_label("sig9").unwrap(),
                &two(plain, plain),
                b""
            )
            .await,
            SignatureError::MissingSignature
        );
        // No tag matches.
        assert_eq!(
            crafted_error(RequestPolicy::fapi2(), &crafted(plain), b"").await,
            SignatureError::MissingSignature
        );
        let fapi = r#"("@method");created=1800000000;tag="fapi-2-request""#;
        // A member of the wrong shape is not a candidate, so `sig2` is the only one.
        let fapi_only = {
            let mut h = HeaderMap::new();
            h.insert(
                "signature-input",
                HeaderValue::from_str(&format!("sig1=1, sig2={fapi}")).unwrap(),
            );
            h.insert(
                "signature",
                HeaderValue::from_static("sig1=:AAAA:, sig2=:AAAA:"),
            );
            h
        };
        assert_eq!(
            crafted_error(RequestPolicy::fapi2(), &fapi_only, b"").await,
            SignatureError::MissingComponent("\"@target-uri\"".to_owned())
        );
        // Both tagged for FAPI.
        assert_eq!(
            crafted_error(RequestPolicy::fapi2(), &two(fapi, fapi), b"").await,
            SignatureError::AmbiguousSignature
        );
        // `sig1` with another tag is skipped and `sig2` (FAPI) is verified.
        let (signed_h, b) = signed(
            RequestSigner::fapi2(k.clone())
                .unwrap()
                .with_label("sig2")
                .unwrap(),
            0,
            None,
        );
        let mut h = signed_h;
        let existing = h
            .get("signature-input")
            .unwrap()
            .to_str()
            .unwrap()
            .to_owned();
        h.insert(
            "signature-input",
            HeaderValue::from_str(&format!(
                "sig1=(\"@method\");created=1800000000;tag=\"other\", {existing}"
            ))
            .unwrap(),
        );
        let sig = h.get("signature").unwrap().to_str().unwrap().to_owned();
        h.insert(
            "signature",
            HeaderValue::from_str(&format!("sig1=:AAAA:, {sig}")).unwrap(),
        );
        let v = run(&verifier(RequestPolicy::fapi2(), &k), &h, b)
            .await
            .unwrap();
        assert_eq!(v.label, "sig2");
    }

    // Row 4
    #[tokio::test]
    async fn row4_member_shapes() {
        let p = RequestPolicy::new;
        assert_eq!(
            crafted_error(p(), &crafted("1"), b"").await,
            SignatureError::Malformed("signature-input")
        );
        assert_eq!(
            crafted_error(p(), &crafted("(1)"), b"").await,
            SignatureError::Malformed("signature-input")
        );
        let mut h = crafted(r#"("@method");created=1800000000"#);
        h.insert("signature", HeaderValue::from_static("sig2=:AAAA:"));
        assert_eq!(
            crafted_error(p(), &h, b"").await,
            SignatureError::MissingSignature
        );
        h.insert("signature", HeaderValue::from_static("sig1=1"));
        assert_eq!(
            crafted_error(p(), &h, b"").await,
            SignatureError::Malformed("signature")
        );
    }

    // Rows 5 and 6
    #[tokio::test]
    async fn row5_and_6_components() {
        let p = RequestPolicy::new;
        assert_eq!(
            crafted_error(p(), &crafted(r#"("Host");created=1800000000"#), b"").await,
            SignatureError::Malformed("component")
        );
        assert!(matches!(
            crafted_error(
                p(),
                &crafted(r#"("@query-param";name="a");created=1800000000"#),
                b""
            )
            .await,
            SignatureError::UnsupportedComponent(_)
        ));
        for (component, shown) in [
            ("\"@method\";req", "\"@method\";req"),
            ("\"@status\"", "\"@status\""),
            ("\"authorization\";sf", "\"authorization\";sf"),
            ("\"x-a\";key=\"m\"", "\"x-a\";key=\"m\""),
        ] {
            let input = crafted(&format!("({component});created=1800000000"));
            assert_eq!(
                crafted_error(p(), &input, b"").await,
                SignatureError::UnsupportedComponent(shown.to_owned())
            );
            // Later rows are also violated (fapi2 requires components, the tag is missing),
            // but row 5 comes first.
            let input = crafted(&format!("({component});created=1800000000;tag=\"x\""));
            let policy = RequestPolicy::fapi2().with_label("sig1").unwrap();
            assert_eq!(
                crafted_error(policy, &input, b"body").await,
                SignatureError::UnsupportedComponent(shown.to_owned())
            );
        }
        assert_eq!(
            crafted_error(
                p(),
                &crafted(r#"("@method" "@method");created=1800000000"#),
                b""
            )
            .await,
            SignatureError::DuplicateComponent("\"@method\"".to_owned())
        );
    }

    // Row 7
    #[tokio::test]
    async fn row7_parameter_types() {
        for params in [
            r#"created="x""#,
            "created=1800000000;expires=\"x\"",
            "created=1800000000;nonce=1",
            "created=1800000000;alg=tok",
            "created=1800000000;keyid=1",
            "created=1800000000;tag=2",
        ] {
            assert_eq!(
                crafted_error(
                    RequestPolicy::new(),
                    &crafted(&format!("(\"@method\");{params}")),
                    b""
                )
                .await,
                SignatureError::Malformed("signature parameters"),
                "{params}"
            );
        }
    }

    // Row 8
    #[tokio::test]
    async fn row8_time() {
        let p = RequestPolicy::new;
        let input = |params: &str| crafted(&format!("(\"@method\"){params}"));
        assert_eq!(
            crafted_error(p(), &input(""), b"").await,
            SignatureError::InvalidTime
        );
        assert_eq!(
            crafted_error(p(), &input(";created=1800000061"), b"").await,
            SignatureError::InvalidTime
        );
        assert_eq!(
            crafted_error(p(), &input(";created=1799999939"), b"").await,
            SignatureError::InvalidTime
        );
        assert_eq!(
            crafted_error(p(), &input(";created=1800000000;expires=1799999999"), b"").await,
            SignatureError::Malformed("signature parameters")
        );
        // `expires` over by more than the leeway.
        assert_eq!(
            crafted_error(p(), &input(";created=1799999900;expires=1799999939"), b"").await,
            SignatureError::InvalidTime
        );
        // Out of range as a time.
        assert_eq!(
            crafted_error(p(), &input(";created=999999999999999"), b"").await,
            SignatureError::Malformed("signature parameters")
        );
    }

    #[tokio::test]
    async fn row8_created_boundaries() {
        let k = key("c1");
        for (offset, ok) in [(-60, true), (60, true), (-61, false), (61, false)] {
            let (h, b) = signed(RequestSigner::new(k.clone()).unwrap(), offset, None);
            let result = run(&verifier(RequestPolicy::new(), &k), &h, b).await;
            if ok {
                assert!(result.is_ok(), "{offset}");
            } else {
                assert_eq!(result, Err(SignatureError::InvalidTime), "{offset}");
            }
        }
        // With a nonce cache, the end of the window passes too (its `expires_at` is checked
        // with a fixed clock in `row16_nonce`).
        let (h, b) = signed(RequestSigner::new(k.clone()).unwrap(), -60, Some("edge"));
        let recording = Arc::new(Recording(Mutex::new(Vec::new()), Ok(true)));
        let v = verifier(RequestPolicy::new(), &k).with_nonce_cache(recording);
        assert!(run(&v, &h, b).await.is_ok());
    }

    // Row 9
    #[tokio::test]
    async fn row9_tag_mismatch() {
        let k = key("c1");
        let (h, b) = signed(
            RequestSigner::new(k.clone())
                .unwrap()
                .with_tag("other")
                .unwrap(),
            0,
            None,
        );
        let policy = RequestPolicy::new()
            .with_label("sig1")
            .unwrap()
            .with_tag("fapi-2-request")
            .unwrap();
        assert_eq!(
            run(&verifier(policy, &k), &h, b).await,
            Err(SignatureError::TagMismatch)
        );
    }

    // Row 10
    #[tokio::test]
    async fn row10_required_components() {
        let base = r#"("@method" "@target-uri" "authorization");created=1800000000"#;
        let policy =
            RequestPolicy::new().with_required_component(ComponentId::new("x-extra").unwrap());
        assert_eq!(
            crafted_error(policy, &crafted(base), b"").await,
            SignatureError::MissingComponent("\"x-extra\"".to_owned())
        );
        let mut h = crafted(base);
        h.insert("dpop", HeaderValue::from_static("proof"));
        let policy = RequestPolicy::new().require_dpop_when_present(true);
        assert_eq!(
            crafted_error(policy, &h, b"").await,
            SignatureError::MissingComponent("\"dpop\"".to_owned())
        );
        let policy = RequestPolicy::new().require_content_digest_with_body(true);
        assert_eq!(
            crafted_error(policy, &crafted(base), b"body").await,
            SignatureError::MissingComponent("\"content-digest\"".to_owned())
        );
        // Not required without a DPoP header or a body.
        let k = key("c1");
        let (h, b) = signed(RequestSigner::new(k.clone()).unwrap(), 0, None);
        let v = verifier(
            RequestPolicy::new().with_required_component(ComponentId::new("@method").unwrap()),
            &k,
        );
        assert!(run(&v, &h, b).await.is_ok());
    }

    // Row 11
    #[tokio::test]
    async fn row11_algorithm() {
        assert_eq!(
            crafted_error(
                RequestPolicy::new(),
                &crafted(r#"("@method");created=1800000000;alg="rsa-v1_5-sha256""#),
                b""
            )
            .await,
            SignatureError::UnsupportedAlgorithm
        );
    }

    // Row 12
    #[tokio::test]
    async fn row12_content_digest() {
        let p = RequestPolicy::new;
        let covered = crafted(r#"("@method" "content-digest");created=1800000000"#);
        let uncovered = crafted(r#"("@method");created=1800000000"#);
        let with = |mut h: HeaderMap, value: &'static str| {
            h.insert("content-digest", HeaderValue::from_static(value));
            h
        };
        // A `sha-256` member that differs is refused even when not covered.
        assert_eq!(
            crafted_error(p(), &with(uncovered.clone(), "sha-256=:AQ==:"), b"x").await,
            SignatureError::DigestMismatch
        );
        // No `sha-256`: refused when covered, ignored when not (the next row's error shows
        // that the check passed).
        assert_eq!(
            crafted_error(p(), &with(covered, "sha-512=:AQ==:"), b"x").await,
            SignatureError::UnsupportedDigest
        );
        assert_eq!(
            crafted_error(p(), &with(uncovered.clone(), "sha-512=:AQ==:"), b"x").await,
            SignatureError::InvalidSignature
        );
        assert_eq!(
            crafted_error(p(), &with(uncovered, "nope!"), b"x").await,
            SignatureError::Malformed("content-digest")
        );
    }

    // Row 13
    #[tokio::test]
    async fn row13_component_not_found() {
        assert_eq!(
            crafted_error(
                RequestPolicy::new(),
                &crafted(r#"("x-missing");created=1800000000"#),
                b""
            )
            .await,
            SignatureError::ComponentNotFound("\"x-missing\"".to_owned())
        );
    }

    /// Counts the lookups.
    #[derive(Default)]
    struct Counting {
        inner: StaticClientKeys,
        cached: AtomicUsize,
        refresh: AtomicUsize,
    }

    impl ClientKeyResolver for Counting {
        fn keys<'a>(
            &'a self,
            client_id: &'a str,
            lookup: KeyLookup,
        ) -> BoxFuture<'a, Result<Option<Arc<JwkSet>>, Box<dyn std::error::Error + Send + Sync>>>
        {
            let counter = match lookup {
                KeyLookup::Refresh => &self.refresh,
                _ => &self.cached,
            };
            counter.fetch_add(1, Ordering::SeqCst);
            self.inner.keys(client_id, lookup)
        }
    }

    struct Failing;

    impl ClientKeyResolver for Failing {
        fn keys<'a>(
            &'a self,
            _: &'a str,
            _: KeyLookup,
        ) -> BoxFuture<'a, Result<Option<Arc<JwkSet>>, Box<dyn std::error::Error + Send + Sync>>>
        {
            Box::pin(async { Err("store down".into()) })
        }
    }

    // Row 14
    #[tokio::test]
    async fn row14_key_selection() {
        let k2 = key("k2");
        let k1 = key("k1");
        let (h, b) = signed(RequestSigner::new(k2).unwrap(), 0, None);
        let counting = Arc::new(Counting {
            inner: StaticClientKeys::new()
                .with_client("c", JwkSet::new(vec![k1.verifying_key()]).unwrap()),
            ..Counting::default()
        });
        let v = RequestVerifier::new(RequestPolicy::new(), counting.clone())
            .with_clock(Arc::new(At(T0)));
        assert_eq!(run(&v, &h, b).await, Err(SignatureError::UnknownKey));
        assert_eq!(counting.cached.load(Ordering::SeqCst), 1);
        assert_eq!(counting.refresh.load(Ordering::SeqCst), 1);

        // An unknown client.
        let v = RequestVerifier::new(RequestPolicy::new(), Arc::new(StaticClientKeys::new()))
            .with_clock(Arc::new(At(T0)));
        assert_eq!(run(&v, &h, b).await, Err(SignatureError::UnknownKey));
        // A failing lookup.
        let v = RequestVerifier::new(RequestPolicy::new(), Arc::new(Failing))
            .with_clock(Arc::new(At(T0)));
        assert_eq!(
            run(&v, &h, b).await,
            Err(SignatureError::Unavailable("store down".to_owned()))
        );

        // An RSA key chosen by `keyid`.
        let rsa = SigningKey::generate_rsa(RsaKeySize::Bits2048)
            .unwrap()
            .with_kid(Kid::try_new("k2".to_owned()).unwrap());
        let v = RequestVerifier::new(RequestPolicy::new(), resolver("c", &rsa))
            .with_clock(Arc::new(At(T0)));
        assert_eq!(
            run(&v, &h, b).await,
            Err(SignatureError::UnsupportedAlgorithm)
        );
    }

    #[tokio::test]
    async fn row14_without_keyid_needs_exactly_one_es256_key() {
        let a = key("a");
        let rsa = SigningKey::generate_rsa(RsaKeySize::Bits2048).unwrap();
        let input = crafted(r#"("@method");created=1800000000"#);
        let b = b"";
        let verify_with = |keys: Vec<VerifyingKey>| {
            let v = RequestVerifier::new(
                RequestPolicy::new(),
                Arc::new(StaticClientKeys::new().with_client("c", JwkSet::new(keys).unwrap())),
            )
            .with_clock(Arc::new(At(T0)));
            let input = input.clone();
            async move { run(&v, &input, b).await }
        };
        // None: no key. Two: ambiguous. Both are `UnknownKey`.
        assert_eq!(
            verify_with(vec![rsa.verifying_key()]).await,
            Err(SignatureError::UnknownKey)
        );
        assert_eq!(
            verify_with(vec![a.verifying_key(), key("b").verifying_key()]).await,
            Err(SignatureError::UnknownKey)
        );
        // One ES256 key next to an RSA key is used (the dummy signature then fails row 15).
        assert_eq!(
            verify_with(vec![rsa.verifying_key(), a.verifying_key()]).await,
            Err(SignatureError::InvalidSignature)
        );
    }

    // Row 15
    #[tokio::test]
    async fn row15_invalid_signature() {
        let signer_key = key("c1");
        let (h, b) = signed(RequestSigner::new(signer_key).unwrap(), 0, None);
        // Another key under the same kid.
        let other = key("c1");
        assert_eq!(
            run(&verifier(RequestPolicy::new(), &other), &h, b).await,
            Err(SignatureError::InvalidSignature)
        );
        // A covered header changed after signing.
        let k = key("c1");
        let (mut h, b) = signed(RequestSigner::new(k.clone()).unwrap(), 0, None);
        h.insert("authorization", HeaderValue::from_static("DPoP other"));
        let (mut h2, b2) = signed(RequestSigner::new(k.clone()).unwrap(), 0, None);
        h2.insert("signature", HeaderValue::from_static("sig1=:AAAA:"));
        assert_eq!(
            run(&verifier(RequestPolicy::new(), &k), &h2, b2).await,
            Err(SignatureError::InvalidSignature)
        );
        // `authorization` is covered by `RequestSigner`, so the change breaks it.
        assert_eq!(
            run(&verifier(RequestPolicy::new(), &k), &h, b).await,
            Err(SignatureError::InvalidSignature)
        );
    }

    /// Records the `expires_at` it is given.
    struct Recording(Mutex<Vec<OffsetDateTime>>, Result<bool, &'static str>);

    impl SignatureNonceCache for Recording {
        fn check_and_record<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            expires_at: OffsetDateTime,
        ) -> BoxFuture<'a, Result<bool, Box<dyn std::error::Error + Send + Sync>>> {
            self.0.lock().unwrap().push(expires_at);
            let result = self.1.map_err(Into::into);
            Box::pin(async move { result })
        }
    }

    // Row 16
    #[tokio::test]
    async fn row16_nonce() {
        let k = key("c1");
        let (h, b) = signed(RequestSigner::new(k.clone()).unwrap(), -60, Some("n"));
        let recording = Arc::new(Recording(Mutex::new(Vec::new()), Ok(true)));
        let v = verifier(RequestPolicy::new(), &k).with_nonce_cache(recording.clone());
        assert!(run(&v, &h, b).await.is_ok());
        // created (T0 - 60) + leeway (60) + 1 second.
        assert_eq!(
            recording.0.lock().unwrap().as_slice(),
            [OffsetDateTime::from_unix_timestamp(T0 + 1).unwrap()]
        );
        // Without a nonce nothing is recorded.
        let (h, b) = signed(RequestSigner::new(k.clone()).unwrap(), 0, None);
        assert!(run(&v, &h, b).await.is_ok());
        assert_eq!(recording.0.lock().unwrap().len(), 1);

        let (h, b) = signed(RequestSigner::new(k.clone()).unwrap(), 0, Some("n"));
        let replay = Arc::new(Recording(Mutex::new(Vec::new()), Ok(false)));
        let v = verifier(RequestPolicy::new(), &k).with_nonce_cache(replay);
        assert_eq!(run(&v, &h, b).await, Err(SignatureError::Replay));
        let broken = Arc::new(Recording(Mutex::new(Vec::new()), Err("full")));
        let v = verifier(RequestPolicy::new(), &k).with_nonce_cache(broken);
        assert_eq!(
            run(&v, &h, b).await,
            Err(SignatureError::Unavailable("full".to_owned()))
        );
    }

    #[tokio::test]
    async fn in_memory_nonce_cache_replays_per_client() {
        let k = key("c1");
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let signer = RequestSigner::new(k.clone())
            .unwrap()
            .with_clock(Arc::new(At(now)));
        let mut h = HeaderMap::new();
        signer
            .sign(&Method::POST, URI, &mut h, b"x", Some("n"))
            .unwrap();
        let set = JwkSet::new(vec![k.verifying_key()]).unwrap();
        let resolver = Arc::new(
            StaticClientKeys::new()
                .with_client("c", set.clone())
                .with_client("d", set),
        );
        let v = RequestVerifier::new(RequestPolicy::new(), resolver)
            .with_nonce_cache(Arc::new(InMemorySignatureNonceCache::new()));
        let view = RequestView::new(&Method::POST, URI, &h).unwrap();
        assert!(v.verify("c", &view, b"x").await.is_ok());
        assert_eq!(
            v.verify("c", &view, b"x").await,
            Err(SignatureError::Replay)
        );
        assert!(v.verify("d", &view, b"x").await.is_ok());
    }
}
