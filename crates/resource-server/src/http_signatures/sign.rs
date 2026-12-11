//! Signing responses and requests (RFC 9421 §3.1).

use std::fmt;
use std::sync::Arc;

use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use sfv::{BareItem, Dictionary, InnerList, Item, ListEntry, Parameters, Parser};

use super::base::{BaseError, MessageView, RequestView, signature_base};
use super::component::ComponentId;
use super::digest::content_digest;
use super::error::{ConfigError, SignatureError, SigningError};
use super::verify::VerifiedSignature;
use crate::{Clock, SystemClock};
use komainu_jose::{Algorithm, Kid, SigningKey, VerifyingKey};

/// `"sig1"`, the default label.
pub const DEFAULT_LABEL: &str = "sig1";
/// `"fapi-2-response"`, the `tag` of FAPI 2.0 Http Signatures for a response.
pub const FAPI2_RESPONSE_TAG: &str = "fapi-2-response";
/// `"fapi-2-request"`, the `tag` of FAPI 2.0 Http Signatures for a request.
pub const FAPI2_REQUEST_TAG: &str = "fapi-2-request";

const SIGNATURE_INPUT: HeaderName = HeaderName::from_static("signature-input");
const SIGNATURE: HeaderName = HeaderName::from_static("signature");
const CONTENT_DIGEST: HeaderName = HeaderName::from_static("content-digest");

/// What a response signer and a request signer share.
#[derive(Clone)]
struct Core {
    key: SigningKey,
    kid: Kid,
    label: String,
    tag: Option<String>,
    clock: Arc<dyn Clock>,
}

pub(super) fn check_label(label: &str) -> Result<(), ConfigError> {
    sfv::Key::from_string(label.to_owned())
        .map(|_| ())
        .map_err(|_| ConfigError::InvalidLabel)
}

pub(super) fn check_tag(tag: &str) -> Result<(), ConfigError> {
    if tag.is_empty() || sfv::String::from_string(tag.to_owned()).is_err() {
        return Err(ConfigError::InvalidTag);
    }
    Ok(())
}

impl Core {
    fn new(key: SigningKey, tag: Option<&str>) -> Result<Self, ConfigError> {
        if key.algorithm() != Algorithm::Es256 {
            return Err(ConfigError::UnsupportedKey);
        }
        let kid = key.kid().cloned().ok_or(ConfigError::MissingKid)?;
        Ok(Self {
            key,
            kid,
            label: DEFAULT_LABEL.to_owned(),
            tag: tag.map(str::to_owned),
            clock: Arc::new(SystemClock),
        })
    }

    fn with_label(mut self, label: &str) -> Result<Self, ConfigError> {
        check_label(label)?;
        label.clone_into(&mut self.label);
        Ok(self)
    }

    fn with_tag(mut self, tag: &str) -> Result<Self, ConfigError> {
        check_tag(tag)?;
        self.tag = Some(tag.to_owned());
        Ok(self)
    }

    /// Signs `message` for `components`; `headers` are the ones of the message. Returns the new
    /// values of `Signature-Input` and `Signature`, the existing members kept.
    fn sign(
        &self,
        message: &MessageView<'_>,
        components: &[ComponentId],
        nonce: Option<&str>,
        headers: &HeaderMap,
    ) -> Result<(HeaderValue, HeaderValue), SigningError> {
        // Read the existing dictionaries first, so a clash stops before anything is changed.
        let mut inputs = read_dictionary(headers, &SIGNATURE_INPUT, "signature-input")?;
        let mut signatures = read_dictionary(headers, &SIGNATURE, "signature")?;
        if inputs.contains_key(self.label.as_str()) || signatures.contains_key(self.label.as_str())
        {
            return Err(SigningError::LabelInUse(self.label.clone()));
        }

        let mut params = Parameters::new();
        let created = self.clock.now().unix_timestamp();
        params.insert(
            sfv::key_ref("created").to_owned(),
            BareItem::Integer(sfv::Integer::try_from(created).map_err(|_| SigningError::Signing)?),
        );
        params.insert(
            sfv::key_ref("keyid").to_owned(),
            string_item(&self.kid.to_string()).ok_or(SigningError::Signing)?,
        );
        if let Some(nonce) = nonce {
            params.insert(
                sfv::key_ref("nonce").to_owned(),
                string_item(nonce).ok_or(SigningError::Signing)?,
            );
        }
        if let Some(tag) = &self.tag {
            params.insert(
                sfv::key_ref("tag").to_owned(),
                string_item(tag).ok_or(SigningError::Signing)?,
            );
        }
        let inner = InnerList::with_params(
            components.iter().map(ComponentId::to_item).collect(),
            params,
        );

        let base = signature_base(message, components, &inner).map_err(|error| match error {
            BaseError::Unsupported(_) => {
                debug_assert!(false, "the signers only use supported components");
                SigningError::Signing
            }
            BaseError::NotFound(id) => SigningError::ComponentNotFound(id),
            BaseError::Malformed(what) => SigningError::Malformed(what),
        })?;
        let signature = self
            .key
            .sign_message(base.as_bytes())
            .map_err(|_| SigningError::Signing)?;

        let label = sfv::Key::from_string(self.label.clone()).map_err(|_| SigningError::Signing)?;
        inputs.insert(label.clone(), ListEntry::InnerList(inner));
        signatures.insert(label, ListEntry::Item(Item::new(signature)));
        Ok((write_dictionary(&inputs)?, write_dictionary(&signatures)?))
    }
}

fn string_item(value: &str) -> Option<BareItem> {
    sfv::String::from_string(value.to_owned())
        .ok()
        .map(BareItem::String)
}

/// The Dictionary in the header `name` (all its lines, joined), empty without the header.
fn read_dictionary(
    headers: &HeaderMap,
    name: &HeaderName,
    what: &'static str,
) -> Result<Dictionary, SigningError> {
    let mut values = Vec::new();
    for value in headers.get_all(name) {
        values.push(value.to_str().map_err(|_| SigningError::Malformed(what))?);
    }
    if values.is_empty() {
        return Ok(Dictionary::new());
    }
    Parser::new(&values.join(", "))
        .parse::<Dictionary>()
        .map_err(|_| SigningError::Malformed(what))
}

fn write_dictionary(dictionary: &Dictionary) -> Result<HeaderValue, SigningError> {
    let mut serializer = sfv::DictSerializer::new();
    serializer.members(dictionary.iter());
    let text = serializer.finish().ok_or(SigningError::Signing)?;
    HeaderValue::from_str(&text).map_err(|_| SigningError::Signing)
}

/// Sets `Content-Digest` for a body, or removes a stale one when there is no body.
fn set_content_digest(headers: &mut HeaderMap, body: &[u8]) {
    if body.is_empty() {
        headers.remove(&CONTENT_DIGEST);
    } else {
        headers.insert(CONTENT_DIGEST, content_digest(body));
    }
}

fn component(name: &str) -> ComponentId {
    ComponentId::new(name).expect("a fixed component name is valid")
}

/// Signs responses with an ES256 key.
#[derive(Clone)]
pub struct ResponseSigner {
    core: Core,
    include_request_signature: bool,
}

impl fmt::Debug for ResponseSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseSigner")
            .field("kid", &self.core.kid.to_string())
            .field("label", &self.core.label)
            .field("tag", &self.core.tag)
            .finish()
    }
}

impl ResponseSigner {
    /// No tag, label `sig1`.
    ///
    /// # Errors
    /// `ConfigError::UnsupportedKey` unless `key.algorithm()` is `Es256`;
    /// `ConfigError::MissingKid` when `key.kid()` is `None`.
    pub fn new(key: SigningKey) -> Result<Self, ConfigError> {
        Ok(Self {
            core: Core::new(key, None)?,
            include_request_signature: false,
        })
    }

    /// `new` with the tag `fapi-2-response` and
    /// [`with_request_signature(true)`](Self::with_request_signature)
    /// (FAPI 2.0 Http Signatures §5.3.2.1).
    ///
    /// # Errors
    /// As [`new`](Self::new).
    pub fn fapi2(key: SigningKey) -> Result<Self, ConfigError> {
        Ok(Self {
            core: Core::new(key, Some(FAPI2_RESPONSE_TAG))?,
            include_request_signature: true,
        })
    }

    /// # Errors
    /// `ConfigError::InvalidLabel` unless an sf-key.
    pub fn with_label(self, label: &str) -> Result<Self, ConfigError> {
        Ok(Self {
            core: self.core.with_label(label)?,
            ..self
        })
    }

    /// # Errors
    /// `ConfigError::InvalidTag` when the tag is empty or has a character outside visible
    /// ASCII and space.
    pub fn with_tag(self, tag: &str) -> Result<Self, ConfigError> {
        Ok(Self {
            core: self.core.with_tag(tag)?,
            ..self
        })
    }

    /// Whether the response signature covers the request's `Signature-Input` and `Signature`
    /// (`"signature-input";req;key` and `"signature";req;key`). The default is `false`: RFC 9421
    /// §2.4 does not recommend it. [`fapi2`](Self::fapi2) sets `true`, which FAPI 2.0 Http
    /// Signatures §5.3.2.1 requires.
    #[must_use]
    pub fn with_request_signature(mut self, include: bool) -> Self {
        self.include_request_signature = include;
        self
    }

    /// Default `SystemClock`.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.core.clock = clock;
        self
    }

    /// The public key, with its kid, to publish (see `jwks_router`).
    pub fn verifying_key(&self) -> VerifyingKey {
        self.core.key.verifying_key()
    }

    /// Signs a response to `request`. Sets `Content-Digest` when `body` is not empty
    /// (replacing one the handler set), then adds this signature to `Signature-Input` and
    /// `Signature` (keeping members already there). With an empty `body` an existing
    /// `Content-Digest` is removed.
    ///
    /// # Errors
    /// `SigningError::LabelInUse` when the label is taken, `Malformed` when an existing
    /// `Signature-Input` or `Signature` is not a Dictionary, `ComponentNotFound` when
    /// `request_signature` names a signature the request does not have. On an error `headers`
    /// is unchanged.
    pub fn sign(
        &self,
        request: &RequestView<'_>,
        request_signature: Option<&VerifiedSignature>,
        status: StatusCode,
        headers: &mut HeaderMap,
        body: &[u8],
    ) -> Result<(), SigningError> {
        // Work on a copy, so a failure leaves `headers` as it was.
        let mut work = headers.clone();
        set_content_digest(&mut work, body);
        let mut components = vec![component("@status")];
        if !body.is_empty() {
            components.push(component("content-digest"));
        }
        components.push(component("@method").req());
        components.push(component("@target-uri").req());
        if request.headers().contains_key(&CONTENT_DIGEST) {
            components.push(component("content-digest").req());
        }
        if let Some(signature) = request_signature {
            // RFC 9421 §2.4: sign every component of the request's signature.
            for covered in &signature.components {
                let covered = covered.clone().req();
                if !components.contains(&covered) {
                    components.push(covered);
                }
            }
            if self.include_request_signature {
                for name in ["signature-input", "signature"] {
                    components.push(
                        component(name)
                            .req()
                            .key(&signature.label)
                            .map_err(|_| SigningError::Signing)?,
                    );
                }
            }
        }
        let message = MessageView::Response {
            status,
            headers: &work,
            request: Some(request.clone()),
        };
        let (input, signature) = self.core.sign(&message, &components, None, &work)?;
        work.insert(SIGNATURE_INPUT, input);
        work.insert(SIGNATURE, signature);
        *headers = work;
        Ok(())
    }
}

/// Signs requests with an ES256 key: for clients and for tests.
#[derive(Clone)]
pub struct RequestSigner {
    core: Core,
}

impl fmt::Debug for RequestSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestSigner")
            .field("kid", &self.core.kid.to_string())
            .field("label", &self.core.label)
            .field("tag", &self.core.tag)
            .finish()
    }
}

impl RequestSigner {
    /// No tag, label `sig1`. Errors as [`ResponseSigner::new`].
    ///
    /// # Errors
    /// As [`ResponseSigner::new`].
    pub fn new(key: SigningKey) -> Result<Self, ConfigError> {
        Ok(Self {
            core: Core::new(key, None)?,
        })
    }

    /// `new` with the tag `fapi-2-request`.
    ///
    /// # Errors
    /// As [`new`](Self::new).
    pub fn fapi2(key: SigningKey) -> Result<Self, ConfigError> {
        Ok(Self {
            core: Core::new(key, Some(FAPI2_REQUEST_TAG))?,
        })
    }

    /// # Errors
    /// `ConfigError::InvalidLabel` unless an sf-key.
    pub fn with_label(self, label: &str) -> Result<Self, ConfigError> {
        Ok(Self {
            core: self.core.with_label(label)?,
        })
    }

    /// # Errors
    /// `ConfigError::InvalidTag` when the tag is empty or has a character outside visible
    /// ASCII and space.
    pub fn with_tag(self, tag: &str) -> Result<Self, ConfigError> {
        Ok(Self {
            core: self.core.with_tag(tag)?,
        })
    }

    /// Default `SystemClock`.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.core.clock = clock;
        self
    }

    /// Signs a request. Sets `Content-Digest` when `body` is not empty (an empty `body`
    /// removes an existing one), then adds the signature. `nonce`, when given, becomes the
    /// `nonce` parameter.
    ///
    /// # Errors
    /// `SigningError::Malformed("target uri")` when `target_uri` is not an absolute `http` or
    /// `https` URI; `SigningError::Signing` when `nonce` has a character outside visible ASCII
    /// and space; otherwise as [`ResponseSigner::sign`]. On an error `headers` is unchanged.
    pub fn sign(
        &self,
        method: &Method,
        target_uri: &str,
        headers: &mut HeaderMap,
        body: &[u8],
        nonce: Option<&str>,
    ) -> Result<(), SigningError> {
        // Work on a copy, so a failure leaves `headers` as it was.
        let mut work = headers.clone();
        set_content_digest(&mut work, body);
        let mut components = vec![component("@method"), component("@target-uri")];
        for name in ["authorization", "dpop"] {
            if work.contains_key(name) {
                components.push(component(name));
            }
        }
        if !body.is_empty() {
            components.push(component("content-digest"));
        }
        let view = RequestView::new(method, target_uri, &work).map_err(|error| match error {
            SignatureError::Malformed(what) => SigningError::Malformed(what),
            _ => SigningError::Signing,
        })?;
        let (input, signature) =
            self.core
                .sign(&MessageView::Request(view), &components, nonce, &work)?;
        work.insert(SIGNATURE_INPUT, input);
        work.insert(SIGNATURE, signature);
        *headers = work;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use komainu_jose::RsaKeySize;
    use time::OffsetDateTime;

    use super::*;

    struct FixedClock;

    impl Clock for FixedClock {
        fn now(&self) -> OffsetDateTime {
            OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
        }
    }

    fn key(kid: &str) -> SigningKey {
        SigningKey::generate_es256()
            .unwrap()
            .with_kid(Kid::try_new(kid.to_owned()).unwrap())
    }

    fn header(headers: &HeaderMap, name: &str) -> String {
        headers.get(name).unwrap().to_str().unwrap().to_owned()
    }

    /// The Byte Sequence of `label` in the `Signature` header.
    fn signature_bytes(headers: &HeaderMap, label: &str) -> Vec<u8> {
        let dictionary = read_dictionary(headers, &SIGNATURE, "signature").unwrap();
        let ListEntry::Item(item) = dictionary.get(label).unwrap() else {
            panic!("not an item")
        };
        item.bare_item.as_byte_sequence().unwrap().to_vec()
    }

    /// The components and the Inner List of `label` in `Signature-Input`.
    fn input_list(headers: &HeaderMap, label: &str) -> (Vec<ComponentId>, InnerList) {
        let dictionary = read_dictionary(headers, &SIGNATURE_INPUT, "signature-input").unwrap();
        let ListEntry::InnerList(inner) = dictionary.get(label).unwrap().clone() else {
            panic!("not an inner list")
        };
        let components = inner
            .items
            .iter()
            .map(|item| ComponentId::from_received(item).unwrap())
            .collect();
        (components, inner)
    }

    /// A request signed by a client, with a body.
    fn signed_request() -> (Method, String, HeaderMap, VerifiedSignature) {
        let signer = RequestSigner::fapi2(key("c1"))
            .unwrap()
            .with_clock(Arc::new(FixedClock));
        let method = Method::POST;
        let uri = "https://rs.example.com/resource?x=1".to_owned();
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("DPoP at"));
        signer
            .sign(&method, &uri, &mut headers, b"{\"a\":1}", None)
            .unwrap();
        let (components, _) = input_list(&headers, "sig1");
        let verified = VerifiedSignature {
            label: "sig1".to_owned(),
            components,
            created: FixedClock.now(),
            expires: None,
            keyid: Some("c1".to_owned()),
            tag: Some(FAPI2_REQUEST_TAG.to_owned()),
            nonce: None,
        };
        (method, uri, headers, verified)
    }

    const RESPONSE_INPUT: &str = "sig1=(\"@status\" \"content-digest\" \"@method\";req \"@target-uri\";req \"content-digest\";req \"authorization\";req \"signature-input\";req;key=\"sig1\" \"signature\";req;key=\"sig1\");created=1800000000;keyid=\"rs1\";tag=\"fapi-2-response\"";

    #[test]
    fn response_signature_input_and_verification() {
        let (method, uri, request_headers, verified) = signed_request();
        let request = RequestView::new(&method, &uri, &request_headers).unwrap();
        let rs_key = key("rs1");
        let signer = ResponseSigner::fapi2(rs_key)
            .unwrap()
            .with_clock(Arc::new(FixedClock));
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        let body = b"{\"ok\":true}";
        signer
            .sign(
                &request,
                Some(&verified),
                StatusCode::OK,
                &mut headers,
                body,
            )
            .unwrap();

        assert_eq!(header(&headers, "signature-input"), RESPONSE_INPUT);
        assert_eq!(header(&headers, "content-digest"), content_digest(body));

        let (components, inner) = input_list(&headers, "sig1");
        let message = MessageView::Response {
            status: StatusCode::OK,
            headers: &headers,
            request: Some(request.clone()),
        };
        let base = signature_base(&message, &components, &inner).unwrap();
        signer
            .verifying_key()
            .verify_message(base.as_bytes(), &signature_bytes(&headers, "sig1"))
            .unwrap();
    }

    #[test]
    fn response_without_body_has_no_content_digest() {
        let (method, uri, request_headers, _) = signed_request();
        let request = RequestView::new(&method, &uri, &request_headers).unwrap();
        let signer = ResponseSigner::new(key("rs1"))
            .unwrap()
            .with_clock(Arc::new(FixedClock));
        let mut headers = HeaderMap::new();
        headers.insert("content-digest", HeaderValue::from_static("sha-256=:AQ==:"));
        signer
            .sign(&request, None, StatusCode::NO_CONTENT, &mut headers, b"")
            .unwrap();
        assert!(!headers.contains_key("content-digest"));
        assert_eq!(
            header(&headers, "signature-input"),
            "sig1=(\"@status\" \"@method\";req \"@target-uri\";req \"content-digest\";req);created=1800000000;keyid=\"rs1\""
        );
        let (components, inner) = input_list(&headers, "sig1");
        let message = MessageView::Response {
            status: StatusCode::NO_CONTENT,
            headers: &headers,
            request: Some(request),
        };
        let base = signature_base(&message, &components, &inner).unwrap();
        signer
            .verifying_key()
            .verify_message(base.as_bytes(), &signature_bytes(&headers, "sig1"))
            .unwrap();
    }

    #[test]
    fn response_replaces_a_handler_digest() {
        let (method, uri, request_headers, _) = signed_request();
        let request = RequestView::new(&method, &uri, &request_headers).unwrap();
        let signer = ResponseSigner::new(key("rs1")).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("content-digest", HeaderValue::from_static("sha-256=:AQ==:"));
        signer
            .sign(&request, None, StatusCode::OK, &mut headers, b"abc")
            .unwrap();
        assert_eq!(headers.get_all("content-digest").iter().count(), 1);
        assert_eq!(header(&headers, "content-digest"), content_digest(b"abc"));
    }

    #[test]
    fn label_in_use_and_other_label_kept() {
        let (method, uri, request_headers, _) = signed_request();
        let request = RequestView::new(&method, &uri, &request_headers).unwrap();
        let signer = ResponseSigner::new(key("rs1"))
            .unwrap()
            .with_clock(Arc::new(FixedClock));

        let mut taken = HeaderMap::new();
        taken.insert(
            "signature-input",
            HeaderValue::from_static("sig1=(\"@status\")"),
        );
        taken.insert("content-digest", HeaderValue::from_static("sha-256=:AQ==:"));
        assert_eq!(
            signer.sign(&request, None, StatusCode::OK, &mut taken, b"body"),
            Err(SigningError::LabelInUse("sig1".to_owned()))
        );
        // Nothing was changed on the failure, `Content-Digest` included.
        assert_eq!(header(&taken, "signature-input"), "sig1=(\"@status\")");
        assert_eq!(header(&taken, "content-digest"), "sha-256=:AQ==:");

        let mut headers = HeaderMap::new();
        headers.insert(
            "signature-input",
            HeaderValue::from_static("sig0=(\"@status\");created=1"),
        );
        headers.insert("signature", HeaderValue::from_static("sig0=:AQ==:"));
        signer
            .sign(&request, None, StatusCode::OK, &mut headers, b"")
            .unwrap();
        let input = header(&headers, "signature-input");
        assert!(
            input.starts_with("sig0=(\"@status\");created=1, sig1=("),
            "{input}"
        );
        let signature = header(&headers, "signature");
        assert!(signature.starts_with("sig0=:AQ==:, sig1=:"), "{signature}");
        assert_eq!(headers.get_all("signature-input").iter().count(), 1);

        let mut bad = HeaderMap::new();
        bad.insert("signature", HeaderValue::from_static("not a dictionary!"));
        assert_eq!(
            signer.sign(&request, None, StatusCode::OK, &mut bad, b""),
            Err(SigningError::Malformed("signature"))
        );
    }

    #[test]
    fn missing_request_signature_label_is_not_found() {
        let (method, uri, _, verified) = signed_request();
        let mut no_signature = HeaderMap::new();
        no_signature.insert("authorization", HeaderValue::from_static("DPoP at"));
        no_signature.insert("content-digest", HeaderValue::from_static("sha-256=:AQ==:"));
        let request = RequestView::new(&method, &uri, &no_signature).unwrap();
        let signer = ResponseSigner::fapi2(key("rs1")).unwrap();
        let mut headers = HeaderMap::new();
        assert_eq!(
            signer.sign(&request, Some(&verified), StatusCode::OK, &mut headers, b""),
            Err(SigningError::ComponentNotFound(
                "\"signature-input\";req;key=\"sig1\"".to_owned()
            ))
        );
    }

    #[test]
    fn request_signature_components_are_covered_and_signature_only_on_request() {
        let (method, uri, request_headers, verified) = signed_request();
        let request = RequestView::new(&method, &uri, &request_headers).unwrap();
        let sign = |signer: ResponseSigner| {
            let mut headers = HeaderMap::new();
            signer
                .sign(
                    &request,
                    Some(&verified),
                    StatusCode::OK,
                    &mut headers,
                    b"x",
                )
                .unwrap();
            header(&headers, "signature-input")
        };
        let new = sign(ResponseSigner::new(key("rs1")).unwrap());
        assert!(new.contains("\"authorization\";req"));
        assert!(!new.contains("\"signature-input\";req"));
        assert!(!new.contains("\"signature\";req"));
        let on = sign(
            ResponseSigner::new(key("rs1"))
                .unwrap()
                .with_request_signature(true),
        );
        assert!(on.contains("\"signature-input\";req;key=\"sig1\""));
        assert!(on.contains("\"signature\";req;key=\"sig1\""));
    }

    #[test]
    fn req_on_sf_key_and_bs_components_serializes() {
        let (method, uri, mut request_headers, mut verified) = signed_request();
        request_headers.insert("repr-digest", HeaderValue::from_static("sha-256=:AQ==:"));
        request_headers.insert("x-b", HeaderValue::from_static("abc"));
        verified
            .components
            .push(component("repr-digest").key("sha-256").unwrap());
        verified.components.push(component("x-b").bs().unwrap());
        let request = RequestView::new(&method, &uri, &request_headers).unwrap();
        let signer = ResponseSigner::new(key("rs1"))
            .unwrap()
            .with_clock(Arc::new(FixedClock));
        let mut headers = HeaderMap::new();
        signer
            .sign(
                &request,
                Some(&verified),
                StatusCode::OK,
                &mut headers,
                b"x",
            )
            .unwrap();
        let input = header(&headers, "signature-input");
        assert!(
            input.contains("\"repr-digest\";key=\"sha-256\";req"),
            "{input}"
        );
        assert!(input.contains("\"x-b\";bs;req"), "{input}");
        let (components, inner) = input_list(&headers, "sig1");
        let message = MessageView::Response {
            status: StatusCode::OK,
            headers: &headers,
            request: Some(request),
        };
        let base = signature_base(&message, &components, &inner).unwrap();
        signer
            .verifying_key()
            .verify_message(base.as_bytes(), &signature_bytes(&headers, "sig1"))
            .unwrap();
    }

    #[test]
    fn request_signature_input_and_verification() {
        let signer = RequestSigner::fapi2(key("c1"))
            .unwrap()
            .with_clock(Arc::new(FixedClock));
        let method = Method::POST;
        let uri = "https://rs.example.com/resource";
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("DPoP at"));
        headers.insert("dpop", HeaderValue::from_static("proof"));
        signer
            .sign(&method, uri, &mut headers, b"body", None)
            .unwrap();
        assert_eq!(
            header(&headers, "signature-input"),
            "sig1=(\"@method\" \"@target-uri\" \"authorization\" \"dpop\" \"content-digest\");created=1800000000;keyid=\"c1\";tag=\"fapi-2-request\""
        );
        let (components, inner) = input_list(&headers, "sig1");
        let view = RequestView::new(&method, uri, &headers).unwrap();
        let base = signature_base(&MessageView::Request(view), &components, &inner).unwrap();
        signer
            .core
            .key
            .verifying_key()
            .verify_message(base.as_bytes(), &signature_bytes(&headers, "sig1"))
            .unwrap();
    }

    #[test]
    fn request_nonce_goes_between_keyid_and_tag() {
        let signer = RequestSigner::fapi2(key("c1"))
            .unwrap()
            .with_clock(Arc::new(FixedClock))
            .with_label("req")
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("content-digest", HeaderValue::from_static("sha-256=:AQ==:"));
        signer
            .sign(
                &Method::GET,
                "http://rs.example.com/",
                &mut headers,
                b"",
                Some("n-1"),
            )
            .unwrap();
        assert!(!headers.contains_key("content-digest"));
        assert_eq!(
            header(&headers, "signature-input"),
            "req=(\"@method\" \"@target-uri\");created=1800000000;keyid=\"c1\";nonce=\"n-1\";tag=\"fapi-2-request\""
        );
        assert_eq!(
            signer.sign(&Method::GET, "not a uri", &mut HeaderMap::new(), b"", None),
            Err(SigningError::Malformed("target uri"))
        );
    }

    #[test]
    fn key_requirements() {
        let rsa = SigningKey::generate_rsa(RsaKeySize::Bits2048)
            .unwrap()
            .with_kid(Kid::try_new("r".to_owned()).unwrap());
        assert_eq!(
            ResponseSigner::new(rsa.clone()).unwrap_err(),
            ConfigError::UnsupportedKey
        );
        assert_eq!(
            RequestSigner::fapi2(rsa).unwrap_err(),
            ConfigError::UnsupportedKey
        );
        let no_kid = SigningKey::generate_es256().unwrap();
        assert_eq!(
            ResponseSigner::new(no_kid.clone()).unwrap_err(),
            ConfigError::MissingKid
        );
        assert_eq!(
            RequestSigner::new(no_kid).unwrap_err(),
            ConfigError::MissingKid
        );
    }

    #[test]
    fn label_and_tag_are_checked() {
        let signer = ResponseSigner::new(key("k")).unwrap();
        assert_eq!(
            signer.clone().with_label("Bad").unwrap_err(),
            ConfigError::InvalidLabel
        );
        assert_eq!(
            signer.clone().with_tag("").unwrap_err(),
            ConfigError::InvalidTag
        );
        assert_eq!(
            signer.clone().with_tag("é").unwrap_err(),
            ConfigError::InvalidTag
        );
        assert!(signer.with_label("a-1").unwrap().with_tag("my tag").is_ok());
    }

    #[test]
    fn debug_hides_key_material() {
        let signing = SigningKey::generate_es256()
            .unwrap()
            .with_kid(Kid::try_new("kid-1".to_owned()).unwrap());
        let pem = signing.to_pkcs8_pem().unwrap();
        let response = format!("{:?}", ResponseSigner::fapi2(signing.clone()).unwrap());
        let request = format!("{:?}", RequestSigner::fapi2(signing).unwrap());
        for text in [response, request] {
            assert!(text.contains("kid-1") && text.contains("sig1"), "{text}");
            assert!(text.contains(FAPI2_RESPONSE_TAG) || text.contains(FAPI2_REQUEST_TAG));
            assert!(
                !text.contains("PRIVATE") && !text.contains("key:"),
                "{text}"
            );
            let body: String = pem
                .expose_secret_ref()
                .lines()
                .filter(|l| !l.starts_with("---"))
                .collect();
            assert!(!text.contains(&body[..20]));
        }
    }
}
