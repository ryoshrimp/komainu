//! Reads the TLS client certificate a trusted proxy forwards (RFC 9440).

use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName};
use axum::middleware::Next;
use base64::Engine;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use komainu_application::ClientCertificate;

const CLIENT_CERT: HeaderName = HeaderName::from_static("client-cert");
const CLIENT_CERT_CHAIN: HeaderName = HeaderName::from_static("client-cert-chain");
const MAX_CHAIN: usize = 8;

/// Standard alphabet; the padding may be present or not.
const BASE64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Why the certificate headers were ignored. Logged at warn with the request id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientCertError {
    /// `Client-Cert` appears more than once.
    Repeated,
    /// Not a Byte Sequence, not base64, or not a certificate `CertificateChain` accepts.
    Malformed,
    /// `Client-Cert-Chain` is not a List of Byte Sequences, has more than 8 members, or a
    /// member is not a certificate.
    MalformedChain,
}

/// Removes `Client-Cert` and `Client-Cert-Chain` without reading them.
pub(crate) fn strip(headers: &mut HeaderMap) {
    headers.remove(CLIENT_CERT);
    headers.remove(CLIENT_CERT_CHAIN);
}

/// A middleware that removes `Client-Cert` and `Client-Cert-Chain` without reading them.
///
/// [`router`](crate::router) does this itself. Add it to routes outside the router (such as
/// the Credential Issuer routes that `komainu serve` merges) so that a client cannot forge
/// the headers there.
pub async fn strip_client_certificate_headers(
    mut request: Request,
    next: Next,
) -> axum::response::Response {
    strip(request.headers_mut());
    next.run(request).await
}

/// A Structured Field Byte Sequence (RFC 8941 §3.3.5), decoded.
fn byte_sequence(text: &str) -> Option<Vec<u8>> {
    let inner = text
        .trim_matches([' ', '\t'])
        .strip_prefix(':')?
        .strip_suffix(':')?;
    if inner.is_empty()
        || !inner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return None;
    }
    BASE64.decode(inner).ok().filter(|der| !der.is_empty())
}

/// Reads `Client-Cert` and `Client-Cert-Chain`. `Ok(None)` when `Client-Cert` is absent.
pub(crate) fn read(headers: &HeaderMap) -> Result<Option<ClientCertificate>, ClientCertError> {
    let mut lines = headers.get_all(CLIENT_CERT).iter();
    let Some(line) = lines.next() else {
        return Ok(None);
    };
    if lines.next().is_some() {
        return Err(ClientCertError::Repeated);
    }
    let leaf = line
        .to_str()
        .ok()
        .and_then(byte_sequence)
        .ok_or(ClientCertError::Malformed)?;
    let mut members = Vec::new();
    let mut chain_lines = Vec::new();
    for value in headers.get_all(CLIENT_CERT_CHAIN) {
        chain_lines.push(
            value
                .to_str()
                .map_err(|_| ClientCertError::MalformedChain)?,
        );
    }
    if !chain_lines.is_empty() {
        for item in chain_lines.join(",").split(',') {
            members.push(byte_sequence(item).ok_or(ClientCertError::MalformedChain)?);
        }
        if members.len() > MAX_CHAIN {
            return Err(ClientCertError::MalformedChain);
        }
    }
    // The leaf alone first, so that a bad leaf and a bad chain member are told apart.
    ClientCertificate::from_der(leaf.clone(), Vec::new())
        .map_err(|_| ClientCertError::Malformed)?;
    ClientCertificate::from_der(leaf, members)
        .map(Some)
        .map_err(|_| ClientCertError::MalformedChain)
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;
    use komainu_jose::SigningKey;
    use komainu_jose::x509::test_util::{ClientCertOptions, TestCa, TestCurve};

    use super::*;

    fn b64(der: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(der)
    }

    fn headers(lines: &[(&'static str, String)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in lines {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    /// A leaf and two more certificates (DER) for the chain.
    fn certs() -> (Vec<u8>, Vec<Vec<u8>>) {
        let now = time::OffsetDateTime::now_utc();
        let ca = TestCa::iaca(TestCurve::P256, now);
        let key = SigningKey::generate_es256().unwrap();
        let chain = ca.issue_client(&key.verifying_key(), &ClientCertOptions::new("CN=c"), now);
        let leaf = chain.certificates()[0].clone();
        // The chain members are only read as DER, so the leaf stands in for them.
        (leaf.clone(), vec![leaf.clone(), leaf])
    }

    #[test]
    fn reads_a_leaf_a_chain_and_unpadded_base64() {
        let (leaf, chain) = certs();
        let leaf_line = format!(":{}:", b64(&leaf));
        let got = read(&headers(&[("client-cert", leaf_line.clone())]))
            .unwrap()
            .unwrap();
        assert_eq!(got.leaf_der(), leaf);

        let members: Vec<String> = chain
            .iter()
            .take(2)
            .map(|d| format!(":{}:", b64(d)))
            .collect();
        let one_line = headers(&[
            ("client-cert", leaf_line.clone()),
            ("client-cert-chain", members.join(", ")),
        ]);
        assert!(read(&one_line).unwrap().is_some());

        let two_lines = headers(&[
            ("client-cert", leaf_line),
            ("client-cert-chain", members[0].clone()),
            ("client-cert-chain", members[1].clone()),
        ]);
        let got = read(&two_lines).unwrap().unwrap();
        assert_eq!(got.chain().certificates().len(), 3);

        let unpadded = format!(":{}:", b64(&leaf).trim_end_matches('='));
        let got = read(&headers(&[("client-cert", unpadded)]))
            .unwrap()
            .unwrap();
        assert_eq!(got.leaf_der(), leaf);
    }

    #[test]
    fn rejects_malformed_client_cert() {
        let (leaf, _) = certs();
        let line = format!(":{}:", b64(&leaf));
        let twice = headers(&[("client-cert", line.clone()), ("client-cert", line)]);
        assert_eq!(read(&twice).unwrap_err(), ClientCertError::Repeated);
        for bad in [":abc", ":!!:", "::", ":AAAA:"] {
            let got = read(&headers(&[("client-cert", bad.to_owned())]));
            assert_eq!(got.unwrap_err(), ClientCertError::Malformed, "{bad}");
        }
    }

    #[test]
    fn rejects_malformed_chain() {
        let (leaf, chain) = certs();
        let leaf_line = format!(":{}:", b64(&leaf));
        let member = format!(":{}:", b64(&chain[0]));
        let with_chain = |value: String| {
            read(&headers(&[
                ("client-cert", leaf_line.clone()),
                ("client-cert-chain", value),
            ]))
        };
        let nine = vec![member.clone(); 9].join(",");
        for bad in [nine, format!("{member},,{member}"), ":x:;a=1".to_owned()] {
            assert_eq!(
                with_chain(bad).unwrap_err(),
                ClientCertError::MalformedChain
            );
        }
        // A member that is base64 but not a certificate.
        assert_eq!(
            with_chain(":AAAA:".to_owned()).unwrap_err(),
            ClientCertError::MalformedChain
        );
    }

    #[test]
    fn a_chain_alone_is_nothing() {
        let got = read(&headers(&[("client-cert-chain", ":AAAA:".to_owned())]));
        assert!(matches!(got, Ok(None)));
    }

    #[tokio::test]
    async fn strip_removes_only_the_two_headers() {
        use axum::Router;
        use axum::body::Body;
        use axum::routing::get;
        use tower::ServiceExt;

        async fn handler(headers: HeaderMap) -> String {
            format!(
                "{}{}{:?}",
                headers.contains_key("client-cert"),
                headers.contains_key("client-cert-chain"),
                headers.get("x-forwarded-for").unwrap()
            )
        }
        let app = Router::new()
            .route("/", get(handler))
            .layer(axum::middleware::from_fn(strip_client_certificate_headers));
        let request = axum::http::Request::builder()
            .uri("/")
            .header("client-cert", ":AAAA:")
            .header("client-cert", ":BBBB:")
            .header("client-cert-chain", ":AAAA:")
            .header("x-forwarded-for", "203.0.113.9")
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 128)
            .await
            .unwrap();
        assert_eq!(bytes, "falsefalse\"203.0.113.9\"");
    }
}
