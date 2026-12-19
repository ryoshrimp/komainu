//! Certificate-bound access tokens (RFC 8705 §3): the certificate that a trusted proxy forwards
//! in `Client-Cert` (RFC 9440) is compared with the token's `cnf.x5t#S256`.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderMap, HeaderName};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ipnet::{IpNet, Ipv4Net};
use sfv::{BareItem, Item, Parser};
use sha2::{Digest, Sha256};

use crate::Confirmation;

const CLIENT_CERT: HeaderName = HeaderName::from_static("client-cert");
const CLIENT_CERT_CHAIN: HeaderName = HeaderName::from_static("client-cert-chain");

/// How a [`BearerLayer`](crate::BearerLayer) treats a Bearer credential when certificate-bound
/// tokens are enabled with [`BearerConfig::with_mtls`](crate::BearerConfig::with_mtls).
///
/// `Authorization: DPoP` is not affected by either mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MtlsMode {
    /// A certificate-bound token is checked; a Bearer token without `cnf` is accepted too.
    Allowed,
    /// A Bearer credential must be a certificate-bound token.
    Required,
}

/// The settings of certificate-bound access tokens (RFC 8705 §3) for
/// [`BearerConfig::with_mtls`](crate::BearerConfig::with_mtls).
///
/// The layer believes the `Client-Cert` header (RFC 9440) only when the directly connected peer
/// is one of the trusted proxies. A certificate is public information, so these conditions
/// must hold; without them anyone can use a stolen token with a forged header.
///
/// - The proxy always removes or overwrites `Client-Cert` and `Client-Cert-Chain` that come
///   from outside (RFC 9440 §4).
/// - The trusted ranges hold only such proxies. A proxy checks, in the TLS handshake, that the
///   client holds the private key of the certificate.
/// - The service runs with `ConnectInfo<SocketAddr>`, as in the example below. Without it every
///   request counts as coming from an untrusted peer.
///
/// ```no_run
/// use std::net::SocketAddr;
/// use std::sync::Arc;
/// use axum::{Router, routing::get};
/// use komainu_resource_server::{
///     BearerConfig, BearerLayer, MtlsConfig, MtlsMode, TokenVerifier,
/// };
///
/// # async fn serve(verifier: impl TokenVerifier) -> Result<(), Box<dyn std::error::Error>> {
/// let mtls = MtlsConfig::new(MtlsMode::Required, ["10.0.0.0/8"])?;
/// let config = BearerConfig::new("https://api.example")?.with_mtls(mtls);
/// let app = Router::new()
///     .route("/items", get(|| async { "ok" }))
///     .route_layer(BearerLayer::new(config, Arc::new(verifier)));
/// let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
/// // `ConnectInfo<SocketAddr>` tells the layer who is connected.
/// axum::serve(
///     listener,
///     app.into_make_service_with_connect_info::<SocketAddr>(),
/// )
/// .await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct MtlsConfig {
    mode: MtlsMode,
    proxies: Vec<IpNet>,
}

/// An invalid [`MtlsConfig`] value. The strings are the input as given.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum MtlsConfigError {
    /// The list of trusted proxies is empty.
    #[error("at least one trusted proxy is required")]
    NoTrustedProxy,
    /// An entry is neither a CIDR nor an IP address.
    #[error("not a CIDR or an IP address: {0}")]
    InvalidProxy(String),
    /// A CIDR has host bits set.
    #[error("host bits are set in {0}")]
    HostBitsSet(String),
    /// A range with prefix length 0 (an IPv4-mapped range such as `::ffff:0:0/96` included).
    #[error("a /0 range cannot be trusted: {0}")]
    TrustsEveryAddress(String),
}

/// Rewrites an IPv4-mapped IPv6 range (`::ffff:0:0/96` and below) as an IPv4 range.
fn canonical_net(net: IpNet) -> IpNet {
    if let IpNet::V6(v6) = net
        && v6.prefix_len() >= 96
        && let Some(v4) = v6.addr().to_ipv4_mapped()
        && let Ok(v4net) = Ipv4Net::new(v4, v6.prefix_len() - 96)
    {
        return IpNet::V4(v4net);
    }
    net
}

impl MtlsConfig {
    /// `trusted_proxies`: the CIDRs (`10.0.0.0/8`) or addresses of the proxies whose
    /// `Client-Cert` header is believed. An IPv4-mapped IPv6 range is kept as the IPv4 range.
    ///
    /// # Errors
    ///
    /// [`MtlsConfigError::NoTrustedProxy`] for an empty list, and the error of the first entry
    /// that is not a CIDR or an address, has host bits set, or has prefix length 0.
    pub fn new<I, S>(mode: MtlsMode, trusted_proxies: I) -> Result<Self, MtlsConfigError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut proxies = Vec::new();
        for entry in trusted_proxies {
            let entry = entry.as_ref();
            let net = entry
                .parse::<IpNet>()
                .or_else(|_| entry.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| MtlsConfigError::InvalidProxy(entry.to_owned()))?;
            if net.trunc() != net {
                return Err(MtlsConfigError::HostBitsSet(entry.to_owned()));
            }
            let net = canonical_net(net);
            if net.prefix_len() == 0 {
                return Err(MtlsConfigError::TrustsEveryAddress(entry.to_owned()));
            }
            proxies.push(net);
        }
        if proxies.is_empty() {
            return Err(MtlsConfigError::NoTrustedProxy);
        }
        Ok(Self { mode, proxies })
    }

    /// The mode given to [`new`](Self::new).
    pub fn mode(&self) -> MtlsMode {
        self.mode
    }

    /// Whether `peer` is in a trusted range. An IPv4-mapped address counts as its IPv4 address.
    fn trusts(&self, peer: IpAddr) -> bool {
        let peer = peer.to_canonical();
        self.proxies.iter().any(|net| net.contains(&peer))
    }
}

/// Removes `Client-Cert` and `Client-Cert-Chain` without reading them.
fn strip(headers: &mut HeaderMap) {
    headers.remove(CLIENT_CERT);
    headers.remove(CLIENT_CERT_CHAIN);
}

/// Whether the directly connected peer is a trusted proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Peer {
    Trusted,
    Untrusted,
    /// The request has no `ConnectInfo<SocketAddr>`.
    Unknown,
}

/// Decides who is connected, and removes `Client-Cert` and `Client-Cert-Chain` unless that is
/// a trusted proxy. The headers of a trusted proxy are passed on.
pub(crate) fn screen(mtls: &MtlsConfig, mut req: Request) -> (Request, Peer) {
    let peer = match req.extensions().get::<ConnectInfo<SocketAddr>>() {
        Some(ConnectInfo(addr)) if mtls.trusts(addr.ip()) => Peer::Trusted,
        Some(_) => Peer::Untrusted,
        None => Peer::Unknown,
    };
    if peer != Peer::Trusted {
        if peer == Peer::Untrusted
            && (req.headers().contains_key(CLIENT_CERT)
                || req.headers().contains_key(CLIENT_CERT_CHAIN))
        {
            tracing::debug!("removed client certificate headers of an untrusted peer");
        }
        strip(req.headers_mut());
    }
    (req, peer)
}

/// Whether a Bearer credential with `confirmation` passes (design 5.5, the table).
pub(crate) fn accepts(
    mtls: &MtlsConfig,
    confirmation: Option<&Confirmation>,
    peer: Peer,
    headers: &HeaderMap,
) -> bool {
    match confirmation {
        None if mtls.mode() == MtlsMode::Allowed => true,
        None => {
            tracing::debug!("bearer token without cnf where certificate-bound tokens are required");
            false
        }
        Some(Confirmation::X5tS256(expected)) => match peer {
            Peer::Unknown => {
                tracing::warn!(
                    "certificate-bound token without ConnectInfo; serve the router with \
                     into_make_service_with_connect_info::<SocketAddr>()"
                );
                false
            }
            Peer::Untrusted => {
                tracing::debug!("certificate-bound token from an untrusted peer");
                false
            }
            Peer::Trusted => match read(headers) {
                Certificate::Absent => {
                    tracing::debug!("certificate-bound token without Client-Cert");
                    false
                }
                Certificate::Malformed => {
                    tracing::warn!("malformed Client-Cert from a trusted proxy");
                    false
                }
                Certificate::Der(der) => {
                    let matches = thumbprint(&der) == *expected;
                    if !matches {
                        tracing::debug!("Client-Cert does not match the token's x5t#S256");
                    }
                    matches
                }
            },
        },
        Some(_) => {
            tracing::debug!("token bound to something other than a certificate");
            false
        }
    }
}

/// What the `Client-Cert` header of a trusted proxy holds.
enum Certificate {
    /// No `Client-Cert` header.
    Absent,
    /// Repeated, not a Byte Sequence Item, empty, or with parameters.
    Malformed,
    /// The DER of the leaf certificate.
    Der(Vec<u8>),
}

/// Reads `Client-Cert` (RFC 9440 §2.2): exactly one line that is an Item of a non-empty Byte
/// Sequence without parameters. The certificate is not parsed.
fn read(headers: &HeaderMap) -> Certificate {
    let mut lines = headers.get_all(CLIENT_CERT).iter();
    let Some(line) = lines.next() else {
        return Certificate::Absent;
    };
    if lines.next().is_some() {
        return Certificate::Malformed;
    }
    let item = line
        .to_str()
        .ok()
        .and_then(|text| Parser::new(text).parse::<Item>().ok());
    match item {
        Some(Item {
            bare_item: BareItem::ByteSequence(der),
            params,
        }) if params.is_empty() && !der.is_empty() => Certificate::Der(der),
        _ => Certificate::Malformed,
    }
}

/// `cnf.x5t#S256` of a certificate: SHA-256 of the DER, base64url without padding.
fn thumbprint(der: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(der))
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn config(proxies: &[&str]) -> Result<MtlsConfig, MtlsConfigError> {
        MtlsConfig::new(MtlsMode::Allowed, proxies)
    }

    fn headers(lines: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for line in lines {
            map.append("client-cert", HeaderValue::from_str(line).unwrap());
        }
        map
    }

    #[test]
    fn trusts_mapped_addresses_as_ipv4() {
        let c = config(&["10.0.0.0/8", "::ffff:192.0.2.0/120", "2001:db8::/32"]).unwrap();
        for ok in ["10.1.2.3", "::ffff:10.1.2.3", "192.0.2.9", "2001:db8::1"] {
            assert!(c.trusts(ok.parse().unwrap()), "{ok}");
        }
        for ng in ["11.0.0.1", "::ffff:11.0.0.1", "192.0.3.1", "2001:db9::1"] {
            assert!(!c.trusts(ng.parse().unwrap()), "{ng}");
        }
    }

    #[test]
    fn reads_one_plain_byte_sequence() {
        assert!(matches!(read(&headers(&[])), Certificate::Absent));
        assert!(matches!(read(&headers(&[":AQID:"])), Certificate::Der(d) if d == [1, 2, 3]));
        for bad in [
            ":AQID:;a=1",
            ":AQID:, :AQID:",
            "AQID",
            ":!!:",
            "::",
            "?1",
            "1",
        ] {
            assert!(
                matches!(read(&headers(&[bad])), Certificate::Malformed),
                "{bad}"
            );
        }
        assert!(matches!(
            read(&headers(&[":AQID:", ":AQID:"])),
            Certificate::Malformed
        ));
    }
}
