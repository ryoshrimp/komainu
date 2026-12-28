//! Trusted reverse proxies and the client certificate they forward (RFC 9440).
//!
//! [`TrustedNetworks`] holds the address ranges of the proxies whose headers are believed.
//! [`client_certificate`] and [`client_certificate_chain`] read `Client-Cert` and
//! `Client-Cert-Chain`, and [`remove_client_certificate`] drops them without reading.

use std::net::IpAddr;

use axum::http::{HeaderMap, HeaderName};
use ipnet::{IpNet, Ipv4Net};
use sfv::{BareItem, Item, List, ListEntry, Parser};

pub(crate) const CLIENT_CERT: HeaderName = HeaderName::from_static("client-cert");
pub(crate) const CLIENT_CERT_CHAIN: HeaderName = HeaderName::from_static("client-cert-chain");
const MAX_CHAIN: usize = 8;

/// The address ranges of the reverse proxies that are trusted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedNetworks {
    nets: Vec<IpNet>,
}

/// Why an entry of [`TrustedNetworks::new`] was rejected.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TrustedNetworksError {
    /// Neither a CIDR nor an IP address.
    #[error("not a CIDR or an IP address: {0}")]
    Invalid(String),
    /// Host bits are set: the entry, and the range it probably means.
    #[error("host bits are set in {0}; did you mean {1}?")]
    HostBitsSet(String, String),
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

impl TrustedNetworks {
    /// Parses one entry as a CIDR or a single address, in canonical form (see [`new`](Self::new)).
    pub(crate) fn parse_entry(entry: &str) -> Result<IpNet, TrustedNetworksError> {
        let net = entry
            .parse::<IpNet>()
            .or_else(|_| entry.parse::<IpAddr>().map(IpNet::from))
            .map_err(|_| TrustedNetworksError::Invalid(entry.to_owned()))?;
        if net.trunc() != net {
            return Err(TrustedNetworksError::HostBitsSet(
                entry.to_owned(),
                canonical_net(net.trunc()).to_string(),
            ));
        }
        Ok(canonical_net(net))
    }

    /// Builds from ranges that [`parse_entry`](Self::parse_entry) returned.
    pub(crate) fn from_nets(nets: Vec<IpNet>) -> Self {
        Self { nets }
    }

    /// Parses each entry as a CIDR (`10.0.0.0/8`, `2001:db8::/32`) or a single address
    /// (`10.0.0.1`, meaning /32 or /128). An empty list trusts no address.
    ///
    /// An IPv4-mapped IPv6 range (such as `::ffff:10.0.0.0/104`) is kept as the IPv4 range.
    ///
    /// # Errors
    ///
    /// Returns a [`TrustedNetworksError`] for the first entry that is not a CIDR or an address,
    /// or whose host bits are not zero.
    pub fn new<I, S>(entries: I) -> Result<Self, TrustedNetworksError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let nets = entries
            .into_iter()
            .map(|entry| Self::parse_entry(entry.as_ref()))
            .collect::<Result<_, _>>()?;
        Ok(Self { nets })
    }

    /// Whether no range is held.
    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    /// Whether a range has prefix length 0 (`0.0.0.0/0` or `::/0`).
    pub fn contains_every_address(&self) -> bool {
        self.nets.iter().any(|net| net.prefix_len() == 0)
    }

    /// Whether `addr` is in a range. An IPv4-mapped address counts as its IPv4 address.
    pub fn contains(&self, addr: IpAddr) -> bool {
        let addr = addr.to_canonical();
        self.nets.iter().any(|net| net.contains(&addr))
    }
}

/// Why `Client-Cert` or `Client-Cert-Chain` could not be read.
#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
pub enum ClientCertificateError {
    /// `Client-Cert` appears more than once.
    #[error("Client-Cert is repeated")]
    Repeated,
    /// `Client-Cert` is not a non-empty Byte Sequence without parameters.
    #[error("Client-Cert is not a non-empty Byte Sequence")]
    Malformed,
    /// `Client-Cert-Chain` is not a List of 1 to 8 non-empty Byte Sequences.
    #[error("Client-Cert-Chain is not a List of at most 8 non-empty Byte Sequences")]
    MalformedChain,
}

/// A non-empty Byte Sequence without parameters.
fn plain_byte_sequence(item: Item) -> Option<Vec<u8>> {
    match item {
        Item {
            bare_item: BareItem::ByteSequence(der),
            params,
        } if params.is_empty() && !der.is_empty() => Some(der),
        _ => None,
    }
}

/// The DER of `Client-Cert` (RFC 9440 §2.2): exactly one line that is an Item of a non-empty
/// Byte Sequence without parameters. `Ok(None)` when the header is absent. The certificate is
/// not parsed.
///
/// # Errors
///
/// [`ClientCertificateError::Repeated`] for more than one line, and
/// [`ClientCertificateError::Malformed`] for a value that is not such an Item.
pub fn client_certificate(headers: &HeaderMap) -> Result<Option<Vec<u8>>, ClientCertificateError> {
    let mut lines = headers.get_all(CLIENT_CERT).iter();
    let Some(line) = lines.next() else {
        return Ok(None);
    };
    if lines.next().is_some() {
        return Err(ClientCertificateError::Repeated);
    }
    line.to_str()
        .ok()
        .and_then(|text| {
            Parser::new(text.trim_matches([' ', '\t']))
                .parse::<Item>()
                .ok()
        })
        .and_then(plain_byte_sequence)
        .map(Some)
        .ok_or(ClientCertificateError::Malformed)
}

/// The DER of each member of `Client-Cert-Chain` (RFC 9440 §2.3): all lines joined with `, `
/// are a List of at most 8 non-empty Byte Sequence Items without parameters. Empty when the
/// header is absent. The certificates are not parsed.
///
/// # Errors
///
/// [`ClientCertificateError::MalformedChain`] when a line is present but is not such a List,
/// or is an empty List.
pub fn client_certificate_chain(
    headers: &HeaderMap,
) -> Result<Vec<Vec<u8>>, ClientCertificateError> {
    let mut lines = Vec::new();
    for value in headers.get_all(CLIENT_CERT_CHAIN) {
        let text = value
            .to_str()
            .map_err(|_| ClientCertificateError::MalformedChain)?;
        lines.push(text.trim_matches([' ', '\t']));
    }
    if lines.is_empty() {
        return Ok(Vec::new());
    }
    let list = Parser::new(&lines.join(", "))
        .parse::<List>()
        .map_err(|_| ClientCertificateError::MalformedChain)?;
    if list.is_empty() || list.len() > MAX_CHAIN {
        return Err(ClientCertificateError::MalformedChain);
    }
    list.into_iter()
        .map(|entry| match entry {
            ListEntry::Item(item) => plain_byte_sequence(item),
            ListEntry::InnerList(_) => None,
        })
        .collect::<Option<Vec<_>>>()
        .ok_or(ClientCertificateError::MalformedChain)
}

/// Removes `Client-Cert` and `Client-Cert-Chain` without reading them.
pub fn remove_client_certificate(headers: &mut HeaderMap) {
    headers.remove(CLIENT_CERT);
    headers.remove(CLIENT_CERT_CHAIN);
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(name: &'static str, lines: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for line in lines {
            map.append(name, HeaderValue::from_str(line).unwrap());
        }
        map
    }

    fn cert(lines: &[&str]) -> Result<Option<Vec<u8>>, ClientCertificateError> {
        client_certificate(&headers("client-cert", lines))
    }

    fn chain(lines: &[&str]) -> Result<Vec<Vec<u8>>, ClientCertificateError> {
        client_certificate_chain(&headers("client-cert-chain", lines))
    }

    #[test]
    fn networks_map_ipv4_ranges_and_addresses() {
        let n =
            TrustedNetworks::new(["10.0.0.0/8", "::ffff:192.0.2.0/120", "2001:db8::/32"]).unwrap();
        for ok in ["10.1.2.3", "::ffff:10.1.2.3", "192.0.2.9", "2001:db8::1"] {
            assert!(n.contains(ok.parse().unwrap()), "{ok}");
        }
        for ng in ["11.0.0.1", "::ffff:11.0.0.1", "192.0.3.1", "2001:db9::1"] {
            assert!(!n.contains(ng.parse().unwrap()), "{ng}");
        }
        let single = TrustedNetworks::new(["10.0.0.1"]).unwrap();
        assert!(single.contains("10.0.0.1".parse().unwrap()));
        assert!(!single.contains("10.0.0.2".parse().unwrap()));
    }

    #[test]
    fn networks_errors_and_zero_prefix() {
        for bad in ["10.0.0.0/33", "example.com", "", " 10.0.0.0/8"] {
            assert_eq!(
                TrustedNetworks::new([bad]).unwrap_err(),
                TrustedNetworksError::Invalid(bad.to_owned())
            );
        }
        assert_eq!(
            TrustedNetworks::new(["10.0.0.1/8"]).unwrap_err(),
            TrustedNetworksError::HostBitsSet("10.0.0.1/8".to_owned(), "10.0.0.0/8".to_owned())
        );
        // The range in the message is the one after the mapped range is rewritten.
        assert_eq!(
            TrustedNetworks::new(["::ffff:10.0.0.0/100"]).unwrap_err(),
            TrustedNetworksError::HostBitsSet(
                "::ffff:10.0.0.0/100".to_owned(),
                "0.0.0.0/4".to_owned()
            )
        );
        // The first bad entry wins.
        assert_eq!(
            TrustedNetworks::new(["10.0.0.1/8", "bad"]).unwrap_err(),
            TrustedNetworksError::HostBitsSet("10.0.0.1/8".to_owned(), "10.0.0.0/8".to_owned())
        );
        let every = |entries: &[&str]| TrustedNetworks::new(entries).unwrap();
        assert!(every(&["0.0.0.0/0"]).contains_every_address());
        assert!(every(&["::/0"]).contains_every_address());
        assert!(every(&["::ffff:0:0/96"]).contains_every_address());
        assert!(!every(&["10.0.0.0/8"]).contains_every_address());
        assert!(every(&[]).is_empty());
        assert!(!every(&[]).contains_every_address());
        // `::/0` does not contain an IPv4 address.
        assert!(!every(&["::/0"]).contains("10.0.0.5".parse().unwrap()));
    }

    #[test]
    fn reads_one_plain_byte_sequence() {
        assert_eq!(cert(&[]), Ok(None));
        assert_eq!(cert(&[":AQID:"]), Ok(Some(vec![1, 2, 3])));
        // Surrounding spaces and tabs are not part of the value.
        assert_eq!(cert(&["\t:AQID:\t "]), Ok(Some(vec![1, 2, 3])));
        // Trailing bits that are not zero are read (the DER is checked by the caller).
        assert_eq!(cert(&[":AR==:"]), Ok(Some(vec![1])));
        for bad in [
            ":AQID:;a=1",
            ":AQID:, :AQID:",
            "AQID",
            ":!!:",
            "::",
            "?1",
            "1",
            "(:AQID:)",
        ] {
            assert_eq!(
                cert(&[bad]),
                Err(ClientCertificateError::Malformed),
                "{bad}"
            );
        }
        assert_eq!(
            cert(&[":AQID:", ":AQID:"]),
            Err(ClientCertificateError::Repeated)
        );
        let mut non_ascii = HeaderMap::new();
        non_ascii.insert("client-cert", HeaderValue::from_bytes(b":\xff:").unwrap());
        assert_eq!(
            client_certificate(&non_ascii),
            Err(ClientCertificateError::Malformed)
        );
    }

    #[test]
    fn reads_a_chain() {
        assert_eq!(chain(&[]), Ok(Vec::new()));
        assert_eq!(chain(&[":AQID:"]), Ok(vec![vec![1, 2, 3]]));
        assert_eq!(
            chain(&[":AQID:, :BAUG:"]),
            Ok(vec![vec![1, 2, 3], vec![4, 5, 6]])
        );
        // Lines are joined, and the white space around a line is dropped.
        assert_eq!(
            chain(&["\t:AQID:\t", " :BAUG: "]),
            Ok(vec![vec![1, 2, 3], vec![4, 5, 6]])
        );
        assert_eq!(chain(&[":AR==:"]), Ok(vec![vec![1]]));
        let eight = [":AQID:"; 8].join(", ");
        assert_eq!(chain(&[&eight]).unwrap().len(), 8);
        let nine = [":AQID:"; 9].join(", ");
        let bad = |lines: &[&str]| {
            assert_eq!(
                chain(lines),
                Err(ClientCertificateError::MalformedChain),
                "{lines:?}"
            );
        };
        bad(&[&nine]);
        bad(&[""]);
        bad(&[":AQID:,,:AQID:"]);
        bad(&[":AQID:;a=1"]);
        bad(&["(:AQID:)"]);
        bad(&["::"]);
        bad(&["x"]);
        let mut non_ascii = HeaderMap::new();
        non_ascii.insert(
            "client-cert-chain",
            HeaderValue::from_bytes(b":\xff:").unwrap(),
        );
        assert_eq!(
            client_certificate_chain(&non_ascii),
            Err(ClientCertificateError::MalformedChain)
        );
    }

    #[test]
    fn removes_both_headers_only() {
        let mut map = headers("client-cert", &[":AQID:", ":AQID:"]);
        map.append("client-cert-chain", HeaderValue::from_static(":AQID:"));
        map.append("x-other", HeaderValue::from_static("1"));
        remove_client_certificate(&mut map);
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("x-other"));
    }
}
