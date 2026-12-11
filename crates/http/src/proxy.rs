//! Trusted reverse proxies and the client address behind them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use axum::http::header::{FORWARDED, HeaderName};
use axum::http::{HeaderMap, HeaderValue};
use ipnet::{IpNet, Ipv4Net};

const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

/// Which forwarding header carries the client address.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientIpHeader {
    /// `X-Forwarded-For`.
    #[default]
    XForwardedFor,
    /// `Forwarded` (RFC 7239), its `for` parameter.
    Forwarded,
}

/// The reverse proxies whose forwarding header is believed, and the header they set.
#[derive(Debug, Clone, Default)]
pub struct TrustedProxies {
    nets: Vec<IpNet>,
    header: ClientIpHeader,
    client_certificates: bool,
}

/// Why an entry of [`TrustedProxies::new`] was rejected.
#[non_exhaustive]
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TrustedProxiesError {
    /// Neither a CIDR nor an IP address.
    #[error("not a CIDR or an IP address: {0}")]
    Invalid(String),
    /// A CIDR with host bits set, such as `10.0.0.1/8`.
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

impl TrustedProxies {
    /// Parses each entry as a CIDR (`10.0.0.0/8`, `2001:db8::/32`) or a single address
    /// (`10.0.0.1`, meaning /32 or /128). An empty list trusts no proxy.
    ///
    /// An IPv4-mapped IPv6 range (such as `::ffff:10.0.0.0/104`) is kept as the IPv4 range.
    ///
    /// # Errors
    ///
    /// Returns a [`TrustedProxiesError`] for the first entry that is not a CIDR or an address,
    /// or whose host bits are not zero.
    pub fn new<I, S>(entries: I, header: ClientIpHeader) -> Result<Self, TrustedProxiesError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut nets = Vec::new();
        for entry in entries {
            let entry = entry.as_ref();
            let net = entry
                .parse::<IpNet>()
                .or_else(|_| entry.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| TrustedProxiesError::Invalid(entry.to_owned()))?;
            if net.trunc() != net {
                return Err(TrustedProxiesError::HostBitsSet(
                    entry.to_owned(),
                    canonical_net(net.trunc()).to_string(),
                ));
            }
            nets.push(canonical_net(net));
        }
        Ok(Self {
            nets,
            header,
            client_certificates: false,
        })
    }

    /// Whether no proxy is trusted.
    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    /// Whether an entry has prefix length 0 (`0.0.0.0/0` or `::/0`).
    pub fn trusts_every_address(&self) -> bool {
        self.nets.iter().any(|net| net.prefix_len() == 0)
    }

    /// The header that is read.
    pub fn header(&self) -> ClientIpHeader {
        self.header
    }

    /// Reads `Client-Cert` and `Client-Cert-Chain` (RFC 9440) from a trusted proxy. Default
    /// `false`: the headers are always removed and never read.
    #[must_use]
    pub fn with_client_certificates(mut self, value: bool) -> Self {
        self.client_certificates = value;
        self
    }

    /// Whether client certificates are read.
    pub fn client_certificates(&self) -> bool {
        self.client_certificates
    }

    /// Whether `peer` (normalized with `IpAddr::to_canonical`) is in a trusted range.
    pub fn trusts(&self, peer: IpAddr) -> bool {
        let peer = peer.to_canonical();
        self.nets.iter().any(|net| net.contains(&peer))
    }

    /// The client address of a request from `peer` with `headers`.
    ///
    /// Addresses are compared and returned in canonical form (IPv4-mapped IPv6 becomes IPv4).
    /// When `peer` is not a trusted proxy, `peer` is returned and the headers are ignored.
    /// Otherwise the chosen header is walked from the right: each trusted address is skipped,
    /// and the first address that is not trusted is the client. The walk stops at an element
    /// that is not an address, and the last address seen before it is returned, so that
    /// nothing to the left of an untrusted element is ever believed. If every element is
    /// trusted, the leftmost one is returned. A missing or non-ASCII header gives `peer`.
    ///
    /// ```
    /// use axum::http::{HeaderMap, HeaderValue};
    /// use komainu_http::{ClientIpHeader, TrustedProxies};
    ///
    /// let proxies = TrustedProxies::new(["10.0.0.0/8"], ClientIpHeader::XForwardedFor).unwrap();
    /// let mut headers = HeaderMap::new();
    /// headers.insert(
    ///     "x-forwarded-for",
    ///     HeaderValue::from_static("192.0.2.1, 203.0.113.9, 10.0.0.7"),
    /// );
    /// // The leftmost 192.0.2.1 may be forged, so it is not used.
    /// let client = proxies.client_ip("10.0.0.5".parse().unwrap(), &headers);
    /// assert_eq!(client, "203.0.113.9".parse::<std::net::IpAddr>().unwrap());
    /// ```
    pub fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        let peer = peer.to_canonical();
        if !self.trusts(peer) {
            return peer;
        }
        let name = match self.header {
            ClientIpHeader::XForwardedFor => &X_FORWARDED_FOR,
            ClientIpHeader::Forwarded => &FORWARDED,
        };
        let mut values: Vec<&str> = Vec::new();
        for value in headers.get_all(name) {
            match HeaderValue::to_str(value) {
                Ok(text) => values.push(text),
                Err(_) => return peer,
            }
        }
        if values.is_empty() {
            return peer;
        }
        let mut elements: Vec<Option<IpAddr>> = Vec::new();
        for text in values {
            match self.header {
                ClientIpHeader::XForwardedFor => {
                    elements.extend(text.split(',').map(|item| parse_node(trim_ows(item), true)));
                }
                ClientIpHeader::Forwarded => {
                    elements.extend(
                        split_quoted(text, ',')
                            .into_iter()
                            .map(|item| item.and_then(|item| forwarded_for(trim_ows(item)))),
                    );
                }
            }
        }
        let mut current = peer;
        for element in elements.into_iter().rev() {
            let Some(ip) = element.map(|ip| ip.to_canonical()) else {
                return current;
            };
            if !self.trusts(ip) {
                return ip;
            }
            current = ip;
        }
        current
    }
}

fn trim_ows(text: &str) -> &str {
    text.trim_matches([' ', '\t'])
}

/// Splits at `sep` outside quoted strings. A segment with an unclosed quote is `None`.
fn split_quoted(text: &str, sep: char) -> Vec<Option<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quote = false;
    let mut escaped = false;
    for (index, c) in text.char_indices() {
        if in_quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_quote = false;
            }
        } else if c == '"' {
            in_quote = true;
        } else if c == sep {
            parts.push(Some(&text[start..index]));
            start = index + c.len_utf8();
        }
    }
    parts.push(if in_quote { None } else { Some(&text[start..]) });
    parts
}

/// The address in the single `for` parameter of one `forwarded-element`.
fn forwarded_for(element: &str) -> Option<IpAddr> {
    let mut found: Option<&str> = None;
    let mut count = 0;
    for pair in split_quoted(element, ';') {
        let Some((name, value)) = pair?.split_once('=') else {
            continue;
        };
        if trim_ows(name).eq_ignore_ascii_case("for") {
            count += 1;
            found = Some(trim_ows(value));
        }
    }
    if count != 1 {
        return None;
    }
    let value = found?;
    match value.strip_prefix('"') {
        Some(rest) => {
            let inner = rest.strip_suffix('"')?;
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                out.push(if c == '\\' { chars.next()? } else { c });
            }
            parse_node(&out, false)
        }
        None => parse_node(value, false),
    }
}

fn is_port(port: &str, allow_hidden: bool) -> bool {
    if let Some(hidden) = port.strip_prefix('_') {
        return allow_hidden
            && !hidden.is_empty()
            && hidden
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    }
    (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit())
}

/// An address with an optional port: `1.2.3.4`, `1.2.3.4:80`, `[::1]`, `[::1]:80`, and, when
/// `bare_v6` is set, `::1`. In the `Forwarded` form (`bare_v6` unset) the port may also be
/// hidden (`_x`).
fn parse_node(text: &str, bare_v6: bool) -> Option<IpAddr> {
    if let Some(rest) = text.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        let ip = inner.parse::<Ipv6Addr>().ok()?;
        return match after.strip_prefix(':') {
            None if after.is_empty() => Some(IpAddr::V6(ip)),
            Some(port) if is_port(port, !bare_v6) => Some(IpAddr::V6(ip)),
            _ => None,
        };
    }
    if bare_v6 && let Ok(ip) = text.parse::<Ipv6Addr>() {
        return Some(IpAddr::V6(ip));
    }
    match text.split_once(':') {
        None => text.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
        Some((host, port)) if is_port(port, !bare_v6) => {
            host.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
        }
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trusted() -> TrustedProxies {
        TrustedProxies::new(
            ["10.0.0.0/8", "2001:db8:ffff::/48"],
            ClientIpHeader::XForwardedFor,
        )
        .unwrap()
    }

    fn forwarded() -> TrustedProxies {
        TrustedProxies::new(
            ["10.0.0.0/8", "2001:db8:ffff::/48"],
            ClientIpHeader::Forwarded,
        )
        .unwrap()
    }

    fn map(lines: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in lines {
            headers.append(*name, HeaderValue::from_static(value));
        }
        headers
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn xff(peer: &str, value: &'static str) -> IpAddr {
        trusted().client_ip(ip(peer), &map(&[("x-forwarded-for", value)]))
    }

    fn fwd(peer: &str, value: &'static str) -> IpAddr {
        forwarded().client_ip(ip(peer), &map(&[("forwarded", value)]))
    }

    #[test]
    fn empty_trusts_no_proxy() {
        let proxies = TrustedProxies::default();
        let headers = map(&[("x-forwarded-for", "203.0.113.9")]);
        assert_eq!(proxies.client_ip(ip("10.0.0.5"), &headers), ip("10.0.0.5"));
        let headers = map(&[("forwarded", "for=203.0.113.9")]);
        assert_eq!(proxies.client_ip(ip("10.0.0.5"), &headers), ip("10.0.0.5"));
        assert!(proxies.is_empty());
    }

    #[test]
    fn untrusted_peer_ignores_header() {
        assert_eq!(xff("198.51.100.7", "203.0.113.9"), ip("198.51.100.7"));
    }

    #[test]
    fn no_header_gives_peer() {
        let headers = HeaderMap::new();
        assert_eq!(
            trusted().client_ip(ip("10.0.0.5"), &headers),
            ip("10.0.0.5")
        );
    }

    #[test]
    fn single_and_multi_hop() {
        assert_eq!(xff("10.0.0.5", "203.0.113.9"), ip("203.0.113.9"));
        assert_eq!(
            xff("10.0.0.5", "192.0.2.1, 203.0.113.9, 10.0.0.7"),
            ip("203.0.113.9")
        );
        assert_eq!(xff("10.0.0.5", "10.0.0.8, 10.0.0.7"), ip("10.0.0.8"));
    }

    #[test]
    fn invalid_element_stops_the_walk() {
        assert_eq!(
            xff("10.0.0.5", "203.0.113.9, unknown, 10.0.0.7"),
            ip("10.0.0.7")
        );
        assert_eq!(xff("10.0.0.5", "unknown"), ip("10.0.0.5"));
        assert_eq!(xff("10.0.0.5", "203.0.113.9,,10.0.0.7"), ip("10.0.0.7"));
    }

    #[test]
    fn multiple_lines_are_joined() {
        let headers = map(&[
            ("x-forwarded-for", "192.0.2.1"),
            ("x-forwarded-for", "10.0.0.7"),
        ]);
        assert_eq!(
            trusted().client_ip(ip("10.0.0.5"), &headers),
            ip("192.0.2.1")
        );
    }

    #[test]
    fn ports_and_brackets() {
        assert_eq!(xff("10.0.0.5", "203.0.113.9:4711"), ip("203.0.113.9"));
        assert_eq!(xff("10.0.0.5", "[2001:db8::1]:4711"), ip("2001:db8::1"));
        assert_eq!(xff("10.0.0.5", "[2001:db8::1]"), ip("2001:db8::1"));
    }

    #[test]
    fn mapped_addresses_are_canonical() {
        assert_eq!(
            xff("::ffff:10.0.0.5", "::ffff:203.0.113.9"),
            ip("203.0.113.9")
        );
        assert_eq!(
            xff("::ffff:198.51.100.7", "203.0.113.9"),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn ipv6_peer() {
        assert_eq!(xff("2001:db8:ffff::1", "2001:db8::1"), ip("2001:db8::1"));
    }

    #[test]
    fn non_ascii_value_gives_peer() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_bytes(b"\xff").unwrap());
        assert_eq!(
            trusted().client_ip(ip("10.0.0.5"), &headers),
            ip("10.0.0.5")
        );
    }

    #[test]
    fn only_the_chosen_header_is_read() {
        let headers = map(&[("forwarded", "for=203.0.113.9")]);
        assert_eq!(
            trusted().client_ip(ip("10.0.0.5"), &headers),
            ip("10.0.0.5")
        );
        let headers = map(&[("x-forwarded-for", "203.0.113.9")]);
        assert_eq!(
            forwarded().client_ip(ip("10.0.0.5"), &headers),
            ip("10.0.0.5")
        );
    }

    #[test]
    fn forwarded_basic() {
        assert_eq!(fwd("10.0.0.5", "for=203.0.113.9"), ip("203.0.113.9"));
        assert_eq!(
            fwd("10.0.0.5", "For=\"[2001:db8::1]:4711\";proto=https"),
            ip("2001:db8::1")
        );
        assert_eq!(
            fwd(
                "10.0.0.5",
                "for=192.0.2.1, for=203.0.113.9;by=10.0.0.5, for=10.0.0.7"
            ),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn forwarded_uninterpretable() {
        assert_eq!(
            fwd("10.0.0.5", "for=\"_hidden\", for=10.0.0.7"),
            ip("10.0.0.7")
        );
        assert_eq!(fwd("10.0.0.5", "proto=https"), ip("10.0.0.5"));
        assert_eq!(
            fwd("10.0.0.5", "for=203.0.113.9;for=192.0.2.1"),
            ip("10.0.0.5")
        );
        assert_eq!(
            fwd("10.0.0.5", "for=\"203.0.113.9, 192.0.2.1\""),
            ip("10.0.0.5")
        );
        assert_eq!(fwd("10.0.0.5", "for=2001:db8::1"), ip("10.0.0.5"));
        assert_eq!(fwd("10.0.0.5", "for=\"203.0.113.9"), ip("10.0.0.5"));
    }

    #[test]
    fn forwarded_lenient_forms() {
        assert_eq!(fwd("10.0.0.5", "for=203.0.113.9:4711"), ip("203.0.113.9"));
        assert_eq!(
            fwd("10.0.0.5", "proto=\"a;b\";for=203.0.113.9"),
            ip("203.0.113.9")
        );
        assert_eq!(fwd("10.0.0.5", "for = 203.0.113.9"), ip("203.0.113.9"));
        assert_eq!(fwd("10.0.0.5", "for=203.0.113.9:_hide"), ip("203.0.113.9"));
    }

    #[test]
    fn new_accepts_and_rejects() {
        let ok = |entry: &str| TrustedProxies::new([entry], ClientIpHeader::default());
        assert!(ok("10.0.0.1").is_ok());
        assert!(ok("2001:db8::1").is_ok());
        let single = ok("10.0.0.1").unwrap();
        assert!(single.trusts(ip("10.0.0.1")));
        assert!(!single.trusts(ip("10.0.0.2")));
        let single6 = ok("2001:db8::1").unwrap();
        assert!(single6.trusts(ip("2001:db8::1")));
        assert!(!single6.trusts(ip("2001:db8::2")));
        for bad in ["10.0.0.0/33", "example.com", "", " 10.0.0.0/8"] {
            assert_eq!(
                ok(bad).unwrap_err(),
                TrustedProxiesError::Invalid(bad.to_owned())
            );
        }
        assert_eq!(
            ok("10.0.0.1/8").unwrap_err(),
            TrustedProxiesError::HostBitsSet("10.0.0.1/8".to_owned(), "10.0.0.0/8".to_owned())
        );
    }

    #[test]
    fn trusts_every_address_only_for_prefix_zero() {
        let check = |entries: &[&str]| {
            TrustedProxies::new(entries, ClientIpHeader::default())
                .unwrap()
                .trusts_every_address()
        };
        assert!(check(&["0.0.0.0/0"]));
        assert!(check(&["::/0"]));
        assert!(check(&["::ffff:0:0/96"]));
        assert!(!check(&["10.0.0.0/8"]));
        assert!(!check(&[]));
    }

    #[test]
    fn mapped_ranges_become_ipv4() {
        let proxies =
            TrustedProxies::new(["::ffff:10.0.0.0/104"], ClientIpHeader::XForwardedFor).unwrap();
        let headers = map(&[("x-forwarded-for", "203.0.113.9")]);
        assert_eq!(
            proxies.client_ip(ip("10.0.0.5"), &headers),
            ip("203.0.113.9")
        );
        assert_eq!(
            TrustedProxies::new(["::ffff:10.0.0.0/100"], ClientIpHeader::default()).unwrap_err(),
            TrustedProxiesError::HostBitsSet(
                "::ffff:10.0.0.0/100".to_owned(),
                "0.0.0.0/4".to_owned()
            )
        );
    }

    #[test]
    fn v6_zero_range_does_not_contain_ipv4() {
        let proxies = TrustedProxies::new(["::/0"], ClientIpHeader::XForwardedFor).unwrap();
        let headers = map(&[("x-forwarded-for", "203.0.113.9")]);
        assert_eq!(proxies.client_ip(ip("10.0.0.5"), &headers), ip("10.0.0.5"));
    }
}
