use std::net::IpAddr;

/// Per-request information written into audit events.
#[derive(Debug, Clone)]
pub struct RequestContext {
    /// x-request-id (N-8). CLI uses a freshly generated UUIDv7 string.
    pub request_id: String,
    /// Address of the client: the peer address, or the address from the forwarding header when
    /// the peer is a trusted proxy (`HttpConfig::with_trusted_proxies`). None for CLI and jobs.
    pub client_ip: Option<IpAddr>,
}
