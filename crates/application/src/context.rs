use std::net::IpAddr;
use std::sync::Arc;

use crate::client_certificate::ClientCertificate;

/// Per-request information written into audit events.
#[derive(Debug, Clone)]
pub struct RequestContext {
    /// x-request-id (N-8). CLI uses a freshly generated UUIDv7 string.
    pub request_id: String,
    /// Address of the client: the peer address, or the address from the forwarding header when
    /// the peer is a trusted proxy (`HttpConfig::with_trusted_proxies`). None for CLI and jobs.
    pub client_ip: Option<IpAddr>,
    /// The TLS client certificate a trusted proxy forwarded (`HttpConfig` trusted proxies with
    /// client certificates on). `None` for CLI and jobs, and when there is none.
    pub client_certificate: Option<Arc<ClientCertificate>>,
}
