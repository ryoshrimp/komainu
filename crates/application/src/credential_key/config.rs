use std::collections::HashMap;

use komainu_domain::CredentialKeyUsage;
use komainu_jose::x509::TrustAnchors;

/// Trust anchors per key usage, against which attached certificates are validated.
#[derive(Debug, Clone, Default)]
pub struct CredentialKeyConfig {
    anchors: HashMap<CredentialKeyUsage, TrustAnchors>,
}

impl CredentialKeyConfig {
    /// Sets the trust anchors for `usage`, replacing earlier ones.
    pub fn trust_anchors(mut self, usage: CredentialKeyUsage, anchors: TrustAnchors) -> Self {
        self.anchors.insert(usage, anchors);
        self
    }

    pub(super) fn anchors(&self, usage: CredentialKeyUsage) -> Option<&TrustAnchors> {
        self.anchors.get(&usage)
    }
}
