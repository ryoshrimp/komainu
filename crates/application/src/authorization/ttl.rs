//! Lifetime caps of a FAPI client (`SecurityProfile::Fapi2`).

use komainu_domain::{Client, SecurityProfile};
use time::Duration;

use crate::config::ApplicationConfig;

/// `ttl`, capped at `max_secs` for a FAPI client.
fn capped(ttl: Duration, profile: Option<SecurityProfile>, max_secs: i64) -> Duration {
    match profile {
        Some(SecurityProfile::Fapi2) => ttl.min(Duration::seconds(max_secs)),
        None => ttl,
    }
}

/// The lifetime of an authorization code issued to `client`: the configured one, capped at 60
/// seconds for a FAPI client.
pub(crate) fn effective_code_ttl(config: &ApplicationConfig, client: &Client) -> Duration {
    capped(
        config.authorization_code_ttl,
        client.security_profile(),
        SecurityProfile::FAPI2_MAX_CODE_TTL_SECS,
    )
}

/// The lifetime (and `expires_in`) of a `request_uri` pushed by `client`: the configured one,
/// capped at 599 seconds for a FAPI client.
pub(crate) fn effective_request_uri_ttl(config: &ApplicationConfig, client: &Client) -> Duration {
    capped(
        config.pushed_authorization_request_ttl,
        client.security_profile(),
        SecurityProfile::FAPI2_MAX_REQUEST_URI_TTL_SECS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAPI2: Option<SecurityProfile> = Some(SecurityProfile::Fapi2);

    #[test]
    fn code_cap_applies_to_fapi_only() {
        let max = SecurityProfile::FAPI2_MAX_CODE_TTL_SECS;
        assert_eq!(
            capped(Duration::seconds(300), FAPI2, max),
            Duration::seconds(60)
        );
        assert_eq!(
            capped(Duration::seconds(300), None, max),
            Duration::seconds(300)
        );
        assert_eq!(
            capped(Duration::seconds(30), FAPI2, max),
            Duration::seconds(30)
        );
    }

    #[test]
    fn request_uri_cap_applies_to_fapi_only() {
        let max = SecurityProfile::FAPI2_MAX_REQUEST_URI_TTL_SECS;
        assert_eq!(
            capped(Duration::seconds(600), FAPI2, max),
            Duration::seconds(599)
        );
        assert_eq!(
            capped(Duration::seconds(600), None, max),
            Duration::seconds(600)
        );
        assert_eq!(
            capped(Duration::seconds(60), FAPI2, max),
            Duration::seconds(60)
        );
    }
}
