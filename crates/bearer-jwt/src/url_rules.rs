//! The URL rules for the issuer and `jwks_uri` (F-10).

use url::{Host, Url};

/// Parses `value` and checks it against the rules. `is_issuer` adds the "no query" rule.
pub(crate) fn check(value: &str, is_issuer: bool) -> Result<Url, &'static str> {
    let url = Url::parse(value).map_err(|_| "not a URL")?;
    let allowed = match url.scheme() {
        "https" => true,
        "http" => is_loopback(&url),
        _ => false,
    };
    if !allowed {
        return Err("must be https (http only for loopback)");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not have userinfo");
    }
    if url.fragment().is_some() {
        return Err("must not have a fragment");
    }
    if is_issuer && url.query().is_some() {
        return Err("must not have a query");
    }
    Ok(url)
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(a)) => a.is_loopback(),
        Some(Host::Ipv6(a)) => a.is_loopback(),
        None => false,
    }
}
