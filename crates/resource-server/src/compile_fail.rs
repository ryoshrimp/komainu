//! Doctests that check that items are absent from the public API. They only fail to compile.
//!
//! This module exists only for `cargo test --doc`.

/// ```compile_fail
/// use komainu_resource_server::check_server_url;
/// fn main() {}
/// ```
pub struct CheckServerUrl;

/// ```compile_fail
/// use komainu_resource_server::ServerUrlKind;
/// fn main() {}
/// ```
pub struct ServerUrlKindHidden;

/// ```compile_fail
/// use komainu_resource_server::authorization_server_metadata_url;
/// fn main() {}
/// ```
pub struct AuthorizationServerMetadataUrl;

/// ```compile_fail
/// use komainu_resource_server::parse_scope;
/// fn main() {}
/// ```
pub struct ParseScope;

/// ```compile_fail
/// use komainu_resource_server::jwt::JwtVerifier;
/// fn main() {}
/// ```
#[cfg(not(feature = "jwt"))]
pub struct NoJwtModule;

/// ```compile_fail
/// use komainu_resource_server::introspection::IntrospectionVerifier;
/// fn main() {}
/// ```
#[cfg(not(feature = "introspection"))]
pub struct NoIntrospectionModule;

/// ```compile_fail
/// use komainu_resource_server::jwt::Clock;
/// fn main() {}
/// ```
#[cfg(feature = "jwt")]
pub struct NoJwtClock;

/// ```compile_fail
/// use komainu_resource_server::introspection::Clock;
/// fn main() {}
/// ```
#[cfg(feature = "introspection")]
pub struct NoIntrospectionClock;

/// ```compile_fail
/// use komainu_resource_server::introspection::SignedResponse;
/// fn main() {}
/// ```
#[cfg(not(feature = "introspection-jwt"))]
pub struct NoSignedResponse;
