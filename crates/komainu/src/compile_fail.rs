//! Doctests that check that items are absent from the public API. They only fail to compile.
//!
//! This module exists only for `cargo test --doc`.

/// ```compile_fail
/// use komainu::bearer;
/// fn main() {}
/// ```
pub struct NoBearerModule;
