//! With only the feature `http-signatures`, `komainu::resource_server::http_signatures` is
//! available and an `HttpSignatureLayer` can be built.

use komainu::resource_server::http_signatures::{HttpSignatureConfig, HttpSignatureLayer};

#[test]
fn http_signature_layer_is_built() {
    let config = HttpSignatureConfig::new("https://api.example.com".parse().unwrap()).unwrap();
    let _layer = HttpSignatureLayer::new(config);
}
