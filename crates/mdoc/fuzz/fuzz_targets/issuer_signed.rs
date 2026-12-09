#![no_main]

use komainu_mdoc::IssuerSigned;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(issuer_signed) = IssuerSigned::from_slice(data) {
        let _ = issuer_signed.items();
        let _ = issuer_signed.verify("org.iso.18013.5.1.mDL");
    }
});
