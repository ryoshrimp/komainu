#![no_main]

use komainu_cose::CoseKey;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(key) = CoseKey::from_slice(data) {
        let again = CoseKey::from_slice(&key.to_vec()).unwrap();
        assert_eq!(again.verifying_key(), key.verifying_key());
    }
});
