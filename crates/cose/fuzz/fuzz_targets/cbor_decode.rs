#![no_main]

use komainu_cose::cbor::Value;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = Value::from_slice(data) {
        let encoded = value.to_vec().unwrap();
        let again = Value::from_slice(&encoded).unwrap();
        assert_eq!(again.to_vec().unwrap(), encoded);
    }
});
