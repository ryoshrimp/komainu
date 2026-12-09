use komainu_status_list::{Bits, EncodingError, MAX_LEN, Status, StatusList};
use miniz_oxide::deflate::compress_to_vec_zlib;

fn vectors() -> Vec<serde_json::Value> {
    serde_json::from_str(include_str!("fixtures/appendix-c.json")).unwrap()
}

fn bits_of(v: &serde_json::Value) -> Bits {
    Bits::new(v["bits"].as_u64().unwrap() as u8).unwrap()
}

fn statuses(v: &serde_json::Value) -> Vec<(u32, u8)> {
    v["statuses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p[0].as_u64().unwrap() as u32, p[1].as_u64().unwrap() as u8))
        .collect()
}

#[test]
fn appendix_c_vectors_decode() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 4);
    for v in &vectors {
        let list = StatusList::from_lst(bits_of(v), v["lst"].as_str().unwrap()).unwrap();
        assert_eq!(list.len() as u64, v["len"].as_u64().unwrap());
        let expected = statuses(v);
        for &(idx, value) in &expected {
            assert_eq!(
                list.get(idx),
                Some(Status::new(value)),
                "bits {}",
                v["bits"]
            );
        }
        // Everything not mentioned is VALID.
        for idx in 0..list.len() {
            if !expected.iter().any(|&(i, _)| i == idx) {
                assert_eq!(list.get(idx), Some(Status::VALID));
            }
        }
    }
}

#[test]
fn appendix_c_vectors_round_trip() {
    for v in &vectors() {
        let bits = bits_of(v);
        let mut list = StatusList::new(bits, v["len"].as_u64().unwrap() as u32).unwrap();
        for (idx, value) in statuses(v) {
            list.set(idx, Status::new(value)).unwrap();
        }
        let decoded = StatusList::from_lst(bits, &list.to_lst()).unwrap();
        assert_eq!(decoded, list);
        let reference = StatusList::from_lst(bits, v["lst"].as_str().unwrap()).unwrap();
        assert_eq!(reference, list);
    }
}

#[test]
fn set_and_get_for_every_bits() {
    for bits in [Bits::One, Bits::Two, Bits::Four, Bits::Eight] {
        let mut list = StatusList::new(bits, 64).unwrap();
        for idx in 0..64 {
            list.set(idx, Status::new((idx as u8) & bits.max_status()))
                .unwrap();
        }
        for idx in 0..64 {
            assert_eq!(
                list.get(idx),
                Some(Status::new((idx as u8) & bits.max_status()))
            );
        }
        // Overwriting does not disturb the neighbours.
        list.set(5, Status::VALID).unwrap();
        assert_eq!(list.get(4), Some(Status::new(4 & bits.max_status())));
        assert_eq!(list.get(5), Some(Status::VALID));
        assert_eq!(list.get(6), Some(Status::new(6 & bits.max_status())));
    }
}

#[test]
fn lsb_first_packing() {
    let mut list = StatusList::new(Bits::Two, 4).unwrap();
    list.set(0, Status::new(1)).unwrap();
    list.set(1, Status::new(2)).unwrap();
    list.set(3, Status::new(3)).unwrap();
    // 0b11_00_10_01
    let bytes = miniz_oxide::inflate::decompress_to_vec_zlib(&list.compress()).unwrap();
    assert_eq!(bytes, [0b1100_1001]);
}

#[test]
fn bits_helpers() {
    assert_eq!(Bits::new(3), None);
    assert_eq!(Bits::new(0), None);
    let max: Vec<u8> = [1, 2, 4, 8]
        .into_iter()
        .map(|b| Bits::new(b).unwrap().max_status())
        .collect();
    assert_eq!(max, [1, 3, 15, 255]);
}

#[test]
fn status_values() {
    assert_eq!(Status::VALID.value(), 0);
    assert_eq!(Status::INVALID.value(), 1);
    assert_eq!(Status::SUSPENDED.value(), 2);
}

#[test]
fn out_of_range_status_and_index() {
    let mut list = StatusList::new(Bits::Two, 8).unwrap();
    assert_eq!(
        list.set(0, Status::new(4)),
        Err(EncodingError::StatusTooLarge)
    );
    assert_eq!(list.set(0, Status::new(3)), Ok(()));
    assert_eq!(
        list.set(8, Status::VALID),
        Err(EncodingError::IndexOutOfRange)
    );
    assert_eq!(list.get(8), None);
    assert!(!list.is_empty());
}

#[test]
fn new_checks_the_length() {
    assert_eq!(
        StatusList::new(Bits::One, 12).unwrap_err(),
        EncodingError::InvalidLength
    );
    assert!(StatusList::new(Bits::Two, 4).is_ok());
    assert_eq!(
        StatusList::new(Bits::One, 0).unwrap_err(),
        EncodingError::InvalidLength
    );
    assert_eq!(
        StatusList::new(Bits::One, MAX_LEN + 8).unwrap_err(),
        EncodingError::InvalidLength
    );
    assert_eq!(StatusList::new(Bits::One, MAX_LEN).unwrap().len(), MAX_LEN);
}

#[test]
fn invalid_base64url() {
    for lst in ["eNrbuRgAAhcBXQ==", "eNrbuRgAAhcB+Q", "not base64!"] {
        assert_eq!(
            StatusList::from_lst(Bits::One, lst).unwrap_err(),
            EncodingError::Base64,
            "{lst}"
        );
    }
}

#[test]
fn invalid_zlib() {
    assert_eq!(
        StatusList::from_compressed(Bits::One, b"not zlib").unwrap_err(),
        EncodingError::Zlib
    );
    assert_eq!(
        StatusList::from_compressed(Bits::One, &[]).unwrap_err(),
        EncodingError::Zlib
    );
    let truncated = &compress_to_vec_zlib(&[0xff; 64], 10)[..6];
    assert_eq!(
        StatusList::from_compressed(Bits::One, truncated).unwrap_err(),
        EncodingError::Zlib
    );
}

#[test]
fn empty_zlib_payload() {
    let zlib = compress_to_vec_zlib(&[], 10);
    assert_eq!(
        StatusList::from_compressed(Bits::One, &zlib).unwrap_err(),
        EncodingError::Zlib
    );
}

#[test]
fn length_limit() {
    let max_bytes = (MAX_LEN / 8) as usize; // 2^21
    let too_long = compress_to_vec_zlib(&vec![0; max_bytes + 1], 10);
    assert_eq!(
        StatusList::from_compressed(Bits::One, &too_long).unwrap_err(),
        EncodingError::InvalidLength
    );
    let at_limit = compress_to_vec_zlib(&vec![0; max_bytes], 10);
    let list = StatusList::from_compressed(Bits::One, &at_limit).unwrap();
    assert_eq!(list.len(), MAX_LEN);
}

#[test]
fn error_messages() {
    let messages = [
        (EncodingError::InvalidLength, "invalid status list length"),
        (
            EncodingError::IndexOutOfRange,
            "status list index out of range",
        ),
        (
            EncodingError::StatusTooLarge,
            "status does not fit in the bits of the list",
        ),
        (EncodingError::Base64, "invalid base64url in lst"),
        (EncodingError::Zlib, "invalid zlib data in lst"),
    ];
    for (error, message) in messages {
        assert_eq!(error.to_string(), message);
    }
}

#[test]
fn debug_hides_the_statuses() {
    let list = StatusList::new(Bits::Four, 16).unwrap();
    assert_eq!(format!("{list:?}"), "StatusList { bits: Four, len: 16 }");
}
