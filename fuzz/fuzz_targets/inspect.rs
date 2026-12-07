#![no_main]

use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

fuzz_target!(|data: &[u8]| {
    if let Ok(info) = midnight_decoding::inspect(data) {
        let expected_hash: [u8; 32] = Sha256::digest(data).into();
        assert_eq!(info.hash, expected_hash);
        assert!(!info.tag.is_empty());
        assert!(info.tag.bytes().all(|b| matches!(b, b' '..=b'~')));
    }
});
