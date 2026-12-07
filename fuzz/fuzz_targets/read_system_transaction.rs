#![no_main]

use libfuzzer_sys::fuzz_target;
use midnight_decoding::{Limits, read_system_transaction_with_limits};

fuzz_target!(|data: &[u8]| {
    let mut limits = Limits::default();
    limits.max_transaction_size = 256 * 1024;
    limits.max_items = 1_000;
    limits.max_hashed_bytes = 256 * 1024;
    limits.max_intent_hash_bytes = 256 * 1024;

    let _ = read_system_transaction_with_limits(data, limits);
});
