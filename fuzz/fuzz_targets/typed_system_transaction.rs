#![no_main]

use libfuzzer_sys::fuzz_target;
use midnight_decoding::Limits;
use midnight_decoding::typed::{v8, v9};

fuzz_target!(|data: &[u8]| {
    let mut limits = Limits::default();
    limits.max_transaction_size = 256 * 1024;
    limits.max_items = 1_000;

    let _ = v8::decode_system_transaction_with_limits(data, limits);
    let _ = v9::decode_system_transaction_with_limits(data, limits);
});
