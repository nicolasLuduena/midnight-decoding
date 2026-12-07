#![no_main]

use libfuzzer_sys::fuzz_target;
use midnight_decoding::{Limits, read_transaction_with_limits};

fuzz_target!(|data: &[u8]| {
    let mut limits = Limits::default();
    limits.max_transaction_size = 256 * 1024;
    limits.max_items = 1_000;
    limits.max_hashed_bytes = 256 * 1024;
    limits.max_intent_hash_bytes = 256 * 1024;
    limits.max_transcript_ops = 16_384;
    limits.max_logged_bytes = 256 * 1024;
    limits.max_nodes = 16_384;
    limits.max_child_refs = 32_768;
    limits.max_written_out_nodes = 32_768;

    let _ = read_transaction_with_limits(data, limits);
});
