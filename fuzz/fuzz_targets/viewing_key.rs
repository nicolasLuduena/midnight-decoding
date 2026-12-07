#![no_main]

use libfuzzer_sys::fuzz_target;
use midnight_decoding::{Limits, ViewingKey, read_transaction_with_limits};

fuzz_target!(|data: &[u8]| {
    if data.len() < 64 {
        return;
    }

    let Ok(key_bytes) = <[u8; 32]>::try_from(&data[..32]) else {
        return;
    };
    let Ok(coin_public_key) = <[u8; 32]>::try_from(&data[32..64]) else {
        return;
    };
    let tx_bytes = &data[64..];

    let Ok(key) = ViewingKey::from_bytes(key_bytes) else {
        return;
    };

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

    let Ok(tx) = read_transaction_with_limits(tx_bytes, limits) else {
        return;
    };

    let unchecked = key.match_transaction_unchecked(&tx);
    let for_owner = key.match_transaction_for_owner(&tx, coin_public_key);

    if let (Ok(unchecked), Ok(for_owner)) = (unchecked, for_owner) {
        assert!(for_owner.len() <= unchecked.len());
    }
});
