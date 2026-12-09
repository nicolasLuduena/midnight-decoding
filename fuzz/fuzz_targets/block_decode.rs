#![no_main]

use libfuzzer_sys::fuzz_target;
use midnight_decoding::block::Block;

/// Generous for a fuzz input; real preprod blocks are a few KiB.
const MAX_BLOCK_SIZE: usize = 256 * 1024;

fuzz_target!(|data: &[u8]| {
    let Ok(block) = Block::decode_with_max_size(data, MAX_BLOCK_SIZE) else {
        return;
    };

    // Whatever decodes must re-encode to bytes that decode to the same block.
    let encoded = block.encode();
    let again =
        Block::decode_with_max_size(&encoded, usize::MAX).expect("a re-encoded block decodes");
    assert_eq!(again, block);
    assert_eq!(again.hash(), block.hash());
    let _ = block.header.runtime_version();
});
