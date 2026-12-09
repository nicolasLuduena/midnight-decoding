#![no_main]

#[path = "../common/preprod.rs"]
mod preprod;

use libfuzzer_sys::fuzz_target;
use midnight_decoding::block::{BlockLimits, read_block_with_limits};

fuzz_target!(|data: &[u8]| {
    let mut limits = BlockLimits::default();
    limits.max_block_size = 256 * 1024;

    let Ok(block) = read_block_with_limits(data, preprod::metadata(), limits) else {
        return;
    };

    for (position, extrinsic) in block.extrinsics.iter().enumerate() {
        assert_eq!(extrinsic.index as usize, position);
    }
    assert!(
        block.transactions().count() + block.system_transactions().count()
            <= block.extrinsics.len()
    );
});
