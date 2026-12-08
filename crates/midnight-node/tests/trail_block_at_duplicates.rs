//! `Trail::block_at` on a trail holding two blocks at one height, as a saved
//! cursor can give.

use midnight_decoding::block::BlockRef;
use midnight_node::Trail;

fn block(height: u64, byte: u8) -> BlockRef {
    BlockRef {
        height,
        hash: [byte; 32],
    }
}

#[test]
fn block_at_a_doubled_height_agrees_with_last() {
    let older = block(10, 0xaa);
    let newer = block(10, 0xbb);
    let trail = Trail::from_blocks([older, newer], 4);

    assert_eq!(trail.last(), Some(newer));
    assert_eq!(trail.block_at(10), trail.last());
}
