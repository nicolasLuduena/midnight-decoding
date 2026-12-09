//! Contract and edge-case tests for `Trail::block_at`.

use midnight_node::{BlockRef, Trail};

fn block_ref(height: u64, tag: u8) -> BlockRef {
    let mut hash = [tag; 32];
    hash[..8].copy_from_slice(&height.to_be_bytes());
    BlockRef { height, hash }
}

#[test]
fn block_at_returns_remembered_blocks_across_the_window() {
    let mut trail = Trail::new(5);
    let blocks: Vec<BlockRef> = (10..=14).map(|h| block_ref(h, 1)).collect();
    for &b in &blocks {
        trail.push(b);
    }

    // Lock down the exact public method signature.
    let lookup: fn(&Trail, u64) -> Option<BlockRef> = Trail::block_at;

    for &expected in &blocks {
        assert_eq!(lookup(&trail, expected.height), Some(expected));
    }
    assert_eq!(trail.block_at(0), None);
    assert_eq!(trail.block_at(9), None);
}

#[test]
fn block_at_returns_none_above_last() {
    let mut trail = Trail::new(10);
    for h in 10..=14 {
        trail.push(block_ref(h, 1));
    }

    assert_eq!(trail.block_at(15), None);
    assert_eq!(trail.block_at(1_000), None);
    assert_eq!(trail.block_at(u64::MAX), None);
}

#[test]
fn block_at_returns_none_below_lowest_remembered_after_eviction() {
    let mut trail = Trail::new(4);
    let blocks: Vec<BlockRef> = (0..=9).map(|h| block_ref(h, 2)).collect();
    for &b in &blocks {
        trail.push(b);
    }

    // Heights 0..=5 were evicted when capacity 4 overflowed.
    for evicted in 0..=5 {
        assert_eq!(
            trail.block_at(evicted),
            None,
            "evicted height {evicted} must return None"
        );
    }

    // Heights 6..=9 remain on the trail.
    for &expected in &blocks[6..] {
        assert_eq!(trail.block_at(expected.height), Some(expected));
    }

    // Above last is still None.
    assert_eq!(trail.block_at(10), None);
}

#[test]
fn block_at_returns_none_on_empty_trail() {
    let trail = Trail::new(10);
    assert_eq!(trail.block_at(0), None);
    assert_eq!(trail.block_at(1), None);
    assert_eq!(trail.block_at(u64::MAX), None);

    let from_empty = Trail::from_blocks([], 10);
    assert_eq!(from_empty.block_at(0), None);
}

#[test]
fn block_at_returns_none_with_capacity_zero() {
    let mut trail = Trail::new(0);
    assert_eq!(trail.block_at(0), None);

    for h in 0..=3 {
        trail.push(block_ref(h, 3));
        assert_eq!(trail.block_at(h), None);
    }
    assert_eq!(trail.last(), None);

    let from_blocks = Trail::from_blocks([block_ref(0, 3), block_ref(1, 3)], 0);
    assert_eq!(from_blocks.block_at(0), None);
    assert_eq!(from_blocks.block_at(1), None);
}

#[test]
fn block_at_handles_sparse_trail_gaps_and_from_blocks_eviction() {
    let saved = [
        block_ref(20, 4),
        block_ref(3, 4),
        block_ref(12, 4),
        block_ref(7, 4),
    ];
    let trail = Trail::from_blocks(saved, 3);

    // Capacity 3 keeps the highest three: 7, 12, 20; evicts 3.
    assert_eq!(trail.block_at(3), None);
    assert_eq!(trail.block_at(7), Some(block_ref(7, 4)));
    assert_eq!(trail.block_at(12), Some(block_ref(12, 4)));
    assert_eq!(trail.block_at(20), Some(block_ref(20, 4)));

    // Unrepresented gap heights between remembered blocks must return None.
    for gap in [6, 8, 11, 13, 19, 21] {
        assert_eq!(trail.block_at(gap), None);
    }
}

#[test]
fn block_at_reflects_rewind_and_replacement() {
    let mut trail = Trail::new(10);
    let main: Vec<BlockRef> = (1..=5).map(|h| block_ref(h, 5)).collect();
    for &b in &main {
        trail.push(b);
    }

    assert!(trail.rewind(&main[2])); // rewind to height 3
    assert_eq!(trail.block_at(1), Some(main[0]));
    assert_eq!(trail.block_at(3), Some(main[2]));
    assert_eq!(trail.block_at(4), None);
    assert_eq!(trail.block_at(5), None);

    let fork_4 = block_ref(4, 9);
    trail.push(fork_4);
    assert_eq!(trail.block_at(4), Some(fork_4));
}
