//! The recent blocks a follower took from the node, and how to find where a
//! block of another fork joins them.
//!
//! A node can change to a different fork. A follower that took blocks from
//! the old fork must reset to the last block both forks share before it
//! yields the new fork's blocks. It keeps the newest blocks yielded in a
//! [`Trail`], and walks back from the new fork's block through its parents
//! until one of them is on the trail.

use std::collections::VecDeque;

use midnight_decoding::block::{Block, BlockRef, Hash, Header};

use crate::{Client, Error};

/// The newest blocks a follower took, lowest first. It holds at most a fixed
/// number of blocks, dropping the lowest when full.
#[derive(Debug, Clone)]
pub struct Trail {
    blocks: VecDeque<BlockRef>,
    capacity: usize,
}

/// Where a block stands against a [`Trail`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// The block is already on the trail.
    On,
    /// The block's parent is on the trail.
    After(BlockRef),
    /// The block's parent is not on the trail, but the trail holds lower
    /// blocks which the parent's ancestors may meet.
    Unknown,
    /// The block's parent is not on the trail and no block on the trail is
    /// lower than it: where the block's chain meets the trail cannot be told.
    Beyond,
}

impl Trail {
    /// Creates an empty trail holding at most `capacity` blocks.
    pub fn new(capacity: usize) -> Self {
        Self {
            blocks: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    /// Creates a trail holding `blocks`, sorted by height, keeping the highest
    /// `capacity` of them.
    pub fn from_blocks(blocks: impl IntoIterator<Item = BlockRef>, capacity: usize) -> Self {
        let mut blocks: Vec<_> = blocks.into_iter().collect();
        blocks.sort_by_key(|block| block.height);
        blocks.dedup();

        let mut trail = Self::new(capacity);

        for block in blocks {
            trail.push(block);
        }

        trail
    }

    /// Returns the highest block on the trail: the last one yielded.
    pub fn last(&self) -> Option<BlockRef> {
        self.blocks.back().copied()
    }

    /// Iterates over the blocks on the trail, highest first.
    pub fn newest_first(&self) -> impl Iterator<Item = BlockRef> + '_ {
        self.blocks.iter().rev().copied()
    }

    /// Adds `block` as the highest one, dropping the lowest when full.
    pub fn push(&mut self, block: BlockRef) {
        if self.capacity == 0 {
            return;
        }

        if self.blocks.len() == self.capacity {
            self.blocks.pop_front();
        }

        self.blocks.push_back(block);
    }

    /// Drops every block above `block`. Returns `false`, leaving the trail
    /// unchanged, when `block` is not on it.
    pub fn rewind(&mut self, block: &BlockRef) -> bool {
        match self.blocks.iter().position(|b| b == block) {
            Some(i) => {
                self.blocks.truncate(i.saturating_add(1));
                true
            }
            None => false,
        }
    }

    /// Returns `true` if `block` is on the trail.
    pub fn contains(&self, block: &BlockRef) -> bool {
        self.blocks.contains(block)
    }

    /// Returns the remembered block at `height`, or `None` when the trail
    /// holds no block at that height (above the last one, or dropped below the
    /// lowest one kept). When the trail holds more than one block at
    /// `height`, returns the newest, so that at the last height it agrees
    /// with [`Trail::last`].
    pub fn block_at(&self, height: u64) -> Option<BlockRef> {
        self.newest_first().find(|block| block.height == height)
    }

    fn has_height(&self, height: u64) -> bool {
        self.block_at(height).is_some()
    }

    /// Classifies where `header` stands relative to this trail.
    pub fn place(&self, header: &Header) -> Place {
        if self.contains(&header.block_ref()) {
            return Place::On;
        }

        // The genesis block has no parent to meet the trail with.
        let Some(height) = header.number.checked_sub(1) else {
            return Place::Beyond;
        };

        let parent = BlockRef {
            height,
            hash: header.parent_hash,
        };

        if self.contains(&parent) {
            return Place::After(parent);
        }

        match self.blocks.front() {
            Some(lowest) if parent.height > lowest.height => Place::Unknown,
            _ => Place::Beyond,
        }
    }

    /// Returns `true` when an announced head (not on the trail) is at or below
    /// the last height and the trail has no block at that height to compare it
    /// against.
    pub fn cannot_place(&self, head: &Header) -> bool {
        let not_past = self.last().is_some_and(|last| head.number <= last.height);

        not_past && !self.has_height(head.number)
    }

    /// Builds the [`TooDeep`] error for a fork whose lowest found block is
    /// `lowest`.
    pub fn too_deep(&self, lowest: BlockRef) -> TooDeep {
        TooDeep {
            lowest,
            remembered: self.blocks.front().copied(),
            capacity: self.capacity,
        }
    }
}

/// A fork that leaves a [`Trail`] further back than its lowest remembered
/// block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooDeep {
    /// The lowest block of the new fork found.
    pub lowest: BlockRef,
    /// The lowest block remembered on the trail.
    pub remembered: Option<BlockRef>,
    /// Maximum number of blocks the trail remembers.
    pub capacity: usize,
}

impl std::fmt::Display for TooDeep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            lowest,
            remembered,
            capacity,
        } = self;

        let remembered = remembered.map_or_else(|| "no block".to_owned(), |b| b.to_string());

        write!(
            f,
            "the Midnight node changed to a fork that leaves the blocks followed before the \
             lowest one remembered, {remembered}: {lowest} of the new fork has another parent. \
             Only the last {capacity} blocks followed are remembered, so where the forks meet \
             cannot be told"
        )
    }
}

impl std::error::Error for TooDeep {}

/// A step machine that walks backwards from a block through its parents until
/// it meets a [`Trail`].
#[derive(Debug)]
pub struct Rejoin {
    /// The lowest block found so far.
    lowest: Block,
    /// Blocks found above `lowest`, highest first.
    above: Vec<Block>,
}

/// Next action or result of a [`Rejoin`] search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Fetch the parent block with this hash and pass it to [`Rejoin::add`].
    Fetch(Hash),
    /// The new fork joins the trail after this shared block. Call
    /// [`Rejoin::found`] to collect the blocks to apply.
    Joined(BlockRef),
    /// The fork diverges before the trail's lowest remembered block.
    Beyond(BlockRef),
}

impl Rejoin {
    /// Starts a search from `block`.
    pub fn from(block: Block) -> Self {
        Self {
            lowest: block,
            above: vec![],
        }
    }

    /// Computes what the search needs next or whether it has joined `trail`.
    pub fn step(&self, trail: &Trail) -> Step {
        let lowest = &self.lowest.header;

        match trail.place(lowest) {
            Place::On => Step::Joined(lowest.block_ref()),
            Place::After(parent) => Step::Joined(parent),
            Place::Unknown => Step::Fetch(lowest.parent_hash),
            Place::Beyond => Step::Beyond(lowest.block_ref()),
        }
    }

    /// Supplies the parent block requested by [`Step::Fetch`].
    pub fn add(&mut self, parent: Block) -> Result<(), Error> {
        self.lowest
            .header
            .check_follows(&parent.header.block_ref())
            .map_err(|reason| {
                Error::Shape(format!(
                    "the node gave a parent that is not the one asked for: {reason}"
                ))
            })?;

        let child = std::mem::replace(&mut self.lowest, parent);
        self.above.push(child);

        Ok(())
    }

    /// Consumes the search and returns the blocks joining after `after`, in
    /// ascending height order.
    pub fn found(self, after: BlockRef) -> Found {
        let mut blocks = self.above;
        blocks.push(self.lowest);
        blocks.reverse();

        blocks.retain(|block| block.header.number > after.height);

        Found { after, blocks }
    }
}

/// Result of a [`Rejoin`] search: the shared block on the trail and the new
/// blocks following it, lowest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Last block shared between the old trail and the new fork.
    pub after: BlockRef,
    /// Blocks to apply after `after`, lowest height first.
    pub blocks: Vec<Block>,
}

/// Error returned by [`rejoin`].
#[derive(Debug, thiserror::Error)]
pub enum RejoinError {
    /// The node could not supply a parent or returned a mismatched parent.
    #[error(transparent)]
    Node(#[from] Error),
    /// The fork diverges deeper than the trail's remembered history.
    #[error(transparent)]
    TooDeep(#[from] TooDeep),
}

/// Runs [`Rejoin`] against `client` to find where `block` meets `trail`.
pub async fn rejoin(
    client: &mut Client,
    trail: &Trail,
    block: Block,
) -> Result<Found, RejoinError> {
    let mut search = Rejoin::from(block);

    loop {
        match search.step(trail) {
            Step::Fetch(parent) => search.add(client.block(&parent).await?)?,
            Step::Joined(after) => return Ok(search.found(after)),
            Step::Beyond(lowest) => return Err(trail.too_deep(lowest).into()),
        }
    }
}

/// Outcome of locating a saved cursor's blocks on a node via [`find_start`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartOnNode {
    /// The node has the highest saved block, or the trail is empty.
    Highest,
    /// The node has another block at the highest height, and has this older
    /// saved block from the cursor.
    Older(BlockRef),
    /// The node has no block yet at the height of this saved block.
    NotReached(BlockRef),
    /// The node has none of the saved blocks; at `highest.height` it holds
    /// `node`.
    Missing {
        /// Highest saved block requested.
        highest: BlockRef,
        /// Hash the node actually holds at `highest.height`.
        node: Hash,
    },
}

/// Asks `client` for the blocks on `trail`, highest first, until the node has
/// one or has not yet reached a height.
pub async fn find_start(client: &mut Client, trail: &Trail) -> Result<StartOnNode, Error> {
    let mut starts = trail.newest_first();

    let Some(highest) = starts.next() else {
        return Ok(StartOnNode::Highest);
    };

    let node = match client.block_hash(highest.height).await? {
        Some(hash) if hash == highest.hash => return Ok(StartOnNode::Highest),
        Some(hash) => hash,
        None => return Ok(StartOnNode::NotReached(highest)),
    };

    for older in starts {
        match client.block_hash(older.height).await? {
            Some(hash) if hash == older.hash => return Ok(StartOnNode::Older(older)),
            Some(_) => {}
            None => return Ok(StartOnNode::NotReached(older)),
        }
    }

    Ok(StartOnNode::Missing { highest, node })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(height: u64, parent: Hash, fork: u8) -> Header {
        Header {
            parent_hash: parent,
            number: height,
            state_root: [fork; 32],
            extrinsics_root: [0; 32],
            digest: vec![],
        }
    }

    fn chain(parent: Hash, from: u64, to: u64, fork: u8) -> Vec<Block> {
        let mut parent = parent;
        let mut blocks = vec![];

        for height in from..=to {
            let block = Block {
                header: header(height, parent, fork),
                extrinsics: vec![],
            };
            parent = block.hash();
            blocks.push(block);
        }

        blocks
    }

    fn refs(blocks: &[Block]) -> Vec<BlockRef> {
        blocks
            .iter()
            .map(|block| block.header.block_ref())
            .collect()
    }

    fn trail_of(blocks: &[Block], capacity: usize) -> Trail {
        let mut trail = Trail::new(capacity);

        for block in blocks {
            trail.push(block.header.block_ref());
        }

        trail
    }

    fn search(trail: &Trail, node: &[Block], first: Block) -> Result<Found, BlockRef> {
        let mut rejoin = Rejoin::from(first);

        for _ in 0..1000 {
            match rejoin.step(trail) {
                Step::Fetch(hash) => {
                    let parent = node.iter().find(|block| block.hash() == hash).unwrap();
                    rejoin.add(parent.clone()).unwrap();
                }
                Step::Joined(after) => return Ok(rejoin.found(after)),
                Step::Beyond(lowest) => return Err(lowest),
            }
        }

        panic!("the search did not end");
    }

    #[test]
    fn a_trail_keeps_its_newest_blocks_up_to_its_capacity() {
        let blocks = chain([0; 32], 0, 9, 1);
        let trail = trail_of(&blocks, 4);

        assert_eq!(trail.last(), Some(blocks[9].header.block_ref()));
        assert_eq!(
            trail.newest_first().collect::<Vec<_>>(),
            refs(&blocks[6..]).into_iter().rev().collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_trail_from_saved_blocks_sorts_them_and_keeps_the_highest() {
        let blocks = chain([0; 32], 0, 9, 1);
        let saved = [7, 2, 9, 5].map(|height| blocks[height].header.block_ref());

        let trail = Trail::from_blocks(saved, 3);

        assert_eq!(
            trail.newest_first().collect::<Vec<_>>(),
            [9, 7, 5].map(|height| blocks[height].header.block_ref())
        );
    }

    #[test]
    fn rewinding_drops_the_blocks_above() {
        let blocks = chain([0; 32], 0, 5, 1);
        let mut trail = trail_of(&blocks, 10);

        assert!(trail.rewind(&blocks[3].header.block_ref()));
        assert_eq!(trail.last(), Some(blocks[3].header.block_ref()));

        let other = chain([0; 32], 0, 0, 2);
        assert!(!trail.rewind(&other[0].header.block_ref()));
        assert_eq!(trail.last(), Some(blocks[3].header.block_ref()));
    }

    #[test]
    fn places_against_a_trail() {
        let blocks = chain([0; 32], 0, 5, 1);
        let trail = trail_of(&blocks[2..], 10);

        let next = chain(blocks[5].hash(), 6, 6, 1);
        let sibling = chain(blocks[4].hash(), 5, 5, 2);
        let deeper = chain(blocks[3].hash(), 4, 5, 2);
        let off = chain(blocks[1].hash(), 2, 2, 2);

        assert_eq!(trail.place(&blocks[4].header), Place::On);
        assert_eq!(
            trail.place(&next[0].header),
            Place::After(blocks[5].header.block_ref())
        );
        assert_eq!(
            trail.place(&sibling[0].header),
            Place::After(blocks[4].header.block_ref())
        );
        assert_eq!(trail.place(&deeper[1].header), Place::Unknown);
        assert_eq!(trail.place(&off[0].header), Place::Beyond);
    }

    #[test]
    fn the_genesis_block_off_the_trail_is_beyond_it() {
        let trail = trail_of(&chain([0; 32], 0, 3, 1), 10);
        let other_genesis = chain([0; 32], 0, 0, 2);

        assert_eq!(trail.place(&other_genesis[0].header), Place::Beyond);
    }

    #[test]
    fn a_low_head_is_placed_only_against_a_block_at_its_height() {
        let blocks = chain([0; 32], 0, 9, 1);
        let mut trail = Trail::from_blocks(refs(&[blocks[3].clone(), blocks[8].clone()]), 10);
        trail.push(blocks[9].header.block_ref());

        let sibling_of_9 = chain(blocks[8].hash(), 9, 9, 2);
        let next = chain(blocks[9].hash(), 10, 10, 1);

        assert!(!trail.cannot_place(&sibling_of_9[0].header), "same height");
        assert!(!trail.cannot_place(&next[0].header), "past the last block");
        assert!(
            trail.cannot_place(&blocks[6].header),
            "in a gap of the trail"
        );
        assert!(trail.cannot_place(&blocks[1].header), "below the trail");
    }

    #[test]
    fn the_next_block_joins_after_the_last_one() {
        let blocks = chain([0; 32], 0, 5, 1);
        let trail = trail_of(&blocks, 10);
        let next = chain(blocks[5].hash(), 6, 6, 1);

        assert_eq!(
            search(&trail, &next, next[0].clone()),
            Ok(Found {
                after: blocks[5].header.block_ref(),
                blocks: next.clone(),
            })
        );
    }

    #[test]
    fn a_fork_joins_after_the_last_block_both_forks_share() {
        let blocks = chain([0; 32], 0, 8, 1);
        let trail = trail_of(&blocks, 10);
        let fork = chain(blocks[5].hash(), 6, 10, 2);

        assert_eq!(
            search(&trail, &fork, fork[4].clone()),
            Ok(Found {
                after: blocks[5].header.block_ref(),
                blocks: fork.clone(),
            })
        );
    }

    #[test]
    fn a_block_on_the_trail_joins_with_nothing_to_add() {
        let blocks = chain([0; 32], 0, 5, 1);
        let trail = trail_of(&blocks, 10);

        assert_eq!(
            search(&trail, &blocks, blocks[3].clone()),
            Ok(Found {
                after: blocks[3].header.block_ref(),
                blocks: vec![],
            })
        );
    }

    #[test]
    fn a_fork_deeper_than_the_trail_is_beyond_it() {
        let blocks = chain([0; 32], 0, 9, 1);
        let trail = trail_of(&blocks, 4);
        let fork = chain(blocks[4].hash(), 5, 12, 2);

        assert_eq!(
            search(&trail, &fork, fork[7].clone()),
            Err(fork[2].header.block_ref())
        );
    }

    #[test]
    fn a_parent_that_is_not_the_one_asked_for_is_refused() {
        let blocks = chain([0; 32], 0, 5, 1);
        let trail = trail_of(&blocks[..2], 10);
        let mut rejoin = Rejoin::from(blocks[5].clone());

        assert!(matches!(rejoin.step(&trail), Step::Fetch(_)));
        assert!(
            rejoin.add(blocks[3].clone()).is_err(),
            "not one block lower"
        );

        let other = chain(blocks[3].hash(), 4, 4, 2);
        assert!(rejoin.add(other[0].clone()).is_err(), "another hash");

        assert!(rejoin.add(blocks[4].clone()).is_ok());
    }
}
