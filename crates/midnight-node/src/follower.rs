//! High-level Midnight chain follower with network verification, fork resets,
//! optional finalized-only mode, metadata caching, and reconnect with backoff.

use std::collections::VecDeque;
use std::fmt;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use futures_util::{Stream, StreamExt};
use midnight_decoding::block::{
    Block, BlockRef, DecodeError, DecodedBlock, Event, Hash, Header, Metadata,
};
use tracing::{debug, info, warn};

use crate::metadata_cache::{MetadataCache, ParsedMetadata};
use crate::{
    Client, Error, Found, Network, Place, RejoinError, StartOnNode, Timeouts, TooDeep, Trail,
    WebSocketLimits, WrongNetwork, find_start, rejoin,
};

/// Default number of recent blocks remembered for fork detection.
pub const DEFAULT_REMEMBERED_BLOCKS: usize = 100;

/// Default number of runtime versions whose metadata a [`Follower`] caches.
pub const DEFAULT_MAX_CACHED_METADATA: usize = 16;

/// Maximum height gap walked backwards via parent hashes before switching to
/// forward height-by-height catch-up.
const MAX_GAP: u64 = 50;

/// Where a [`Follower`] begins yielding blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// Start at the node's current head (or current finalized head in
    /// [`FollowMode::Finalized`]).
    Tip,
    /// Start from the genesis block (height 0).
    Origin,
    /// Start at the given block height (inclusive).
    Height(u64),
    /// Start immediately after the given block.
    After(BlockRef),
    /// Resume from a saved cursor of recent block references (in any order).
    /// Starts immediately after the highest saved block the node still has,
    /// emitting [`FollowEvent::Reset`] to an older saved block if the node
    /// switched forks while stopped (only in [`FollowMode::Best`]).
    Cursor(Vec<BlockRef>),
}

/// Which chain heads a [`Follower`] tracks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FollowMode {
    /// Follow the node's best chain (`chain_subscribeNewHeads`), yielding
    /// [`FollowEvent::Reset`] whenever the node switches fork.
    #[default]
    Best,
    /// Follow finalized blocks only (`chain_subscribeFinalizedHeads`).
    /// Never yields [`FollowEvent::Reset`].
    Finalized,
}

/// Exponential backoff settings for reconnecting after transient errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Delay before the first retry.
    pub initial_delay: Duration,
    /// Upper bound on the backoff delay.
    pub max_delay: Duration,
    /// Maximum number of consecutive retries before returning an error, or
    /// `None` to retry indefinitely.
    pub max_retries: Option<usize>,
    /// Whether to randomize each backoff delay, so that many followers cut off
    /// by the same node restart do not all reconnect at the same instant.
    ///
    /// With jitter, a delay falls at random between half and all of the
    /// exponential backoff delay (still never above `max_delay`).
    pub jitter: bool,
}

impl Default for RetryPolicy {
    /// 500 ms doubling up to 30 s, retrying indefinitely, with jitter.
    fn default() -> Self {
        Self {
            initial_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(30),
            max_retries: None,
            jitter: true,
        }
    }
}

impl RetryPolicy {
    /// Returns how long to wait before retry number `attempt` (counting from
    /// `0`).
    ///
    /// The delay is `initial_delay * 2^attempt` (doubling at most 30 times),
    /// capped at `max_delay`. With [`RetryPolicy::jitter`], it is then drawn at
    /// random from the upper half of that delay. It never exceeds `max_delay`
    /// and never overflows, whatever the inputs.
    pub fn delay_for(&self, attempt: usize) -> Duration {
        let shift = u32::try_from(attempt).unwrap_or(u32::MAX).min(30);
        let factor = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
        let delay = self
            .initial_delay
            .saturating_mul(factor)
            .min(self.max_delay);

        if self.jitter {
            jittered(delay, random_u64())
        } else {
            delay
        }
    }
}

/// Nanoseconds per second, to rebuild a [`Duration`] from a nanosecond count.
const NANOS_PER_SEC: u128 = 1_000_000_000;

/// Picks a delay between half of `delay` and `delay` (both inclusive) from the
/// random value `random` ("equal jitter"). Past 2^64 nanoseconds (about 584
/// years) of spread, only the lower part of the range is reachable.
fn jittered(delay: Duration, random: u64) -> Duration {
    let total = delay.as_nanos();
    let floor = total / 2;
    // `total - floor` cannot underflow, and `+ 1` cannot overflow: a
    // `Duration` holds fewer than 2^95 nanoseconds.
    let span = total.saturating_sub(floor).saturating_add(1);
    let nanos = floor.saturating_add(u128::from(random).checked_rem(span).unwrap_or(0));

    // `nanos <= total`, so this always fits back into a `Duration`.
    let secs = u64::try_from(nanos / NANOS_PER_SEC).unwrap_or(u64::MAX);
    let subsec = u32::try_from(nanos % NANOS_PER_SEC).unwrap_or(0);
    Duration::new(secs, subsec).min(delay)
}

/// Returns a random number from the standard library's randomly keyed hasher,
/// so jitter needs no extra dependency. Each [`RandomState`] gets fresh keys,
/// and the clock is mixed in as well.
fn random_u64() -> u64 {
    let clock = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());

    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u128(clock);
    hasher.finish()
}

/// Configuration for [`Follower`].
///
/// Its `Debug` output shows the names of [`FollowerConfig::headers`] but not
/// their values, which often hold credentials.
#[derive(Clone)]
pub struct FollowerConfig {
    /// Node WebSocket URL (`ws://...` or `wss://...`).
    pub url: String,
    /// Expected Midnight network, checked against the node's genesis block on
    /// every connection.
    pub network: Network,
    /// Starting position on the chain.
    pub start: Start,
    /// Whether to follow best heads (with fork resets) or finalized heads only.
    pub mode: FollowMode,
    /// Number of recent blocks remembered for fork resolution.
    pub remembered_blocks: usize,
    /// Backoff policy for dropped connections and transient RPC errors.
    pub retry: RetryPolicy,
    /// Per-connection RPC timeouts.
    pub timeouts: Timeouts,
    /// Maximum number of runtime versions whose metadata is cached. When full,
    /// the least recently used version is evicted and fetched again if seen
    /// later. `0` disables caching.
    pub max_cached_metadata: usize,
    /// WebSocket message and frame size limits for each connection.
    pub websocket_limits: WebSocketLimits,
    /// Extra HTTP headers sent in the WebSocket handshake of every connection
    /// (including reconnects), as `(name, value)` pairs, for example
    /// `("Authorization", "Bearer ...")` for a hosted RPC endpoint. A name or
    /// value that is not valid in HTTP (such as one holding a line break)
    /// fails the connection with [`Error::Connection`].
    pub headers: Vec<(String, String)>,
}

impl fmt::Debug for FollowerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();

        f.debug_struct("FollowerConfig")
            .field("url", &self.url)
            .field("network", &self.network)
            .field("start", &self.start)
            .field("mode", &self.mode)
            .field("remembered_blocks", &self.remembered_blocks)
            .field("retry", &self.retry)
            .field("timeouts", &self.timeouts)
            .field("max_cached_metadata", &self.max_cached_metadata)
            .field("websocket_limits", &self.websocket_limits)
            .field("headers", &header_names)
            .finish()
    }
}

impl FollowerConfig {
    /// Creates a configuration with sensible defaults: [`Start::Tip`],
    /// [`FollowMode::Best`], [`DEFAULT_REMEMBERED_BLOCKS`],
    /// [`DEFAULT_MAX_CACHED_METADATA`], default [`WebSocketLimits`], no extra
    /// headers, and default retry/timeout policies.
    pub fn new(url: impl Into<String>, network: Network) -> Self {
        Self {
            url: url.into(),
            network,
            start: Start::Tip,
            mode: FollowMode::Best,
            remembered_blocks: DEFAULT_REMEMBERED_BLOCKS,
            retry: RetryPolicy::default(),
            timeouts: Timeouts::default(),
            max_cached_metadata: DEFAULT_MAX_CACHED_METADATA,
            websocket_limits: WebSocketLimits::default(),
            headers: Vec::new(),
        }
    }
}

/// A block yielded by [`Follower::next`], paired with its runtime version,
/// SCALE runtime metadata, and SCALE `System.Events` bytes.
///
/// [`FollowedBlock::decode_block`] and [`FollowedBlock::decode_events`] read
/// the block with its runtime's parsed [`Metadata`], which the [`Follower`]
/// parses at most once per cached runtime version and shares across blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowedBlock {
    /// The verified raw block (header + SCALE extrinsics).
    pub block: Block,
    /// Height and BLAKE2b-256 hash of `block`.
    pub block_ref: BlockRef,
    /// Runtime spec version that built this block.
    pub runtime_version: u32,
    /// Raw SCALE runtime metadata describing `runtime_version` (shared across
    /// blocks of the same runtime version).
    pub metadata: Arc<Vec<u8>>,
    /// Raw SCALE `System.Events` bytes from the state after this block.
    pub events: Vec<u8>,
    /// `metadata` parsed, shared with the follower's cache entry for
    /// `runtime_version` and every other block served from it.
    parsed: ParsedMetadata,
}

impl FollowedBlock {
    /// Decodes this block's header, timestamp, extrinsics, and Midnight
    /// transactions using the given parsed [`Metadata`].
    pub fn decode(&self, metadata: &Metadata) -> Result<DecodedBlock, DecodeError> {
        metadata.decode_block(&self.block.encode())
    }

    /// Returns the parsed runtime [`Metadata`] of this block.
    ///
    /// The metadata is parsed on the first call for a runtime version and the
    /// result shared by every block of that version the follower serves from
    /// its metadata cache, so later calls (on this or those blocks) return the
    /// same [`Arc`] without parsing again.
    ///
    /// Metadata the node sent that does not parse (or is not version 14, 15
    /// or 16) returns [`DecodeError::Malformed`]; the failure is not remembered,
    /// the raw bytes stay available in [`FollowedBlock::metadata`], and the
    /// follower fetches that version's metadata again for the next block.
    ///
    /// If [`FollowedBlock::metadata`] was replaced, the new bytes are parsed
    /// for this call alone, without affecting other blocks.
    pub fn parsed_metadata(&self) -> Result<Arc<Metadata>, DecodeError> {
        self.parsed.get_or_decode(&self.metadata)
    }

    /// Decodes this block's header, timestamp, extrinsics, and Midnight
    /// transactions with its runtime's [`FollowedBlock::parsed_metadata`].
    pub fn decode_block(&self) -> Result<DecodedBlock, DecodeError> {
        self.parsed_metadata()?.decode_block(&self.block.encode())
    }

    /// Decodes this block's runtime events ([`FollowedBlock::events`]) with
    /// its runtime's [`FollowedBlock::parsed_metadata`].
    pub fn decode_events(&self) -> Result<Vec<Event>, DecodeError> {
        self.parsed_metadata()?.events(&self.events)
    }
}

/// Event yielded by [`Follower::next`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FollowEvent {
    /// The next block on the followed chain, with its metadata and events.
    Block(FollowedBlock),
    /// The node switched to another fork whose last block shared with the
    /// previously yielded chain is this block. Subsequent [`FollowEvent::Block`]
    /// events will follow this block. Never emitted in
    /// [`FollowMode::Finalized`].
    Reset(BlockRef),
}

/// Fatal error returned by [`Follower::next`].
#[derive(Debug, thiserror::Error)]
pub enum FollowError {
    /// The node is on a different Midnight network than configured.
    #[error(transparent)]
    WrongNetwork(#[from] WrongNetwork),

    /// A fork diverged further back than `remembered_blocks`.
    #[error(transparent)]
    TooDeep(#[from] TooDeep),

    /// None of the configured start/cursor blocks exist on the node's chain.
    #[error(
        "start block {highest} is not on the node's chain (node holds {} at height {})",
        hex::encode(node),
        highest.height
    )]
    StartNotFound {
        /// Highest requested start block.
        highest: BlockRef,
        /// Hash the node actually holds at `highest.height`.
        node: Hash,
    },

    /// In [`FollowMode::Finalized`], the node reported a finalized chain that
    /// contradicts an already yielded finalized block.
    #[error("finality violation: {0}")]
    FinalityViolation(String),

    /// Transient connection or RPC failures exceeded [`RetryPolicy::max_retries`].
    #[error(transparent)]
    RetriesExhausted(#[from] Error),
}

/// Internal step result distinguishing retryable errors from fatal ones.
enum StepError {
    Retry(Error),
    Fatal(FollowError),
}

impl From<Error> for StepError {
    fn from(error: Error) -> Self {
        Self::Retry(error)
    }
}

impl From<RejoinError> for StepError {
    fn from(error: RejoinError) -> Self {
        match error {
            RejoinError::Node(err) => Self::Retry(err),
            RejoinError::TooDeep(err) => Self::Fatal(FollowError::TooDeep(err)),
        }
    }
}

/// Stateful Midnight chain follower.
///
/// Call [`Follower::next`] in a loop to receive blocks (with their runtime
/// metadata and runtime events) and fork resets in order. Dropped connections
/// are retried automatically with exponential backoff, resuming from the last
/// yielded block without skipping or repeating any block.
pub struct Follower {
    config: FollowerConfig,
    client: Option<Client>,
    trail: Trail,
    /// Whether any block or reset has been committed to the caller yet.
    yielded_any: bool,
    /// Cached SCALE runtime metadata bytes by `runtime_version`, bounded by
    /// [`FollowerConfig::max_cached_metadata`].
    metadata_cache: MetadataCache,
    /// Events already assembled for the current step, waiting to be yielded
    /// one by one from [`Follower::next`].
    pending: VecDeque<FollowEvent>,
    /// Head that was too far ahead to reach in one catch-up step.
    unreached: Option<Header>,
    /// Fallback cursor block to reset to once connected (when the node no
    /// longer has the cursor's highest block).
    fallback: Option<BlockRef>,
}

impl Follower {
    /// Creates a new follower from `config`. Does not connect until the first
    /// call to [`Follower::next`].
    pub fn new(config: FollowerConfig) -> Self {
        let initial_blocks: Vec<BlockRef> = match &config.start {
            Start::After(block) => vec![*block],
            Start::Cursor(blocks) => blocks.clone(),
            Start::Tip | Start::Origin | Start::Height(_) => vec![],
        };
        let trail = Trail::from_blocks(initial_blocks, config.remembered_blocks);
        let metadata_cache = MetadataCache::new(config.max_cached_metadata);

        Self {
            config,
            client: None,
            trail,
            yielded_any: false,
            metadata_cache,
            pending: VecDeque::new(),
            unreached: None,
            fallback: None,
        }
    }

    /// Returns the most recent blocks yielded by this follower, highest first,
    /// suitable for persisting as a [`Start::Cursor`].
    pub fn cursor(&self) -> Vec<BlockRef> {
        self.trail.newest_first().collect()
    }

    /// Turns this follower into a [`Stream`] of the events
    /// [`Follower::next`] would return, in the same order.
    ///
    /// The stream yields a fatal [`FollowError`] once and then ends, without
    /// reconnecting.
    pub fn into_stream(
        self,
    ) -> impl Stream<Item = Result<FollowEvent, FollowError>> + Send + Unpin + 'static {
        let events = futures_util::stream::unfold(Some(self), |follower| async move {
            let mut follower = follower?;
            match follower.next().await {
                Ok(event) => Some((Ok(event), Some(follower))),
                Err(error) => Some((Err(error), None)),
            }
        });

        // Fused so that polling again after the end keeps returning `None`.
        Box::pin(events).fuse()
    }

    /// Yields the next [`FollowEvent`] (a block or a fork reset).
    pub async fn next(&mut self) -> Result<FollowEvent, FollowError> {
        let mut attempts = 0usize;

        loop {
            if let Some(event) = self.pending.pop_front() {
                return Ok(event);
            }

            match self.step().await {
                Ok(()) => {
                    attempts = 0;
                }
                Err(StepError::Fatal(error)) => {
                    self.client = None;
                    return Err(error);
                }
                Err(StepError::Retry(error)) => {
                    self.client = None;
                    self.unreached = None;

                    if self
                        .config
                        .retry
                        .max_retries
                        .is_some_and(|max| attempts >= max)
                    {
                        return Err(FollowError::RetriesExhausted(error));
                    }

                    let delay = self.config.retry.delay_for(attempts);
                    attempts = attempts.saturating_add(1);
                    warn!(
                        %error,
                        attempt = attempts,
                        delay_ms = delay.as_millis() as u64,
                        "Midnight node connection error; retrying with backoff"
                    );
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }

    async fn step(&mut self) -> Result<(), StepError> {
        if self.client.is_none() {
            self.connect_and_prepare().await?;
        }

        if let Some(start) = self.fallback.take() {
            self.enqueue_reset(start)?;
            return Ok(());
        }

        let head = self.next_target_head().await?;
        self.process_head(head).await
    }

    async fn connect_and_prepare(&mut self) -> Result<(), StepError> {
        let mut client = Client::connect_with_headers(
            &self.config.url,
            self.config.timeouts,
            self.config.websocket_limits,
            &self.config.headers,
        )
        .await?;

        // Check network genesis hash on every connection.
        let genesis = client.block_hash(0).await?.ok_or_else(|| {
            Error::Connection("the Midnight node has no genesis block yet".into())
        })?;

        self.config
            .network
            .check(&genesis)
            .map_err(|wrong| StepError::Fatal(FollowError::WrongNetwork(wrong)))?;

        // Validate start/cursor blocks before anything has been yielded.
        let mut fallback = None;
        if !self.yielded_any && self.trail.last().is_some() {
            match find_start(&mut client, &self.trail).await? {
                StartOnNode::Highest => {}
                StartOnNode::Older(older) => {
                    if self.config.mode == FollowMode::Finalized {
                        let highest = self.trail.last().unwrap_or(older);
                        let node = client.block_hash(highest.height).await?.unwrap_or([0; 32]);
                        return Err(StepError::Fatal(FollowError::StartNotFound {
                            highest,
                            node,
                        }));
                    }
                    fallback = Some(older);
                }
                StartOnNode::NotReached(block) => {
                    return Err(StepError::Retry(Error::Shape(format!(
                        "the node has not yet reached start height {}",
                        block.height
                    ))));
                }
                StartOnNode::Missing { highest, node } => {
                    return Err(StepError::Fatal(FollowError::StartNotFound {
                        highest,
                        node,
                    }));
                }
            }
        }

        match self.config.mode {
            FollowMode::Best => client.subscribe_new_heads().await?,
            FollowMode::Finalized => client.subscribe_finalized_heads().await?,
        }

        info!(
            url = %self.config.url,
            mode = ?self.config.mode,
            "connected to Midnight node"
        );

        self.client = Some(client);
        self.fallback = fallback;
        Ok(())
    }

    async fn next_target_head(&mut self) -> Result<Header, StepError> {
        let client = self
            .client
            .as_mut()
            .ok_or_else(|| StepError::Retry(Error::Connection("not connected".into())))?;

        if let Some(head) = client.newest_head()? {
            self.unreached = None;
            return Ok(head);
        }

        if let Some(head) = self.unreached.take() {
            return Ok(head);
        }

        Ok(client.next_head().await?)
    }

    async fn process_head(&mut self, head: Header) -> Result<(), StepError> {
        // First block when starting from Tip, Origin, or Height.
        if self.trail.last().is_none() {
            let first = match self.config.start {
                Start::Origin => Some(self.fetch_block_at(0).await?),
                Start::Height(height) => {
                    if head.number < height {
                        // Wait until the node reaches the requested height.
                        return Ok(());
                    }
                    Some(self.fetch_block_at(height).await?)
                }
                Start::Tip => self.fetch_head_block(&head).await?,
                Start::After(_) | Start::Cursor(_) => None,
            };

            if let Some(block) = first {
                self.enqueue_block(block).await?;
                if head.number > self.trail.last().map_or(0, |b| b.height) {
                    self.unreached = Some(head);
                }
                return Ok(());
            }
        }

        let Some(last) = self.trail.last() else {
            return Ok(());
        };

        if self.config.mode == FollowMode::Finalized {
            return self.process_finalized_head(head, last).await;
        }

        match self.trail.place(&head) {
            Place::On => {
                debug!(
                    height = head.number,
                    "node announced a block already yielded"
                );
                return Ok(());
            }
            _ if self.trail.cannot_place(&head) => {
                warn!(
                    head = head.number,
                    hash = hex::encode(head.hash()),
                    last = last.height,
                    "node head is not past the last block and cannot be placed on the trail; \
                     skipping"
                );
                return Ok(());
            }
            _ => {}
        }

        if head.number.saturating_sub(last.height) > MAX_GAP {
            if !self.catch_up(head.number).await? {
                self.unreached = Some(head);
            }
            return Ok(());
        }

        let Some(block) = self.fetch_head_block(&head).await? else {
            return Ok(());
        };

        let Found { after, blocks } = self.rejoin_block(block).await?;
        self.enqueue_follow(after, blocks).await
    }

    async fn process_finalized_head(
        &mut self,
        head: Header,
        last: BlockRef,
    ) -> Result<(), StepError> {
        if head.number <= last.height {
            // A finalized block at a height still on the trail must be the one
            // already yielded there. Heights dropped from the trail cannot be
            // checked without asking the node again, so they are ignored.
            return match self.trail.block_at(head.number) {
                Some(yielded) if yielded.hash != head.hash() => {
                    Err(StepError::Fatal(FollowError::FinalityViolation(format!(
                        "finalized head {} conflicts with previously yielded finalized block \
                         {yielded}",
                        head.block_ref()
                    ))))
                }
                Some(_) => Ok(()),
                None => {
                    debug!(
                        height = head.number,
                        "finalized head is below the remembered blocks; ignoring"
                    );
                    Ok(())
                }
            };
        }

        if head.number.saturating_sub(last.height) > MAX_GAP {
            self.catch_up_finalized(head.number).await?;
            if self.trail.last().is_some_and(|b| b.height < head.number) {
                self.unreached = Some(head);
            }
            return Ok(());
        }

        let Some(block) = self.fetch_head_block(&head).await? else {
            return Ok(());
        };

        let Found { after, blocks } = self.rejoin_block(block).await?;
        if after != last {
            return Err(StepError::Fatal(FollowError::FinalityViolation(format!(
                "finalized head {} rejoined at {after} instead of last finalized block {last}",
                head.block_ref()
            ))));
        }

        for block in blocks {
            self.enqueue_block(block).await?;
        }
        Ok(())
    }

    async fn catch_up(&mut self, target_height: u64) -> Result<bool, StepError> {
        let mut rolled_back = false;

        for _ in 0..MAX_GAP {
            let Some(last) = self.trail.last() else {
                break;
            };
            if last.height >= target_height {
                break;
            }

            let next_height = last
                .height
                .checked_add(1)
                .ok_or_else(|| StepError::Retry(Error::Shape("block height overflow".into())))?;
            let block = self.fetch_block_at(next_height).await?;

            if block.header.follows(&last) {
                self.enqueue_block(block).await?;
                continue;
            }

            let Found { after, blocks } = self.rejoin_block(block).await?;
            self.enqueue_follow(after, blocks).await?;
            rolled_back = true;
            break;
        }

        Ok(rolled_back)
    }

    async fn catch_up_finalized(&mut self, target_height: u64) -> Result<(), StepError> {
        for _ in 0..MAX_GAP {
            let Some(last) = self.trail.last() else {
                break;
            };
            if last.height >= target_height {
                break;
            }

            let next_height = last
                .height
                .checked_add(1)
                .ok_or_else(|| StepError::Retry(Error::Shape("block height overflow".into())))?;
            let block = self.fetch_block_at(next_height).await?;

            if !block.header.follows(&last) {
                return Err(StepError::Fatal(FollowError::FinalityViolation(format!(
                    "finalized block {} does not follow previously yielded {last}",
                    block.header.block_ref()
                ))));
            }

            self.enqueue_block(block).await?;
        }

        Ok(())
    }

    async fn fetch_block_at(&mut self, height: u64) -> Result<Block, StepError> {
        let client = self
            .client
            .as_mut()
            .ok_or_else(|| StepError::Retry(Error::Connection("not connected".into())))?;
        Ok(client.block_at(height).await?)
    }

    async fn fetch_head_block(&mut self, head: &Header) -> Result<Option<Block>, StepError> {
        let client = self
            .client
            .as_mut()
            .ok_or_else(|| StepError::Retry(Error::Connection("not connected".into())))?;
        let block = client.block_if_kept(&head.hash()).await?;
        if block.is_none() {
            warn!(
                height = head.number,
                hash = hex::encode(head.hash()),
                "node no longer keeps announced head block; skipping"
            );
        }
        Ok(block)
    }

    async fn rejoin_block(&mut self, block: Block) -> Result<Found, StepError> {
        let client = self
            .client
            .as_mut()
            .ok_or_else(|| StepError::Retry(Error::Connection("not connected".into())))?;
        Ok(rejoin(client, &self.trail, block).await?)
    }

    async fn enqueue_follow(
        &mut self,
        after: BlockRef,
        blocks: Vec<Block>,
    ) -> Result<(), StepError> {
        if self.trail.last() != Some(after) {
            self.enqueue_reset(after)?;
        }

        for block in blocks {
            self.enqueue_block(block).await?;
        }

        Ok(())
    }

    fn enqueue_reset(&mut self, block: BlockRef) -> Result<(), StepError> {
        if !self.trail.rewind(&block) {
            return Err(StepError::Fatal(FollowError::TooDeep(
                self.trail.too_deep(block),
            )));
        }

        info!(
            height = block.height,
            hash = hex::encode(block.hash),
            "Midnight node changed fork; yielding reset"
        );
        self.yielded_any = true;
        self.pending.push_back(FollowEvent::Reset(block));
        Ok(())
    }

    async fn enqueue_block(&mut self, block: Block) -> Result<(), StepError> {
        if let Some(last) = self.trail.last()
            && let Err(reason) = block.header.check_follows(&last)
        {
            return Err(StepError::Retry(Error::Shape(format!(
                "the next block does not follow the last one yielded: {reason}"
            ))));
        }

        let block_ref = block.header.block_ref();

        let (runtime_version, events, metadata) = {
            let client = self
                .client
                .as_mut()
                .ok_or_else(|| StepError::Retry(Error::Connection("not connected".into())))?;

            let runtime_version = client.block_runtime_version(&block.header).await?;
            let events = client.events(&block_ref.hash).await?;

            let metadata = if let Some(cached) = self.metadata_cache.get(runtime_version) {
                cached
            } else {
                let fetched = ParsedMetadata::new(
                    client
                        .block_metadata(&block.header, runtime_version)
                        .await?,
                );
                self.metadata_cache.insert(runtime_version, fetched.clone());
                fetched
            };

            (runtime_version, events, metadata)
        };

        self.trail.push(block_ref);
        self.yielded_any = true;
        self.pending.push_back(FollowEvent::Block(FollowedBlock {
            block,
            block_ref,
            runtime_version,
            metadata: metadata.bytes(),
            events,
            parsed: metadata,
        }));

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_spans_from_half_to_all_of_the_delay() {
        let delay = Duration::from_millis(1_000);

        assert_eq!(jittered(delay, 0), Duration::from_millis(500));
        assert_eq!(jittered(delay, 500_000_000), Duration::from_millis(1_000));
        assert_eq!(jittered(delay, 500_000_001), Duration::from_millis(500));
        assert_eq!(jittered(delay, 250_000_000), Duration::from_millis(750));
    }

    #[test]
    fn jitter_stays_within_the_delay_at_the_extremes() {
        for delay in [
            Duration::ZERO,
            Duration::from_nanos(1),
            Duration::from_nanos(3),
            Duration::MAX,
        ] {
            for random in [0, 1, u64::MAX / 2, u64::MAX] {
                let got = jittered(delay, random);
                assert!(got <= delay, "{got:?} > {delay:?} for {random}");
                assert!(got >= delay / 2, "{got:?} < half of {delay:?} for {random}");
            }
        }
    }

    #[test]
    fn debug_of_a_config_names_headers_but_hides_their_values() {
        let mut config = FollowerConfig::new("ws://localhost:9944", Network::Preprod);
        config.headers = vec![("Authorization".into(), "Bearer very-secret".into())];

        let shown = format!("{config:?}");

        assert!(shown.contains("Authorization"), "{shown}");
        assert!(!shown.contains("very-secret"), "{shown}");
    }
}
