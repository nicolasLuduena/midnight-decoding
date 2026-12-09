//! Midnight block, runtime metadata, runtime event, and transaction outcome
//! decoding.
//!
//! This module is enabled by the opt-in `block` Cargo feature so that tools
//! that only decode transactions do not pull in SCALE or runtime-metadata
//! dependencies.
//!
//! - [`Block`] and [`Header`] decode and encode raw SCALE blocks and parse the
//!   JSON shapes returned by a Substrate node's RPC API.
//! - [`Metadata`] decodes Substrate V14/V15/V16 runtime metadata and reads
//!   extrinsics and `System.Events` safely with pre-allocation and depth
//!   guards in [`bounds`].
//! - [`read_block`] (or [`Metadata::decode_block`]) decodes a block end to
//!   end, checks that the block's runtime version matches the metadata,
//!   extracts the block timestamp, and picks out Midnight user transactions
//!   and system transactions as bytes ready for [`crate::read_transaction`]
//!   and [`crate::read_system_transaction`].
//! - [`outcome::settle`] reads an extrinsic's runtime events against a
//!   decoded (or unreadable) transaction to report how the chain applied it,
//!   and [`outcome::settle_system`] reports whether a system transaction's
//!   extrinsic went through.

pub mod bounds;
mod events;
mod metadata;
pub mod outcome;
mod raw;

pub use events::{Event, Phase};
pub use metadata::{Call, Extrinsic, Metadata};
pub use raw::{Block, BlockRef, Hash, Header, hex_hash, json_hash, parse_hash};

/// Default maximum size of a SCALE-encoded block, in bytes: 16 MiB.
///
/// Midnight preprod blocks are a few kilobytes to a few hundred kilobytes, and
/// a Substrate block is bounded by the runtime's block length limit (5 MiB in
/// the default Substrate configuration). Used by [`Block::decode`],
/// [`read_block`], and [`Metadata::decode_block`].
pub const DEFAULT_MAX_BLOCK_SIZE: usize = 16 << 20;

/// Default maximum size of SCALE-encoded runtime metadata, in bytes: 16 MiB.
///
/// The Midnight preprod runtime's metadata is about 118 KiB; large Substrate
/// runtimes publish well under 2 MiB. Used by [`Metadata::decode`].
pub const DEFAULT_MAX_METADATA_SIZE: usize = 16 << 20;

/// Default maximum size of a block's SCALE-encoded `System.Events`, in bytes:
/// 16 MiB.
///
/// Midnight preprod blocks record a few kilobytes of events. Used by
/// [`Metadata::events`].
pub const DEFAULT_MAX_EVENTS_SIZE: usize = 16 << 20;

/// Byte-size limits checked before decoding untrusted block, runtime
/// metadata, and runtime event bytes.
///
/// Each limit is checked against the input's length before anything is
/// decoded or allocated; an input over its limit fails with
/// [`DecodeError::TooLarge`]. Start from [`BlockLimits::default`] and lower
/// the fields that matter to you.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlockLimits {
    /// Maximum SCALE-encoded block size, in bytes. Defaults to
    /// [`DEFAULT_MAX_BLOCK_SIZE`].
    pub max_block_size: usize,
    /// Maximum SCALE-encoded runtime metadata size, in bytes. Defaults to
    /// [`DEFAULT_MAX_METADATA_SIZE`].
    pub max_metadata_size: usize,
    /// Maximum SCALE-encoded `System.Events` size, in bytes. Defaults to
    /// [`DEFAULT_MAX_EVENTS_SIZE`].
    pub max_events_size: usize,
}

impl Default for BlockLimits {
    fn default() -> Self {
        Self {
            max_block_size: DEFAULT_MAX_BLOCK_SIZE,
            max_metadata_size: DEFAULT_MAX_METADATA_SIZE,
            max_events_size: DEFAULT_MAX_EVENTS_SIZE,
        }
    }
}

/// Fails with [`DecodeError::TooLarge`] when `bytes` is longer than `limit`.
fn check_size(bytes: &[u8], limit: usize) -> Result<(), DecodeError> {
    if bytes.len() > limit {
        return Err(DecodeError::TooLarge {
            size: bytes.len(),
            limit,
        });
    }

    Ok(())
}

/// The node's pallet for Midnight user transactions and transaction events.
pub const MIDNIGHT_PALLET: &str = "Midnight";

/// The node's pallet for Midnight system transactions.
pub const MIDNIGHT_SYSTEM_PALLET: &str = "MidnightSystem";

/// Substrate's `System` pallet, whose events record extrinsic success/failure.
pub const SYSTEM_PALLET: &str = "System";

/// Substrate's `Timestamp` pallet, whose `set` inherent sets the block time.
pub const TIMESTAMP_PALLET: &str = "Timestamp";

/// Call name on [`MIDNIGHT_PALLET`] carrying a serialized Midnight user
/// transaction.
pub const TRANSACTION_CALL: &str = "send_mn_transaction";

/// Argument name on [`TRANSACTION_CALL`] holding the serialized Midnight
/// transaction bytes.
pub const TRANSACTION_ARGUMENT: &str = "midnight_tx";

/// Call name on [`MIDNIGHT_SYSTEM_PALLET`] carrying a serialized Midnight
/// system transaction.
pub const SYSTEM_TRANSACTION_CALL: &str = "send_mn_system_transaction";

/// Argument name on [`SYSTEM_TRANSACTION_CALL`] holding the serialized
/// Midnight system transaction bytes.
pub const SYSTEM_TRANSACTION_ARGUMENT: &str = "midnight_system_tx";

/// Call name on [`TIMESTAMP_PALLET`] setting the block timestamp.
pub const TIMESTAMP_CALL: &str = "set";

/// Argument name on [`TIMESTAMP_CALL`] holding the timestamp in milliseconds
/// since the Unix epoch.
pub const TIMESTAMP_ARGUMENT: &str = "now";

/// Error returned when decoding a Midnight block, runtime metadata, extrinsic,
/// or runtime events.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// The block header names a runtime spec version different from the
    /// metadata's `System.Version.spec_version`.
    #[error(
        "block was built by runtime version {block}, but the given metadata describes runtime \
         version {metadata}"
    )]
    RuntimeVersionMismatch {
        /// Spec version recorded in the block header's `MNSV` digest log.
        block: u32,
        /// Spec version recorded in the metadata's `System.Version` constant.
        metadata: u32,
    },

    /// The input is longer than the configured byte-size limit. It was
    /// rejected before anything was decoded.
    #[error("the input takes {size} bytes, more than the {limit}-byte limit")]
    TooLarge {
        /// Actual length of the input slice, in bytes.
        size: usize,
        /// Configured maximum length, in bytes.
        limit: usize,
    },

    /// The bytes are malformed, truncated, exceed safety bounds, or do not
    /// match the supplied runtime metadata.
    #[error("{0}")]
    Malformed(String),
}

/// Decoded header of a Midnight block.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DecodedHeader {
    /// Block height (0 for genesis).
    pub height: u64,
    /// BLAKE2b-256 hash of the SCALE-encoded header.
    pub hash: Hash,
    /// Hash of the parent block.
    pub parent_hash: Hash,
    /// State trie root hash after executing this block.
    pub state_root: Hash,
    /// Extrinsics trie root hash for this block.
    pub extrinsics_root: Hash,
    /// Runtime spec version recorded in the header's `MNSV` digest log, if
    /// present.
    pub runtime_version: Option<u32>,
    /// Block timestamp in milliseconds since the Unix epoch, read from the
    /// first unsigned `Timestamp.set` extrinsic (the inherent the block author
    /// sets), if present. A signed `Timestamp.set` is never read.
    pub timestamp: Option<u64>,
}

/// Extracted Midnight payload carried by a decoded extrinsic, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ExtrinsicPayload {
    /// Serialized Midnight user transaction bytes from
    /// `Midnight.send_mn_transaction`, ready for [`crate::inspect`] or
    /// [`crate::read_transaction`].
    Transaction(Vec<u8>),
    /// Serialized Midnight system transaction bytes from
    /// `MidnightSystem.send_mn_system_transaction`, ready for
    /// [`crate::inspect`] or [`crate::read_system_transaction`].
    SystemTransaction(Vec<u8>),
    /// Any other Substrate extrinsic (e.g. `Timestamp.set`, inherents, or
    /// governance calls).
    Other,
}

/// One decoded extrinsic inside a [`DecodedBlock`].
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DecodedExtrinsic {
    /// 0-based position of this extrinsic in the block.
    pub index: u32,
    /// Whether the extrinsic carries a Substrate signature.
    pub signed: bool,
    /// Decoded pallet, call name, and JSON-rendered arguments.
    pub call: Call,
    /// Midnight transaction or system transaction bytes if this extrinsic
    /// carries one, or [`ExtrinsicPayload::Other`].
    pub payload: ExtrinsicPayload,
    /// Raw SCALE-encoded extrinsic bytes (including the compact length
    /// prefix).
    pub bytes: Vec<u8>,
}

/// A decoded Midnight block: its header (including timestamp) and all of its
/// decoded extrinsics.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DecodedBlock {
    /// Decoded block header.
    pub header: DecodedHeader,
    /// All extrinsics in block order.
    pub extrinsics: Vec<DecodedExtrinsic>,
}

impl DecodedBlock {
    /// Iterates over every Midnight user transaction in the block in order,
    /// yielding `(extrinsic_index, transaction_bytes)`.
    pub fn transactions(&self) -> impl Iterator<Item = (u32, &[u8])> {
        self.extrinsics
            .iter()
            .filter_map(|extrinsic| match &extrinsic.payload {
                ExtrinsicPayload::Transaction(bytes) => Some((extrinsic.index, bytes.as_slice())),
                _ => None,
            })
    }

    /// Iterates over every Midnight system transaction in the block in order,
    /// yielding `(extrinsic_index, system_transaction_bytes)`.
    pub fn system_transactions(&self) -> impl Iterator<Item = (u32, &[u8])> {
        self.extrinsics
            .iter()
            .filter_map(|extrinsic| match &extrinsic.payload {
                ExtrinsicPayload::SystemTransaction(bytes) => {
                    Some((extrinsic.index, bytes.as_slice()))
                }
                _ => None,
            })
    }
}

/// Filters a block's runtime events to those emitted while applying the
/// extrinsic at `extrinsic_index`, preserving block order.
pub fn events_for_extrinsic(events: &[Event], extrinsic_index: u32) -> Vec<&Event> {
    events
        .iter()
        .filter(|event| event.phase == Phase::ApplyExtrinsic(extrinsic_index))
        .collect()
}

/// Decodes a SCALE-encoded Midnight block using the runtime `metadata`.
///
/// Checks that the block header's runtime spec version (when present) matches
/// `metadata.spec_version()` (when present), decodes every extrinsic with
/// bounded SCALE decoding, extracts the block timestamp from the unsigned
/// `Timestamp.set` inherent, and picks out Midnight user and system
/// transactions as raw bytes.
///
/// Fails with [`DecodeError::TooLarge`] when `bytes` is longer than
/// [`DEFAULT_MAX_BLOCK_SIZE`]; use [`read_block_with_limits`] to choose the
/// limit.
pub fn read_block(bytes: &[u8], metadata: &Metadata) -> Result<DecodedBlock, DecodeError> {
    read_block_with_limits(bytes, metadata, BlockLimits::default())
}

/// Like [`read_block`], with `limits.max_block_size` in place of
/// [`DEFAULT_MAX_BLOCK_SIZE`].
///
/// The size is checked before anything is decoded: a longer input fails with
/// [`DecodeError::TooLarge`]. The other fields of `limits` are not used.
pub fn read_block_with_limits(
    bytes: &[u8],
    metadata: &Metadata,
    limits: BlockLimits,
) -> Result<DecodedBlock, DecodeError> {
    let raw = Block::decode_with_max_size(bytes, limits.max_block_size)?;
    let hash = raw.header.hash();
    let block_runtime = raw.header.runtime_version();

    if let (Some(block_version), Some(meta_version)) = (block_runtime, metadata.spec_version())
        && block_version != meta_version
    {
        return Err(DecodeError::RuntimeVersionMismatch {
            block: block_version,
            metadata: meta_version,
        });
    }

    let mut extrinsics = Vec::with_capacity(raw.extrinsics.len());
    let mut timestamp = None;

    for (position, raw_extrinsic) in raw.extrinsics.into_iter().enumerate() {
        let index = u32::try_from(position).map_err(|_| {
            DecodeError::Malformed("a block has more than u32::MAX extrinsics".into())
        })?;
        let decoded = metadata
            .extrinsic_in_block(&raw_extrinsic)
            .map_err(|error| {
                DecodeError::Malformed(format!("cannot read extrinsic {index}: {error}"))
            })?;

        if timestamp.is_none()
            && !decoded.signed
            && decoded.call.is(TIMESTAMP_PALLET, TIMESTAMP_CALL)
        {
            timestamp = decoded
                .call
                .args
                .get(TIMESTAMP_ARGUMENT)
                .and_then(|value| value.as_str())
                .and_then(|text| text.parse::<u64>().ok());
        }

        let payload = extract_payload(&decoded.call, index)?;

        extrinsics.push(DecodedExtrinsic {
            index,
            signed: decoded.signed,
            call: decoded.call,
            payload,
            bytes: raw_extrinsic,
        });
    }

    Ok(DecodedBlock {
        header: DecodedHeader {
            height: raw.header.number,
            hash,
            parent_hash: raw.header.parent_hash,
            state_root: raw.header.state_root,
            extrinsics_root: raw.header.extrinsics_root,
            runtime_version: block_runtime,
            timestamp,
        },
        extrinsics,
    })
}

fn extract_payload(call: &Call, index: u32) -> Result<ExtrinsicPayload, DecodeError> {
    if call.is(MIDNIGHT_PALLET, TRANSACTION_CALL) {
        let bytes = extract_hex_bytes(call, TRANSACTION_ARGUMENT, index)?;
        return Ok(ExtrinsicPayload::Transaction(bytes));
    }

    if call.is(MIDNIGHT_SYSTEM_PALLET, SYSTEM_TRANSACTION_CALL) {
        let bytes = extract_hex_bytes(call, SYSTEM_TRANSACTION_ARGUMENT, index)?;
        return Ok(ExtrinsicPayload::SystemTransaction(bytes));
    }

    Ok(ExtrinsicPayload::Other)
}

fn extract_hex_bytes(call: &Call, arg: &str, index: u32) -> Result<Vec<u8>, DecodeError> {
    let text = call
        .args
        .get(arg)
        .and_then(|value| value.as_str())
        .ok_or_else(|| {
            DecodeError::Malformed(format!(
                "extrinsic {index} ({}.{}) is missing byte argument `{arg}`",
                call.pallet, call.name
            ))
        })?;

    hex::decode(text).map_err(|error| {
        DecodeError::Malformed(format!(
            "extrinsic {index} ({}.{}) has invalid hex in `{arg}`: {error}",
            call.pallet, call.name
        ))
    })
}
