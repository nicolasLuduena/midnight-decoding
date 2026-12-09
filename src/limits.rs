//! Configurable limits enforced while reading untrusted transaction bytes.

/// Default maximum transaction size in bytes: 4 MiB, four times the 1 MiB
/// transaction limit Midnight launches with.
///
/// Used by [`crate::read_transaction`], [`crate::read_system_transaction`],
/// `typed::v8::decode_transaction`, `typed::v8::decode_system_transaction`,
/// `typed::v9::decode_transaction`, and `typed::v9::decode_system_transaction`.
/// Typed decode's `*_with_max_size`, `decode_transaction_with_limits`, and
/// `decode_system_transaction_with_limits` functions let callers override this
/// byte limit.
///
/// Upstream memory use and time grow roughly linearly with input size (about
/// 250 MiB per MiB for a valid contract deployment with a dense state map; see
/// [`Limits`] for the measurements). Lowering [`Limits::max_transaction_size`]
/// (for example to `1 << 20`) is the main lever for bounding memory on a public
/// endpoint.
pub const DEFAULT_MAX_TRANSACTION_SIZE: usize = 4 << 20;

/// Default maximum total items in a single transaction: 10,000.
///
/// Counts intents, contract actions, maintenance sub-updates, unshielded
/// inputs and outputs, shielded offers and their coins and deltas, and Dust
/// spends and registrations. Under initial Ledger 8 and Ledger 9 block limits,
/// no valid block can hold a transaction near this count.
///
/// For system transactions, bounds each list (`DistributeNight` and treasury
/// payment outputs, `CNightGeneratesDustUpdate` events). It is checked from
/// the raw list-length prefix before upstream deserialization in both Read
/// ([`crate::read_system_transaction`]) and typed system decode
/// (`typed::v8::decode_system_transaction`,
/// `typed::v9::decode_system_transaction`), and callers can configure it via
/// [`Limits::max_items`] (`typed::v8::decode_system_transaction_with_limits`,
/// `typed::v9::decode_system_transaction_with_limits`).
pub const DEFAULT_MAX_ITEMS: usize = 10_000;

/// Default maximum bytes hashed across contract deployments in a single
/// transaction: 4 MiB.
///
/// Applied to two separate budgets of this size: one for hashing each
/// deployment's full tagged serialization to compute its contract address, and
/// a second for serializing deployments' initial states. Because the two
/// budgets are tracked independently, total deployment hashing and
/// initial-state serialization work can reach twice this number. Deployments
/// that share state store it once in the transaction but each writes it in
/// full, so this cap bounds total deployment work and output size.
pub const DEFAULT_MAX_HASHED_BYTES: usize = DEFAULT_MAX_TRANSACTION_SIZE;

/// Default maximum bytes hashed across intents in a single transaction: 4 MiB.
///
/// Covers hashing each erased intent to compute its ledger intent hash
/// (`Intent::hash`), plus the guaranteed-segment hash (`segment = 0`) computed
/// when an intent has created unshielded outputs in its guaranteed offer.
/// Intents that share a large contract transcript or state store it once in
/// the transaction but each intent hash serializes it in full, so this cap
/// bounds total intent hashing work.
pub const DEFAULT_MAX_INTENT_HASH_BYTES: usize = DEFAULT_MAX_TRANSACTION_SIZE;

/// Default maximum transcript operations walked across all contract calls in a
/// transaction to read contract events: 1 Mi (1,048,576).
///
/// Past this limit, contract events are left unread with a reason while the
/// rest of the transaction is still returned.
pub const DEFAULT_MAX_TRANSCRIPT_OPS: usize = 1 << 20;

/// Default maximum bytes of logged values read across all contract calls in a
/// transaction: 4 MiB.
///
/// Measured as the ledger VM charges each `log` operation (32 bytes per
/// storage node plus the node's own bytes, or just over the VM's 512 KiB
/// single-log limit for values the VM refuses to log). Past this limit,
/// contract events are left unread with a reason while the rest of the
/// transaction is still returned.
pub const DEFAULT_MAX_LOGGED_BYTES: usize = DEFAULT_MAX_TRANSACTION_SIZE;

/// Default maximum storage nodes in a serialized user transaction before
/// decoding: 524,288 (`(1 << 20) / 2`).
///
/// Derived from the ledger's default 1 MiB transaction limit
/// (`transaction_byte_limit`, a ledger parameter the chain can change) divided
/// by 2 bytes, the smallest possible encoded `TopoSortedNode` (a 1-byte SCALE
/// length `0` for empty `child_indices` plus a 1-byte SCALE length `0` for
/// empty `data`). No transaction within that 1 MiB limit can exceed this
/// default; if the chain raises the limit, raise this bound with it.
/// Ignored for system transactions, which do not use storage node graphs.
///
/// Checked from the raw node list before the bytes are fully validated, so
/// malformed input that claims a huge node count is reported as
/// [`crate::Error::LimitExceeded`], not [`crate::Error::Malformed`].
///
/// Callers can configure this bound via [`Limits::max_nodes`] in both Read
/// ([`crate::read_transaction_with_limits`]) and typed user-transaction decode
/// (`typed::v8::decode_transaction_with_limits`,
/// `typed::v9::decode_transaction_with_limits`).
pub const DEFAULT_MAX_NODES: usize = (1 << 20) / 2;

/// Default maximum total storage-node child references in a serialized user
/// transaction before decoding: 1,048,576 (`1 << 20`).
///
/// Derived from the ledger's default 1 MiB transaction limit
/// (`transaction_byte_limit`, a ledger parameter the chain can change) divided
/// by 1 byte, the smallest possible SCALE-encoded `u64` child index (indices
/// `0..=63`). No transaction within that 1 MiB limit can exceed this default;
/// if the chain raises the limit, raise this bound with it.
/// Ignored for system transactions, which do not use storage node graphs.
///
/// Checked from the raw node list before the bytes are fully validated, so
/// malformed input that claims a huge child count is reported as
/// [`crate::Error::LimitExceeded`], not [`crate::Error::Malformed`].
///
/// Callers can configure this bound via [`Limits::max_child_refs`] in both
/// Read ([`crate::read_transaction_with_limits`]) and typed user-transaction
/// decode (`typed::v8::decode_transaction_with_limits`,
/// `typed::v9::decode_transaction_with_limits`).
pub const DEFAULT_MAX_CHILD_REFS: usize = 1 << 20;

/// Default maximum written-out storage nodes allowed in a Ledger 8 transaction
/// graph before decoding, counting each node once for every place it appears:
/// 1 Mi (1,048,576).
///
/// The Ledger 8 storage crate validates lists by walking every occurrence of
/// shared subtrees, so the reader counts total written-out nodes from the raw
/// node list before passing bytes to upstream. Ignored for Ledger 9
/// transactions and for system transactions.
///
/// Callers can configure this bound via [`Limits::max_written_out_nodes`] in
/// both Read ([`crate::read_transaction_with_limits`]) and typed Ledger 8
/// user-transaction decode (`typed::v8::decode_transaction_with_limits`).
pub const DEFAULT_MAX_WRITTEN_OUT_NODES: u64 = 1 << 20;

/// Bounds enforced when reading or decoding a transaction or system
/// transaction from untrusted bytes.
///
/// The default `max_nodes` and `max_child_refs` cannot refuse a transaction
/// within the ledger's default 1 MiB transaction limit. The other defaults sit
/// well above what real transactions need, but a transaction under 1 MiB can
/// still cross them (for example many deployments that share one large state
/// against `max_hashed_bytes`, or heavily shared subtrees against Ledger 8's
/// `max_written_out_nodes`). Callers can adjust individual fields
/// and pass the struct to [`crate::read_transaction_with_limits`],
/// [`crate::read_system_transaction_with_limits`], typed user-transaction
/// decoders (`typed::v8::decode_transaction_with_limits` and
/// `typed::v9::decode_transaction_with_limits`), or typed system-transaction
/// decoders (`typed::v8::decode_system_transaction_with_limits` and
/// `typed::v9::decode_system_transaction_with_limits`). More fields may be added in
/// later versions, so start from [`Limits::default`] and modify fields rather
/// than writing a struct literal.
///
/// Memory and time grow with input size, and `max_transaction_size` is what
/// bounds them. Measured in release builds on constructed inputs, on both
/// Ledger 8 and Ledger 9 (measurements, not a proven bound):
///
/// - A valid contract deployment with a dense state map: about 1 GiB of peak
///   memory and about 7 seconds to read at 4 MiB (about 3 seconds for typed
///   decode); about 250 MiB and about 1.3 seconds at 1 MiB.
/// - A garbage node list at the default node and child-reference limits, which
///   upstream refuses after hashing it: about 490 MiB and about 1.3 seconds at
///   3.5 MiB.
///
/// At the default 4 MiB size the node and child-reference limits change these
/// figures little; they matter when a caller raises `max_transaction_size`.
/// For a public endpoint, lower [`Limits::max_transaction_size`].
///
/// How fields apply across entry points:
///
/// - Read user transactions ([`crate::read_transaction`] and
///   [`crate::read_transaction_with_limits`]) enforce every applicable field
///   (`max_written_out_nodes` applies only on Ledger 8).
/// - Read system transactions ([`crate::read_system_transaction`] and
///   [`crate::read_system_transaction_with_limits`]) enforce
///   `max_transaction_size` and `max_items`; storage-node guards do not apply.
/// - Typed user-transaction decoders (`typed::v8::decode_transaction*` and
///   `typed::v9::decode_transaction*`) enforce `max_transaction_size`,
///   `max_nodes`, `max_child_refs`, and (on Ledger 8) `max_written_out_nodes`.
///   The other fields (`max_items`, `max_hashed_bytes`,
///   `max_intent_hash_bytes`, `max_transcript_ops`, and `max_logged_bytes`)
///   apply only to Read; walking returned upstream types is the caller's
///   responsibility.
/// - Typed system-transaction decoders (`typed::v8::decode_system_transaction*`
///   and `typed::v9::decode_system_transaction*`) enforce
///   `max_transaction_size` and `max_items`, checking each list-length prefix
///   before upstream deserialization; the other fields do not apply to system
///   transactions.
///
/// With the `serde` feature, `Limits` deserializes any field values without
/// checking them, so limits read from untrusted input can disable these
/// guards (for example, `usize::MAX` everywhere). Load limits only from
/// trusted configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub struct Limits {
    /// Maximum allowed length of the serialized transaction input, in bytes.
    ///
    /// Also applied to two separate entry-point name budgets of this size:
    /// one for entry point names copied across contract calls and maintenance
    /// updates, and a second for call entry point names referenced across
    /// contract events. Because the two budgets are tracked independently,
    /// total entry-point name work can reach twice this number.
    pub max_transaction_size: usize,
    /// Maximum total items across intents, contract actions, maintenance
    /// sub-updates, unshielded coins, shielded offers and their coins and
    /// deltas, and Dust actions, or in any single list inside a system
    /// transaction (checked from the raw length prefix before decoding).
    pub max_items: usize,
    /// Maximum total bytes hashed across contract deployments in one
    /// transaction to compute deployment addresses.
    ///
    /// Applied to two separate budgets of this size: one for hashing
    /// deployments to compute their addresses, and a second for serializing
    /// deployments' initial states. Because the two budgets are tracked
    /// independently, total deployment hashing and initial-state serialization
    /// work can reach twice this number.
    pub max_hashed_bytes: usize,
    /// Maximum total bytes hashed across all intents in one transaction to
    /// compute intent hashes (including the guaranteed-segment hash for
    /// created unshielded outputs).
    pub max_intent_hash_bytes: usize,
    /// Maximum total transcript operations walked across all contract calls to
    /// extract contract events. Exceeding this leaves events unread with a
    /// reason while still returning the rest of the transaction.
    pub max_transcript_ops: usize,
    /// Maximum total bytes of logged values read across all contract calls to
    /// extract contract events. Exceeding this leaves events unread with a
    /// reason while still returning the rest of the transaction.
    pub max_logged_bytes: usize,
    /// Maximum storage nodes allowed in a serialized user transaction's
    /// `TopoSortedNodes` graph before upstream decoding runs.
    ///
    /// Decided from the raw node list before the bytes are fully validated, so
    /// garbage that claims a huge node count is reported as
    /// [`crate::Error::LimitExceeded`], not [`crate::Error::Malformed`].
    /// Applies to both Read and typed user-transaction decoders; ignored for
    /// system transactions.
    pub max_nodes: usize,
    /// Maximum total child references summed across all storage nodes in a
    /// serialized user transaction's `TopoSortedNodes` graph before upstream
    /// decoding runs.
    ///
    /// Upstream deserialization work grows with both node count and child
    /// references. Decided from the raw node list before the bytes are fully
    /// validated, so garbage that claims a huge child count is reported as
    /// [`crate::Error::LimitExceeded`], not [`crate::Error::Malformed`].
    /// Applies to both Read and typed user-transaction decoders; ignored for
    /// system transactions.
    pub max_child_refs: usize,
    /// Maximum written-out storage nodes allowed in a Ledger 8 transaction
    /// graph before decoding, counting each node once for every place it
    /// appears.
    ///
    /// Applies to Ledger 8 user transactions in both Read and typed decode;
    /// ignored for Ledger 9 transactions and for system transactions.
    pub max_written_out_nodes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_transaction_size: DEFAULT_MAX_TRANSACTION_SIZE,
            max_items: DEFAULT_MAX_ITEMS,
            max_hashed_bytes: DEFAULT_MAX_HASHED_BYTES,
            max_intent_hash_bytes: DEFAULT_MAX_INTENT_HASH_BYTES,
            max_transcript_ops: DEFAULT_MAX_TRANSCRIPT_OPS,
            max_logged_bytes: DEFAULT_MAX_LOGGED_BYTES,
            max_nodes: DEFAULT_MAX_NODES,
            max_child_refs: DEFAULT_MAX_CHILD_REFS,
            max_written_out_nodes: DEFAULT_MAX_WRITTEN_OUT_NODES,
        }
    }
}
