//! Configurable limits enforced while reading untrusted transaction bytes.

/// Default maximum transaction size in bytes: 4 MiB, four times the 1 MiB
/// transaction limit Midnight launches with.
///
/// Used by [`crate::read_transaction`], [`crate::read_system_transaction`],
/// `typed::v8::decode_transaction`, `typed::v8::decode_system_transaction`,
/// `typed::v9::decode_transaction`, and `typed::v9::decode_system_transaction`.
/// Typed decode's `*_with_max_size` functions let callers override this byte
/// limit.
pub const DEFAULT_MAX_TRANSACTION_SIZE: usize = 4 << 20;

/// Default maximum total items in a single transaction: 10,000.
///
/// Counts intents, contract actions, maintenance sub-updates, unshielded
/// inputs and outputs, shielded offers and their coins and deltas, and Dust
/// spends and registrations. Under initial Ledger 8 and Ledger 9 block limits,
/// no valid block can hold a transaction near this count.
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
/// decoding: 65,536.
///
/// A serialized user transaction is a `TopoSortedNodes` graph whose nodes
/// upstream hashes and indexes in per-node tables before inspecting the
/// transaction root. Real transactions need over 100 bytes per node (for
/// example, 51 nodes in 8,339 bytes and 117 nodes in 12,586 bytes), so even a
/// 4 MiB real transaction stays well below 65,536 nodes, whereas a hostile
/// 4 MiB input can pack 800,000 tiny childless nodes. Ignored for system
/// transactions, which do not use storage node graphs.
///
/// For Read ([`crate::read_transaction_with_limits`]), callers can configure
/// this bound via [`Limits::max_nodes`]. Typed user-transaction decoders
/// (`typed::v8::decode_transaction`,
/// `typed::v8::decode_transaction_with_max_size`,
/// `typed::v9::decode_transaction`, and
/// `typed::v9::decode_transaction_with_max_size`) always enforce this constant
/// as a fixed, non-configurable guard and return
/// [`crate::Error::LimitExceeded`] if exceeded; typed system-transaction
/// decoders do not check it.
pub const DEFAULT_MAX_NODES: usize = 65_536;

/// Default maximum written-out storage nodes allowed in a Ledger 8 transaction
/// graph before decoding, counting each node once for every place it appears:
/// 1 Mi (1,048,576).
///
/// The Ledger 8 storage crate validates lists by walking every occurrence of
/// shared subtrees, so the reader counts total written-out nodes from the raw
/// node graph before passing bytes to upstream. Ignored for Ledger 9
/// transactions and for system transactions.
///
/// For Read ([`crate::read_transaction_with_limits`]), callers can configure
/// this bound via [`Limits::max_written_out_nodes`]. Typed Ledger 8
/// user-transaction decoders (`typed::v8::decode_transaction` and
/// `typed::v8::decode_transaction_with_max_size`) always enforce this constant
/// as a fixed, non-configurable guard and return
/// [`crate::Error::LimitExceeded`] if exceeded; typed Ledger 9 decoders and
/// typed system-transaction decoders do not check it.
pub const DEFAULT_MAX_WRITTEN_OUT_NODES: u64 = 1 << 20;

/// Bounds enforced when reading a transaction or system transaction from
/// untrusted bytes.
///
/// [`Limits::default`] applies conservative limits suitable for untrusted
/// input from a network peer or public endpoint. Callers can adjust individual
/// fields and pass the struct to [`crate::read_transaction_with_limits`] or
/// [`crate::read_system_transaction_with_limits`]. More fields may be added in
/// later versions, so start from [`Limits::default`] and modify fields rather
/// than writing a struct literal.
///
/// [`Limits`] applies only to Read ([`crate::read_transaction`],
/// [`crate::read_transaction_with_limits`], [`crate::read_system_transaction`],
/// and [`crate::read_system_transaction_with_limits`]). Typed decoding under
/// `typed` does not accept [`Limits`]:
///
/// - All typed decoders enforce the byte size limit
///   ([`DEFAULT_MAX_TRANSACTION_SIZE`], or a caller-supplied `max_size` via
///   `*_with_max_size`) and run on the dedicated 64 MiB stack thread.
/// - Typed user-transaction decoders (`typed::v8::decode_transaction*` and
///   `typed::v9::decode_transaction*`) also enforce fixed, non-configurable
///   pre-decode guards: [`DEFAULT_MAX_NODES`] for both versions and, for
///   Ledger 8, [`DEFAULT_MAX_WRITTEN_OUT_NODES`].
/// - Typed system-transaction decoders enforce no storage-node guards and no
///   item limit.
/// - The item, entry-point name, deployment-hashing, intent-hashing,
///   transcript-operation, and logged-byte limits apply only to Read; walking
///   returned upstream types is the caller's responsibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    /// deltas, and Dust actions, or across lists inside a system transaction.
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
    /// Checked from the node-list length prefix in the raw bytes before
    /// upstream allocates per-node tables or hashes any node. Ignored for
    /// system transactions, which do not use storage node graphs. Typed
    /// user-transaction decoders always enforce the fixed [`DEFAULT_MAX_NODES`]
    /// bound instead.
    pub max_nodes: usize,
    /// Maximum written-out storage nodes allowed in a Ledger 8 transaction
    /// graph before decoding, counting each node once for every place it
    /// appears.
    ///
    /// Applies when reading Ledger 8 transactions; ignored for Ledger 9
    /// transactions and for system transactions. Typed Ledger 8
    /// user-transaction decoders always enforce the fixed
    /// [`DEFAULT_MAX_WRITTEN_OUT_NODES`] bound instead.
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
            max_written_out_nodes: DEFAULT_MAX_WRITTEN_OUT_NODES,
        }
    }
}
