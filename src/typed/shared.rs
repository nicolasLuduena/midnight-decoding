//! Shared typed decode functions compiled once per ledger version.
//!
//! Each version module (`v8` and `v9`) includes this file with
//! `#[path = "shared.rs"]` and provides `LEDGER_VERSION`, `Transaction`,
//! `SystemTransaction`, `decode_tx`, and `decode_sys`.

use super::{LEDGER_VERSION, SystemTransaction, Transaction, check_tx, decode_sys, decode_tx};
use crate::{Error, Limits, PayloadKind};

/// Decodes serialized transaction bytes for this ledger version into its
/// upstream [`Transaction`] type using [`Limits::default`].
///
/// Enforces the default maximum transaction size, storage-node count, and
/// child-reference limits (plus Ledger 8's written-out node limit) and runs
/// decoding on a pooled 64 MiB-stack decoder thread so panics become
/// [`Error::LedgerFailed`] and deep nesting cannot overflow the caller's
/// stack. The remaining fields in [`Limits`] apply only to Read; walking the
/// returned upstream type is the caller's responsibility.
///
/// # Errors
///
/// - [`Error::TooLarge`] if `bytes` exceeds [`crate::DEFAULT_MAX_TRANSACTION_SIZE`].
/// - [`Error::NotTagged`] if `bytes` has no valid `midnight:<tag>:` prefix.
/// - [`Error::UnsupportedVersion`] if the tag is not known to this crate.
/// - [`Error::LimitExceeded`] if the raw storage node list exceeds
///   [`crate::DEFAULT_MAX_NODES`] nodes, [`crate::DEFAULT_MAX_CHILD_REFS`]
///   child references, or (for Ledger 8) [`crate::DEFAULT_MAX_WRITTEN_OUT_NODES`]
///   written-out nodes.
/// - [`Error::Malformed`] if the tag belongs to another ledger version or a
///   system transaction (naming the tag given), or if deserialization fails.
/// - [`Error::LedgerFailed`] if an upstream crate for this ledger version
///   panics.
/// - [`Error::Unavailable`] if no decoder thread could be started.
pub fn decode_transaction(bytes: &[u8]) -> Result<Transaction, Error> {
    decode_transaction_with_limits(bytes, Limits::default())
}

/// Decodes serialized transaction bytes for this ledger version into its
/// upstream [`Transaction`] type while enforcing a caller-supplied `max_size`
/// byte limit and default storage-node limits.
///
/// See [`decode_transaction_with_limits`] to also configure the storage-node
/// limits, and [`decode_transaction`] for thread containment, error variants,
/// and caller responsibilities when walking the returned upstream type.
pub fn decode_transaction_with_max_size(
    bytes: &[u8],
    max_size: usize,
) -> Result<Transaction, Error> {
    decode_transaction_with_limits(
        bytes,
        Limits {
            max_transaction_size: max_size,
            ..Limits::default()
        },
    )
}

/// Decodes serialized transaction bytes for this ledger version into its
/// upstream [`Transaction`] type while enforcing caller-supplied [`Limits`].
///
/// Applies `max_transaction_size`, `max_nodes`, `max_child_refs`, and (on
/// Ledger 8) `max_written_out_nodes`. The other fields in [`Limits`]
/// (`max_items`, `max_hashed_bytes`, `max_intent_hash_bytes`,
/// `max_transcript_ops`, and `max_logged_bytes`) apply only to Read and are
/// ignored here; walking the returned upstream type is the caller's
/// responsibility.
///
/// See [`decode_transaction`] for thread containment and error variants.
pub fn decode_transaction_with_limits(bytes: &[u8], limits: Limits) -> Result<Transaction, Error> {
    crate::typed::decode_inner(
        bytes,
        limits.max_transaction_size,
        PayloadKind::Transaction(LEDGER_VERSION),
        |bytes| check_tx(bytes, limits),
        move |bytes| decode_tx(bytes, limits),
    )
}

/// Decodes serialized system transaction bytes for this ledger version into
/// its upstream [`SystemTransaction`] type using [`Limits::default`].
///
/// Enforces the default maximum transaction size and checks every list-length
/// prefix against [`crate::DEFAULT_MAX_ITEMS`] from the raw bytes before
/// upstream deserialization can pre-allocate from it. Decoding runs on a
/// pooled 64 MiB-stack decoder thread so panics become [`Error::LedgerFailed`] and
/// deep nesting cannot overflow the caller's stack. The remaining fields in
/// [`Limits`] do not apply to system transactions; walking the returned
/// upstream type is the caller's responsibility.
///
/// # Errors
///
/// - [`Error::TooLarge`] if `bytes` exceeds [`crate::DEFAULT_MAX_TRANSACTION_SIZE`].
/// - [`Error::NotTagged`] if `bytes` has no valid `midnight:<tag>:` prefix.
/// - [`Error::UnsupportedVersion`] if the tag is not known to this crate.
/// - [`Error::LimitExceeded`] if a list-length prefix (`DistributeNight`,
///   `PayFromTreasuryShielded`, `PayFromTreasuryUnshielded`, or
///   `CNightGeneratesDustUpdate`) claims more than [`crate::DEFAULT_MAX_ITEMS`]
///   items.
/// - [`Error::Malformed`] if the tag belongs to another ledger version or a
///   user transaction (naming the tag given), if a list-length prefix claims
///   more items than bytes remain after it, or if deserialization fails.
/// - [`Error::LedgerFailed`] if an upstream crate for this ledger version
///   panics.
/// - [`Error::Unavailable`] if no decoder thread could be started.
pub fn decode_system_transaction(bytes: &[u8]) -> Result<SystemTransaction, Error> {
    decode_system_transaction_with_limits(bytes, Limits::default())
}

/// Decodes serialized system transaction bytes for this ledger version into
/// its upstream [`SystemTransaction`] type while enforcing a caller-supplied
/// `max_size` byte limit and the default [`crate::DEFAULT_MAX_ITEMS`] list
/// limit.
///
/// See [`decode_system_transaction_with_limits`] to also configure the item
/// limit, and [`decode_system_transaction`] for thread containment, error
/// variants, and caller responsibilities when walking the returned upstream
/// type.
pub fn decode_system_transaction_with_max_size(
    bytes: &[u8],
    max_size: usize,
) -> Result<SystemTransaction, Error> {
    decode_system_transaction_with_limits(
        bytes,
        Limits {
            max_transaction_size: max_size,
            ..Limits::default()
        },
    )
}

/// Decodes serialized system transaction bytes for this ledger version into
/// its upstream [`SystemTransaction`] type while enforcing caller-supplied
/// [`Limits`].
///
/// Applies `max_transaction_size` and `max_items`; `max_items` is checked
/// against each list-length prefix from the raw bytes before upstream
/// deserialization runs. The other fields in [`Limits`] (`max_hashed_bytes`,
/// `max_intent_hash_bytes`, `max_transcript_ops`, `max_logged_bytes`,
/// `max_nodes`, `max_child_refs`, and `max_written_out_nodes`) do not apply to
/// system transactions and are ignored here.
///
/// See [`decode_system_transaction`] for thread containment and error
/// variants.
pub fn decode_system_transaction_with_limits(
    bytes: &[u8],
    limits: Limits,
) -> Result<SystemTransaction, Error> {
    crate::typed::decode_inner(
        bytes,
        limits.max_transaction_size,
        PayloadKind::SystemTransaction(LEDGER_VERSION),
        |bytes| crate::read_system::check_list_lengths_before_decode(bytes, limits.max_items),
        move |bytes| decode_sys(bytes, limits.max_items),
    )
}
