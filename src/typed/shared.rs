//! Shared typed decode functions compiled once per ledger version.
//!
//! Each version module (`v8` and `v9`) includes this file with
//! `#[path = "shared.rs"]` and provides `LEDGER_VERSION`, `Transaction`,
//! `SystemTransaction`, `decode_tx`, and `decode_sys`.

use super::{LEDGER_VERSION, SystemTransaction, Transaction, decode_sys, decode_tx};
use crate::{DEFAULT_MAX_TRANSACTION_SIZE, Error, PayloadKind};

/// Decodes serialized transaction bytes for this ledger version into its
/// upstream [`Transaction`] type using [`DEFAULT_MAX_TRANSACTION_SIZE`].
///
/// Enforces the default maximum transaction size limit and runs decoding on a
/// dedicated 64 MiB stack thread so panics become [`Error::LedgerFailed`] and
/// deep nesting cannot overflow the caller's stack. The item limits in
/// [`crate::Limits`] apply only to Read; walking the returned upstream type is
/// the caller's responsibility.
///
/// # Errors
///
/// - [`Error::TooLarge`] if `bytes` exceeds [`DEFAULT_MAX_TRANSACTION_SIZE`].
/// - [`Error::NotTagged`] if `bytes` has no valid `midnight:<tag>:` prefix.
/// - [`Error::UnsupportedVersion`] if the tag is not known to this crate.
/// - [`Error::LimitExceeded`] if the storage node graph exceeds
///   [`crate::DEFAULT_MAX_NODES`] nodes (or, for Ledger 8,
///   [`crate::DEFAULT_MAX_WRITTEN_OUT_NODES`] written-out nodes).
/// - [`Error::Malformed`] if the tag belongs to another ledger version or a
///   system transaction (naming the tag given), or if deserialization fails.
/// - [`Error::LedgerFailed`] if an upstream crate for this ledger version
///   panics.
/// - [`Error::Unavailable`] if the reader thread could not be started.
pub fn decode_transaction(bytes: &[u8]) -> Result<Transaction, Error> {
    decode_transaction_with_max_size(bytes, DEFAULT_MAX_TRANSACTION_SIZE)
}

/// Decodes serialized transaction bytes for this ledger version into its
/// upstream [`Transaction`] type while enforcing a caller-supplied `max_size`
/// byte limit.
///
/// See [`decode_transaction`] for thread containment, error variants, and
/// caller responsibilities when walking the returned upstream type.
pub fn decode_transaction_with_max_size(
    bytes: &[u8],
    max_size: usize,
) -> Result<Transaction, Error> {
    crate::typed::decode_inner(
        bytes,
        max_size,
        PayloadKind::Transaction(LEDGER_VERSION),
        decode_tx,
    )
}

/// Decodes serialized system transaction bytes for this ledger version into
/// its upstream [`SystemTransaction`] type using
/// [`DEFAULT_MAX_TRANSACTION_SIZE`].
///
/// Enforces the default maximum transaction size limit and runs decoding on a
/// dedicated 64 MiB stack thread so panics become [`Error::LedgerFailed`] and
/// deep nesting cannot overflow the caller's stack. The item limits in
/// [`crate::Limits`] apply only to Read; walking the returned upstream type is
/// the caller's responsibility.
///
/// # Errors
///
/// - [`Error::TooLarge`] if `bytes` exceeds [`DEFAULT_MAX_TRANSACTION_SIZE`].
/// - [`Error::NotTagged`] if `bytes` has no valid `midnight:<tag>:` prefix.
/// - [`Error::UnsupportedVersion`] if the tag is not known to this crate.
/// - [`Error::Malformed`] if the tag belongs to another ledger version or a
///   user transaction (naming the tag given), or if deserialization fails.
/// - [`Error::LedgerFailed`] if an upstream crate for this ledger version
///   panics.
/// - [`Error::Unavailable`] if the reader thread could not be started.
pub fn decode_system_transaction(bytes: &[u8]) -> Result<SystemTransaction, Error> {
    decode_system_transaction_with_max_size(bytes, DEFAULT_MAX_TRANSACTION_SIZE)
}

/// Decodes serialized system transaction bytes for this ledger version into
/// its upstream [`SystemTransaction`] type while enforcing a caller-supplied
/// `max_size` byte limit.
///
/// See [`decode_system_transaction`] for thread containment, error variants,
/// and caller responsibilities when walking the returned upstream type.
pub fn decode_system_transaction_with_max_size(
    bytes: &[u8],
    max_size: usize,
) -> Result<SystemTransaction, Error> {
    crate::typed::decode_inner(
        bytes,
        max_size,
        PayloadKind::SystemTransaction(LEDGER_VERSION),
        decode_sys,
    )
}
