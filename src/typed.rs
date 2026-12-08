//! Typed access to the upstream Midnight ledger types and crates.
//!
//! When a tool needs capabilities that the version-neutral [`crate::Transaction`]
//! model intentionally leaves out (such as applying transactions to ledger
//! state or inspecting proofs), this module decodes serialized bytes directly
//! into the upstream ledger's own types and re-exports the pinned upstream
//! crates so callers do not have to pin any upstream crate themselves.
//!
//! # Layout
//!
//! - Crates shared by all supported ledger versions are re-exported once here:
//!   [`midnight_base_crypto`], [`midnight_serialize`], and
//!   [`midnight_storage_core`].
//! - Each compiled-in ledger version has its own submodule (`v8` behind the
//!   `ledger-8` feature, `v9` behind the `ledger-9` feature) exposing its fully
//!   instantiated `Transaction` and `SystemTransaction` type aliases, typed
//!   decode functions for each, and re-exports of every upstream crate specific
//!   to that version.
//!
//! # Safety limits and caller responsibility
//!
//! Typed decode runs on the same pooled 64 MiB-stack decoder thread as
//! [`crate::read_transaction`] and [`crate::read_system_transaction`], turning
//! upstream panics into [`crate::Error::LedgerFailed`] and thread spawn
//! failures into [`crate::Error::Unavailable`].
//!
//! User-transaction decoders (`decode_transaction`,
//! `decode_transaction_with_max_size`, and `decode_transaction_with_limits`)
//! enforce [`crate::Limits::max_transaction_size`] (`Error::TooLarge`), plus
//! the pre-decode storage-node guards [`crate::Limits::max_nodes`],
//! [`crate::Limits::max_child_refs`], and (on Ledger 8)
//! [`crate::Limits::max_written_out_nodes`] (`Error::LimitExceeded`).
//! System-transaction decoders (`decode_system_transaction`,
//! `decode_system_transaction_with_max_size`, and
//! `decode_system_transaction_with_limits`) enforce
//! [`crate::Limits::max_transaction_size`] (`Error::TooLarge`) and check each
//! list-length prefix against [`crate::Limits::max_items`]
//! (`Error::LimitExceeded`) before upstream deserialization can pre-allocate
//! from it.
//!
//! The remaining fields in [`crate::Limits`] (`max_hashed_bytes`,
//! `max_intent_hash_bytes`, `max_transcript_ops`, and `max_logged_bytes`, plus
//! `max_items` for user transactions) apply **only to Read**. Walking the returned upstream types safely (including any
//! structurally shared subtrees or large collections they contain) is the
//! caller's responsibility. Upstream memory use and time grow roughly linearly
//! with input size (measured at about 1 GiB of peak memory and about 3 seconds
//! for a valid 4 MiB contract deployment with a dense state map), so lowering
//! `max_transaction_size` is the main lever for a public endpoint.

/// Upstream `midnight-base-crypto` crate shared by all supported ledger
/// versions.
pub use midnight_base_crypto;
/// Upstream `midnight-serialize` crate shared by all supported ledger
/// versions.
pub use midnight_serialize;
/// Upstream `midnight-storage-core` crate shared by all supported ledger
/// versions.
pub use midnight_storage_core;

use crate::{Error, PayloadKind, contained, tags};

/// Runs a typed decode after enforcing `max_size`, validating that the
/// serialization tag matches `expected`, and running the raw-byte `precheck`
/// inline, isolating the decode itself on the 64 MiB stack of a pooled
/// decoder thread.
fn decode_inner<T: Send + 'static>(
    bytes: &[u8],
    max_size: usize,
    expected: PayloadKind,
    precheck: impl FnOnce(&[u8]) -> Result<(), contained::ReadError>,
    decode: impl FnOnce(&[u8]) -> Result<T, contained::ReadError> + Send + 'static,
) -> Result<T, Error> {
    tags::check_header(bytes, max_size, tags::ExpectedPayload::Exact(expected))?;
    contained::check_inline(|| precheck(bytes))?;
    let bytes = bytes.to_vec();
    contained::run_contained(contained::READER_STACK, move || decode(&bytes))
}

#[cfg(feature = "ledger-8")]
pub mod v8;

#[cfg(feature = "ledger-9")]
pub mod v9;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DEFAULT_MAX_TRANSACTION_SIZE, LedgerVersion};

    const V8_TAG_BYTES: &[u8] =
        b"midnight:transaction[v9](signature[v1],proof,pedersen-schnorr[v1]):body";
    const V9_TAG_BYTES: &[u8] =
        b"midnight:transaction[v12](signature[v2],proof,pedersen-schnorr[v1]):body";
    const V8_SYS_TAG_BYTES: &[u8] = b"midnight:system-transaction[v6]:body";
    const V9_SYS_TAG_BYTES: &[u8] = b"midnight:system-transaction[v9]:body";

    #[test]
    fn typed_decode_catches_panics_as_ledger_failed() {
        for (expected, bytes) in [
            (PayloadKind::Transaction(LedgerVersion::V8), V8_TAG_BYTES),
            (PayloadKind::Transaction(LedgerVersion::V9), V9_TAG_BYTES),
            (
                PayloadKind::SystemTransaction(LedgerVersion::V8),
                V8_SYS_TAG_BYTES,
            ),
            (
                PayloadKind::SystemTransaction(LedgerVersion::V9),
                V9_SYS_TAG_BYTES,
            ),
        ] {
            let err: Error = decode_inner::<()>(
                bytes,
                DEFAULT_MAX_TRANSACTION_SIZE,
                expected,
                |_| Ok(()),
                |_| panic!("upstream typed boom"),
            )
            .unwrap_err();

            assert_eq!(
                err,
                Error::LedgerFailed("it panicked: upstream typed boom".into())
            );
            assert!(!err.is_retryable());
            assert!(!err.to_string().to_lowercase().contains("oura"), "{err}");
        }
    }

    #[test]
    fn typed_decode_enforces_size_limit_before_running_decoder() {
        let err = decode_inner::<()>(
            V9_TAG_BYTES,
            10,
            PayloadKind::Transaction(LedgerVersion::V9),
            |_| unreachable!("oversized input must be refused before checking"),
            |_| unreachable!("oversized input must be refused before decoding"),
        )
        .unwrap_err();

        assert_eq!(
            err,
            Error::TooLarge {
                size: V9_TAG_BYTES.len(),
                limit: 10,
            }
        );
        assert!(!err.is_retryable());
    }
}
