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
//! Typed decode enforces the same maximum transaction size limit
//! ([`crate::DEFAULT_MAX_TRANSACTION_SIZE`], or a caller-supplied byte limit)
//! and runs on the same dedicated 64 MiB stack thread as
//! [`crate::read_transaction`] and [`crate::read_system_transaction`], turning
//! upstream panics into [`crate::Error::LedgerFailed`] and thread spawn
//! failures into [`crate::Error::Unavailable`].
//!
//! The structural item, deployment-hashing, transcript-operation, and
//! logged-byte limits in [`crate::Limits`] apply **only to Read**
//! ([`crate::read_transaction`], [`crate::read_transaction_with_limits`],
//! [`crate::read_system_transaction`], and
//! [`crate::read_system_transaction_with_limits`]). Walking the returned
//! upstream types safely (including any structurally shared subtrees or large
//! collections they contain) is the caller's responsibility.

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
/// serialization tag matches `expected`, and isolating execution on a
/// dedicated thread with `stack` bytes of stack space.
fn decode_inner<T: Send>(
    bytes: &[u8],
    max_size: usize,
    expected: PayloadKind,
    stack: usize,
    decode: impl FnOnce(&[u8]) -> Result<T, String> + Send,
) -> Result<T, Error> {
    if bytes.len() > max_size {
        return Err(Error::TooLarge {
            size: bytes.len(),
            limit: max_size,
        });
    }

    let tag = tags::split_tag(bytes).ok_or(Error::NotTagged)?;
    let actual = tags::lookup(tag);

    if actual == expected {
        return contained::run_contained(stack, || decode(bytes));
    }

    match actual {
        PayloadKind::Unknown => Err(Error::UnsupportedVersion(tag.to_string())),
        other => Err(Error::Malformed(format!(
            "expected {}, got {} tagged `{tag}`",
            describe_payload(expected),
            describe_payload(other),
        ))),
    }
}

fn describe_payload(kind: PayloadKind) -> String {
    match kind {
        PayloadKind::Transaction(version) => format!("a {version} transaction"),
        PayloadKind::SystemTransaction(version) => format!("a {version} system transaction"),
        PayloadKind::Unknown => "an unknown payload".into(),
    }
}

/// Typed access to Midnight Ledger 8 upstream types and crates.
///
/// Available when the `ledger-8` feature is enabled.
///
/// Decoding through this module enforces the byte size limit and runs on a
/// dedicated 64 MiB stack thread (plus Ledger 8's pre-decode storage-node
/// expansion guard so hostile shared DAGs cannot hang upstream
/// deserialization). The item, hashing, transcript, and logged-byte limits in
/// [`crate::Limits`] apply only to Read; walking the returned upstream types
/// is the caller's responsibility.
#[cfg(feature = "ledger-8")]
pub mod v8 {
    /// Upstream `midnight-coin-structure` crate for Ledger 8.
    pub use midnight_coin_structure_v8 as midnight_coin_structure;
    /// Upstream `midnight-ledger` crate for Ledger 8.
    pub use midnight_ledger_v8 as midnight_ledger;
    /// Upstream `midnight-onchain-runtime` crate for Ledger 8.
    pub use midnight_onchain_runtime_v8 as midnight_onchain_runtime;
    /// Upstream `midnight-onchain-state` crate for Ledger 8.
    pub use midnight_onchain_state_v8 as midnight_onchain_state;
    /// Upstream `midnight-onchain-vm` crate for Ledger 8.
    pub use midnight_onchain_vm_v8 as midnight_onchain_vm;
    /// Upstream `midnight-storage` crate for Ledger 8.
    pub use midnight_storage_v8 as midnight_storage;
    /// Upstream `midnight-transient-crypto` crate for Ledger 8.
    pub use midnight_transient_crypto_v8 as midnight_transient_crypto;
    /// Upstream `midnight-zswap` crate for Ledger 8.
    pub use midnight_zswap_v8 as midnight_zswap;

    use crate::{DEFAULT_MAX_TRANSACTION_SIZE, Error, LedgerVersion, PayloadKind, contained};

    /// Fully instantiated upstream Ledger 8 on-chain transaction type.
    pub type Transaction = crate::v8::Full;

    /// Upstream Ledger 8 on-chain system transaction type.
    pub type SystemTransaction = midnight_ledger_v8::structure::SystemTransaction;

    /// Decodes serialized Ledger 8 transaction bytes into the upstream
    /// [`Transaction`] type using [`DEFAULT_MAX_TRANSACTION_SIZE`].
    ///
    /// Enforces the default maximum transaction size limit and runs decoding
    /// on a dedicated 64 MiB stack thread so panics become
    /// [`Error::LedgerFailed`] and deep nesting cannot overflow the caller's
    /// stack. The item limits in [`crate::Limits`] apply only to Read; walking
    /// the returned upstream type is the caller's responsibility.
    ///
    /// # Errors
    ///
    /// - [`Error::TooLarge`] if `bytes` exceeds [`DEFAULT_MAX_TRANSACTION_SIZE`].
    /// - [`Error::NotTagged`] if `bytes` has no valid `midnight:<tag>:` prefix.
    /// - [`Error::UnsupportedVersion`] if the tag is not known to this crate.
    /// - [`Error::Malformed`] if the tag belongs to another ledger version or
    ///   a system transaction (naming the tag given), or if deserialization
    ///   fails.
    /// - [`Error::LedgerFailed`] if an upstream Ledger 8 crate panics.
    /// - [`Error::Unavailable`] if the reader thread could not be started.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
    /// use midnight_decoding::typed::v8;
    ///
    /// # fn main() -> Result<(), midnight_decoding::Error> {
    /// let bytes: &[u8] = &[];
    /// let tx: v8::Transaction = v8::decode_transaction(bytes)?;
    /// let hash: HashOutput = tx.transaction_hash().0;
    /// println!("Ledger 8 hash: {:02x?}", hash.0);
    /// # Ok(())
    /// # }
    /// ```
    pub fn decode_transaction(bytes: &[u8]) -> Result<Transaction, Error> {
        decode_transaction_with_max_size(bytes, DEFAULT_MAX_TRANSACTION_SIZE)
    }

    /// Decodes serialized Ledger 8 transaction bytes into the upstream
    /// [`Transaction`] type while enforcing a caller-supplied `max_size` byte
    /// limit.
    ///
    /// See [`decode_transaction`] for thread containment, error variants, and
    /// caller responsibilities when walking the returned upstream type.
    pub fn decode_transaction_with_max_size(
        bytes: &[u8],
        max_size: usize,
    ) -> Result<Transaction, Error> {
        super::decode_inner(
            bytes,
            max_size,
            PayloadKind::Transaction(LedgerVersion::V8),
            contained::READER_STACK,
            crate::v8::decode,
        )
    }

    /// Decodes serialized Ledger 8 system transaction bytes into the upstream
    /// [`SystemTransaction`] type using [`DEFAULT_MAX_TRANSACTION_SIZE`].
    ///
    /// Enforces the default maximum transaction size limit and runs decoding
    /// on a dedicated 64 MiB stack thread so panics become
    /// [`Error::LedgerFailed`] and deep nesting cannot overflow the caller's
    /// stack. The item limits in [`crate::Limits`] apply only to Read; walking
    /// the returned upstream type is the caller's responsibility.
    ///
    /// # Errors
    ///
    /// - [`Error::TooLarge`] if `bytes` exceeds [`DEFAULT_MAX_TRANSACTION_SIZE`].
    /// - [`Error::NotTagged`] if `bytes` has no valid `midnight:<tag>:` prefix.
    /// - [`Error::UnsupportedVersion`] if the tag is not known to this crate.
    /// - [`Error::Malformed`] if the tag belongs to another ledger version or
    ///   a user transaction (naming the tag given), or if deserialization
    ///   fails.
    /// - [`Error::LedgerFailed`] if an upstream Ledger 8 crate panics.
    /// - [`Error::Unavailable`] if the reader thread could not be started.
    pub fn decode_system_transaction(bytes: &[u8]) -> Result<SystemTransaction, Error> {
        decode_system_transaction_with_max_size(bytes, DEFAULT_MAX_TRANSACTION_SIZE)
    }

    /// Decodes serialized Ledger 8 system transaction bytes into the upstream
    /// [`SystemTransaction`] type while enforcing a caller-supplied `max_size`
    /// byte limit.
    ///
    /// See [`decode_system_transaction`] for thread containment, error
    /// variants, and caller responsibilities when walking the returned
    /// upstream type.
    pub fn decode_system_transaction_with_max_size(
        bytes: &[u8],
        max_size: usize,
    ) -> Result<SystemTransaction, Error> {
        super::decode_inner(
            bytes,
            max_size,
            PayloadKind::SystemTransaction(LedgerVersion::V8),
            contained::READER_STACK,
            crate::read_system::v8::decode,
        )
    }
}

/// Typed access to Midnight Ledger 9 upstream types and crates.
///
/// Available when the `ledger-9` feature is enabled.
///
/// Decoding through this module enforces the byte size limit and runs on a
/// dedicated 64 MiB stack thread. The item, hashing, transcript, and
/// logged-byte limits in [`crate::Limits`] apply only to Read; walking the
/// returned upstream types is the caller's responsibility.
#[cfg(feature = "ledger-9")]
pub mod v9 {
    /// Upstream `midnight-coin-structure` crate for Ledger 9.
    pub use midnight_coin_structure;
    /// Upstream `midnight-ledger-v9` crate for Ledger 9.
    pub use midnight_ledger_v9 as midnight_ledger;
    /// Upstream `midnight-onchain-runtime` crate for Ledger 9.
    pub use midnight_onchain_runtime;
    /// Upstream `midnight-onchain-state` crate for Ledger 9.
    pub use midnight_onchain_state;
    /// Upstream `midnight-onchain-vm` crate for Ledger 9.
    pub use midnight_onchain_vm;
    /// Upstream `midnight-storage` crate for Ledger 9.
    pub use midnight_storage;
    /// Upstream `midnight-transient-crypto` crate for Ledger 9.
    pub use midnight_transient_crypto;
    /// Upstream `midnight-zswap` crate for Ledger 9.
    pub use midnight_zswap;

    use crate::{DEFAULT_MAX_TRANSACTION_SIZE, Error, LedgerVersion, PayloadKind, contained};

    /// Fully instantiated upstream Ledger 9 on-chain transaction type.
    pub type Transaction = crate::v9::Full;

    /// Upstream Ledger 9 on-chain system transaction type.
    pub type SystemTransaction = midnight_ledger_v9::structure::SystemTransaction;

    /// Decodes serialized Ledger 9 transaction bytes into the upstream
    /// [`Transaction`] type using [`DEFAULT_MAX_TRANSACTION_SIZE`].
    ///
    /// Enforces the default maximum transaction size limit and runs decoding
    /// on a dedicated 64 MiB stack thread so panics become
    /// [`Error::LedgerFailed`] and deep nesting cannot overflow the caller's
    /// stack. The item limits in [`crate::Limits`] apply only to Read; walking
    /// the returned upstream type is the caller's responsibility.
    ///
    /// # Errors
    ///
    /// - [`Error::TooLarge`] if `bytes` exceeds [`DEFAULT_MAX_TRANSACTION_SIZE`].
    /// - [`Error::NotTagged`] if `bytes` has no valid `midnight:<tag>:` prefix.
    /// - [`Error::UnsupportedVersion`] if the tag is not known to this crate.
    /// - [`Error::Malformed`] if the tag belongs to another ledger version or
    ///   a system transaction (naming the tag given), or if deserialization
    ///   fails.
    /// - [`Error::LedgerFailed`] if an upstream Ledger 9 crate panics.
    /// - [`Error::Unavailable`] if the reader thread could not be started.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use midnight_decoding::typed::midnight_base_crypto::hash::HashOutput;
    /// use midnight_decoding::typed::v9;
    ///
    /// # fn main() -> Result<(), midnight_decoding::Error> {
    /// let bytes: &[u8] = &[];
    /// let tx: v9::Transaction = v9::decode_transaction(bytes)?;
    /// let hash: HashOutput = tx.transaction_hash().0;
    /// println!("Ledger 9 hash: {:02x?}", hash.0);
    /// # Ok(())
    /// # }
    /// ```
    pub fn decode_transaction(bytes: &[u8]) -> Result<Transaction, Error> {
        decode_transaction_with_max_size(bytes, DEFAULT_MAX_TRANSACTION_SIZE)
    }

    /// Decodes serialized Ledger 9 transaction bytes into the upstream
    /// [`Transaction`] type while enforcing a caller-supplied `max_size` byte
    /// limit.
    ///
    /// See [`decode_transaction`] for thread containment, error variants, and
    /// caller responsibilities when walking the returned upstream type.
    pub fn decode_transaction_with_max_size(
        bytes: &[u8],
        max_size: usize,
    ) -> Result<Transaction, Error> {
        super::decode_inner(
            bytes,
            max_size,
            PayloadKind::Transaction(LedgerVersion::V9),
            contained::READER_STACK,
            crate::v9::decode,
        )
    }

    /// Decodes serialized Ledger 9 system transaction bytes into the upstream
    /// [`SystemTransaction`] type using [`DEFAULT_MAX_TRANSACTION_SIZE`].
    ///
    /// Enforces the default maximum transaction size limit and runs decoding
    /// on a dedicated 64 MiB stack thread so panics become
    /// [`Error::LedgerFailed`] and deep nesting cannot overflow the caller's
    /// stack. The item limits in [`crate::Limits`] apply only to Read; walking
    /// the returned upstream type is the caller's responsibility.
    ///
    /// # Errors
    ///
    /// - [`Error::TooLarge`] if `bytes` exceeds [`DEFAULT_MAX_TRANSACTION_SIZE`].
    /// - [`Error::NotTagged`] if `bytes` has no valid `midnight:<tag>:` prefix.
    /// - [`Error::UnsupportedVersion`] if the tag is not known to this crate.
    /// - [`Error::Malformed`] if the tag belongs to another ledger version or
    ///   a user transaction (naming the tag given), or if deserialization
    ///   fails.
    /// - [`Error::LedgerFailed`] if an upstream Ledger 9 crate panics.
    /// - [`Error::Unavailable`] if the reader thread could not be started.
    pub fn decode_system_transaction(bytes: &[u8]) -> Result<SystemTransaction, Error> {
        decode_system_transaction_with_max_size(bytes, DEFAULT_MAX_TRANSACTION_SIZE)
    }

    /// Decodes serialized Ledger 9 system transaction bytes into the upstream
    /// [`SystemTransaction`] type while enforcing a caller-supplied `max_size`
    /// byte limit.
    ///
    /// See [`decode_system_transaction`] for thread containment, error
    /// variants, and caller responsibilities when walking the returned
    /// upstream type.
    pub fn decode_system_transaction_with_max_size(
        bytes: &[u8],
        max_size: usize,
    ) -> Result<SystemTransaction, Error> {
        super::decode_inner(
            bytes,
            max_size,
            PayloadKind::SystemTransaction(LedgerVersion::V9),
            contained::READER_STACK,
            crate::read_system::v9::decode,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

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
                contained::READER_STACK,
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
    fn typed_decode_runs_deep_recursion_on_reader_stack_without_overflowing_caller() {
        fn recurse(depth: usize) -> usize {
            let buf = [depth as u8; 4096];
            let acc = std::hint::black_box(buf[0]) as usize;
            if depth == 0 {
                acc
            } else {
                acc + recurse(depth - 1)
            }
        }

        // Caller thread has only a 256 KiB stack; 256 frames of 4 KiB each
        // (> 1 MiB) would overflow it if executed inline.
        let caller = thread::Builder::new()
            .name("typed-tiny-caller".into())
            .stack_size(256 << 10)
            .spawn(|| {
                decode_inner(
                    V9_TAG_BYTES,
                    DEFAULT_MAX_TRANSACTION_SIZE,
                    PayloadKind::Transaction(LedgerVersion::V9),
                    contained::READER_STACK,
                    |_| Ok(recurse(256)),
                )
            })
            .unwrap();

        let sum = caller.join().unwrap().unwrap();
        assert!(sum > 0);
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn typed_decode_returns_retryable_unavailable_when_reader_thread_cannot_start() {
        let err = decode_inner::<()>(
            V9_TAG_BYTES,
            DEFAULT_MAX_TRANSACTION_SIZE,
            PayloadKind::Transaction(LedgerVersion::V9),
            1 << 50,
            |_| unreachable!("the thread does not start"),
        )
        .unwrap_err();

        assert!(
            matches!(&err, Error::Unavailable(why) if why.contains("thread")),
            "{err:?}"
        );
        assert!(err.is_retryable());
        assert!(!err.to_string().to_lowercase().contains("oura"), "{err}");
    }

    #[test]
    fn typed_decode_enforces_size_limit_before_running_decoder() {
        let err = decode_inner::<()>(
            V9_TAG_BYTES,
            10,
            PayloadKind::Transaction(LedgerVersion::V9),
            contained::READER_STACK,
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
