//! Inspect and decode Midnight transactions across ledger versions.
//!
//! A Midnight transaction or system transaction is serialized behind a text
//! prefix of the form `midnight:<tag>:`.
//!
//! - [`inspect`] splits that tag, looks it up in this crate's tag table to
//!   determine the payload kind and ledger version, and computes the SHA-256
//!   hash of the bytes without pulling in any upstream Midnight ledger crate.
//! - [`read_transaction`] and [`read_transaction_with_limits`] decode
//!   untrusted transaction bytes into a plain, version-neutral [`Transaction`]
//!   description, enforcing configurable [`Limits`] and running each decode on
//!   a pooled decoder thread with a large stack so panics and deep nesting are
//!   safely contained.
//! - [`read_system_transaction`] and [`read_system_transaction_with_limits`]
//!   do the same for chain-generated system transactions, returning a plain,
//!   version-neutral [`SystemTransaction`] description.
//! - The `typed` module (available when at least one ledger feature is
//!   enabled) hands back transactions and system transactions as the upstream
//!   ledger's own Rust types per version and re-exports the pinned upstream
//!   crates. Typed user-transaction decoders enforce `max_transaction_size`,
//!   `max_nodes`, `max_child_refs`, and (on Ledger 8) `max_written_out_nodes`,
//!   configurable through `decode_transaction_with_limits`. Typed
//!   system-transaction decoders enforce `max_transaction_size` and, before
//!   upstream deserialization, `max_items` on each list-length prefix,
//!   configurable through `decode_system_transaction_with_limits`. Both run
//!   with the same thread containment as Read. The remaining fields in
//!   [`Limits`] apply only to Read; walking upstream types is the caller's
//!   responsibility.
//! - Viewing-key matching (`ViewingKey`, available when at least one ledger
//!   feature is enabled) finds the shielded outputs and transients of a read
//!   [`Transaction`] that a 32-byte viewing key can decrypt, recovering each
//!   coin's value, token type, and nonce across supported ledger versions.
//!   `ViewingKey::from_hex` builds one from a 64-character hex string.
//! - The opt-in `bech32` feature adds network-aware Midnight Bech32m helpers:
//!   `Network`, `UnshieldedAddress` (`mn_addr`), `ShieldedAddress`
//!   (`mn_shield-addr`), and, together with a ledger feature,
//!   `ViewingKey::to_bech32m` and `ViewingKey::from_bech32m`
//!   (`mn_shield-esk`). Without the feature no Bech32 dependency is built.
//! - The opt-in `serde` feature derives `serde::Serialize` and
//!   `serde::Deserialize` on the version-neutral models (never on
//!   `ViewingKey`). Deserializing does not repeat the checks that decoding
//!   runs, such as tag and entry-point character filtering, block framing, or
//!   limit bounds, so treat deserialized values as trusted data you wrote
//!   yourself, not as a substitute for decoding untrusted bytes.

#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

use std::fmt;

use sha2::{Digest, Sha256};

#[cfg(feature = "block")]
pub mod block;
#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
pub mod typed;

#[cfg(feature = "bech32")]
mod address;

#[cfg(any(feature = "ledger-8", feature = "ledger-9", test))]
mod contained;
mod events;
mod limits;
mod model;
#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
mod read_system;
mod system;
mod tags;
#[cfg(feature = "ledger-8")]
mod v8;
#[cfg(feature = "ledger-9")]
mod v9;
#[cfg(test)]
mod version_symmetry;
#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
mod viewing_key;

#[cfg(feature = "bech32")]
pub use address::{Network, ShieldedAddress, UnshieldedAddress};
pub use events::{ContractEvent, ContractEvents, EventType};
pub use limits::{
    DEFAULT_MAX_CHILD_REFS, DEFAULT_MAX_HASHED_BYTES, DEFAULT_MAX_INTENT_HASH_BYTES,
    DEFAULT_MAX_ITEMS, DEFAULT_MAX_LOGGED_BYTES, DEFAULT_MAX_NODES, DEFAULT_MAX_TRANSACTION_SIZE,
    DEFAULT_MAX_TRANSCRIPT_OPS, DEFAULT_MAX_WRITTEN_OUT_NODES, Limits,
};
pub use model::{
    ActionKind, Claim, ClaimKind, ContractAction, DustActions, DustRegistration, DustSpend, Intent,
    MaintenanceChange, MaintenanceUpdate, Part, ShieldedDelta, ShieldedInput, ShieldedOffer,
    ShieldedOutput, ShieldedTransient, Transaction, TransactionIdentifier, TransactionKind,
    UnshieldedInput, UnshieldedOutput,
};
pub use system::{
    CNightGeneratesDustActionType, CNightGeneratesDustEvent, ShieldedOutputInstruction,
    SystemTransaction, SystemTransactionKind, UnshieldedOutputInstruction,
};
#[cfg(all(feature = "bech32", any(feature = "ledger-8", feature = "ledger-9")))]
pub use viewing_key::EncodedViewingKey;
#[cfg(any(feature = "ledger-8", feature = "ledger-9"))]
pub use viewing_key::{DecryptedCoin, ShieldedCoinKind, ViewingKey};

/// A Midnight ledger version known to this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum LedgerVersion {
    /// Midnight Ledger 8.
    V8,
    /// Midnight Ledger 9.
    V9,
}

impl LedgerVersion {
    /// Returns the numeric ledger version (`8`, `9`, and so on).
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::V8 => 8,
            Self::V9 => 9,
        }
    }
}

impl From<LedgerVersion> for u32 {
    fn from(version: LedgerVersion) -> Self {
        version.as_u32()
    }
}

impl fmt::Display for LedgerVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ledger {}", self.as_u32())
    }
}

/// What kind of Midnight object a serialization tag identifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PayloadKind {
    /// A user transaction written by the given ledger version.
    Transaction(LedgerVersion),
    /// A chain-generated system transaction written by the given ledger
    /// version.
    SystemTransaction(LedgerVersion),
    /// A well-formed Midnight serialization tag that this crate does not know.
    Unknown,
}

/// What [`inspect`] learned from serialized Midnight bytes without decoding
/// their body.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Inspection {
    /// The full serialization tag at the front of the bytes, without the
    /// leading `midnight:` and trailing `:`, such as
    /// `transaction[v12](signature[v2],proof,pedersen-schnorr[v1])`.
    pub tag: String,
    /// What kind of payload the tag identifies and which ledger version wrote
    /// it, or [`PayloadKind::Unknown`] when this crate does not know the tag.
    pub kind: PayloadKind,
    /// The SHA-256 hash of the bytes as given.
    ///
    /// The Midnight ledger hashes a transaction by taking the SHA-256 of its
    /// canonical tagged serialization. Because [`inspect`] does not decode or
    /// re-serialize the bytes, this is the hash of the exact input slice: it
    /// equals the ledger's hash when the input is canonical, and reflects any
    /// trailing or non-canonical bytes otherwise.
    pub hash: [u8; 32],
}

impl Inspection {
    /// Returns the ledger version that wrote the bytes, or `None` when the tag
    /// is unknown to this crate.
    pub const fn ledger_version(&self) -> Option<LedgerVersion> {
        match self.kind {
            PayloadKind::Transaction(v) | PayloadKind::SystemTransaction(v) => Some(v),
            PayloadKind::Unknown => None,
        }
    }
}

/// Why serialized Midnight bytes could not be inspected or read.
///
/// Every variant except [`Error::Unavailable`] describes a property of the
/// input bytes or build configuration, so calling again with the same bytes
/// returns the same error. [`Error::Unavailable`] indicates a transient
/// host-level failure (such as being unable to start a decoder thread), so
/// retrying later may succeed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The bytes do not start with a well-formed `midnight:<tag>:` prefix
    /// whose closing `:` appears within the tag length limit and whose tag is
    /// printable ASCII (no control characters or non-ASCII bytes).
    #[error("the bytes do not start with a Midnight serialization tag")]
    NotTagged,

    /// The bytes start with a well-formed Midnight serialization tag that this
    /// crate does not know.
    #[error("unsupported Midnight ledger version: the transaction is tagged `{0}`")]
    UnsupportedVersion(String),

    /// The bytes belong to a ledger version known to this crate, but support
    /// for that version was not enabled when the crate was compiled.
    #[error(
        "support for {0} is not compiled in: enable the `ledger-{version}` feature",
        version = .0.as_u32()
    )]
    VersionNotCompiledIn(LedgerVersion),

    /// The input exceeds the configured maximum transaction size.
    #[error("the transaction takes {size} bytes, more than the {limit}-byte limit")]
    TooLarge {
        /// Actual length of the input slice, in bytes.
        size: usize,
        /// Configured maximum length, in bytes.
        limit: usize,
    },

    /// The transaction exceeded a configured structural or resource limit
    /// (such as storage node count, storage node child references, item count,
    /// entry point name size, deployment hashing or initial-state size, intent
    /// hashing size, or Ledger 8 written-out storage nodes).
    ///
    /// Storage-node count and child-reference limits are decided from the raw
    /// node list before the bytes are fully validated, so garbage that claims a
    /// huge count is reported as `LimitExceeded`, not [`Error::Malformed`].
    #[error("the transaction exceeded a limit: {0}")]
    LimitExceeded(String),

    /// The bytes could not be deserialized or did not match the expected
    /// payload kind.
    #[error("the transaction is malformed: {0}")]
    Malformed(String),

    /// An upstream ledger crate panicked while reading the transaction.
    #[error("the ledger failed reading the transaction: {0}")]
    LedgerFailed(String),

    /// The transaction could not be read right now due to a host-level failure
    /// such as being unable to start a decoder thread. Retrying later may
    /// succeed.
    #[error("the transaction could not be read right now: {0}")]
    Unavailable(String),

    /// A viewing key could not be built: the 32 bytes are not a valid
    /// encryption secret key, the string given to `ViewingKey::from_hex` is
    /// not exactly 64 hexadecimal digits after an optional `0x`, or the
    /// string given to `ViewingKey::from_bech32m` (`bech32` feature) is not a
    /// valid viewing key for the requested network. The error never echoes
    /// the input.
    #[error("the viewing key bytes are not a valid encryption secret key")]
    InvalidViewingKey,

    /// A Midnight Bech32m address could not be encoded or decoded: the string
    /// is not valid Bech32m (bad checksum, Bech32 instead of Bech32m, mixed
    /// case, invalid characters or padding), its human-readable part is not
    /// the expected `mn_<type>[_<network>]`, its payload has the wrong length,
    /// or the `Network` (`bech32` feature) carries an invalid custom network
    /// identifier.
    ///
    /// The message describes the problem without echoing the input.
    #[error("invalid Midnight Bech32m address: {0}")]
    InvalidBech32(String),
}

impl Error {
    /// Returns `true` when this error reflects a transient host failure worth
    /// retrying (namely [`Error::Unavailable`]), and `false` for permanent
    /// input or configuration errors.
    pub const fn is_retryable(&self) -> bool {
        matches!(self, Self::Unavailable(_))
    }
}

/// Inspects serialized Midnight bytes without decoding them.
///
/// Splits the `midnight:<tag>:` prefix, looks up the full tag to identify the
/// payload kind and ledger version, and hashes the bytes as given with
/// SHA-256. A well-formed tag not in this crate's table is returned as
/// [`PayloadKind::Unknown`] carrying the tag rather than as an error.
///
/// # Errors
///
/// Returns [`Error::NotTagged`] if `bytes` does not start with `midnight:`,
/// has an empty tag, has a tag byte that is not printable ASCII (a control
/// character or any non-ASCII byte), or has no closing `:` within
/// 512 bytes of `midnight:`.
///
/// # Examples
///
/// ```
/// use midnight_decoding::{LedgerVersion, PayloadKind, inspect};
///
/// let bytes = b"midnight:system-transaction[v9]:\x01\x02";
/// let info = inspect(bytes).unwrap();
/// assert_eq!(info.tag, "system-transaction[v9]");
/// assert_eq!(info.kind, PayloadKind::SystemTransaction(LedgerVersion::V9));
/// assert_eq!(info.ledger_version(), Some(LedgerVersion::V9));
/// ```
pub fn inspect(bytes: &[u8]) -> Result<Inspection, Error> {
    let tag = tags::split_tag(bytes).ok_or(Error::NotTagged)?;
    let kind = tags::lookup(tag);
    let hash: [u8; 32] = Sha256::digest(bytes).into();

    Ok(Inspection {
        tag: tag.to_string(),
        kind,
        hash,
    })
}

/// Reads a serialized Midnight transaction into a version-neutral
/// [`Transaction`] using [`Limits::default`].
///
/// Dispatches by exact serialization tag to the matching ledger version's
/// crates, verifies structural limits before walking lists, and runs decoding
/// on a pooled 64 MiB-stack decoder thread so panics and deep nesting are
/// safely contained.
///
/// # Errors
///
/// - [`Error::TooLarge`] if `bytes` exceeds [`DEFAULT_MAX_TRANSACTION_SIZE`].
/// - [`Error::NotTagged`] if `bytes` has no valid `midnight:<tag>:` prefix.
/// - [`Error::UnsupportedVersion`] if the tag is not known to this crate.
/// - [`Error::VersionNotCompiledIn`] if the tag belongs to a known ledger
///   version whose Cargo feature was not enabled.
/// - [`Error::LimitExceeded`] if the transaction exceeds a structural or
///   resource limit in [`Limits`] (such as storage node count, storage node
///   child references, item count, entry point name bytes, deployment hashing
///   or initial-state bytes, intent hashing bytes, or Ledger 8 written-out
///   storage nodes).
/// - [`Error::Malformed`] if deserialization fails or the payload is a system
///   transaction rather than a user transaction.
/// - [`Error::LedgerFailed`] if the upstream ledger crate panics.
/// - [`Error::Unavailable`] if no decoder thread could be started.
///
/// # Examples
///
/// ```no_run
/// use midnight_decoding::{TransactionKind, read_transaction};
///
/// # fn main() -> Result<(), midnight_decoding::Error> {
/// let bytes: &[u8] = &[];
/// let tx = read_transaction(bytes)?;
/// println!("ledger: {}, hash: {:02x?}", tx.ledger_version, tx.hash);
/// if let TransactionKind::ClaimRewards(claim) = &tx.kind {
///     println!("claimed {} Night", claim.value);
/// }
/// # Ok(())
/// # }
/// ```
pub fn read_transaction(bytes: &[u8]) -> Result<Transaction, Error> {
    read_transaction_with_limits(bytes, Limits::default())
}

/// Reads a serialized Midnight transaction into a version-neutral
/// [`Transaction`] while enforcing caller-supplied [`Limits`].
///
/// See [`read_transaction`] for details on dispatch, thread containment, and
/// error variants.
pub fn read_transaction_with_limits(bytes: &[u8], limits: Limits) -> Result<Transaction, Error> {
    match tags::check_header(
        bytes,
        limits.max_transaction_size,
        tags::ExpectedPayload::AnyTransaction,
    )? {
        LedgerVersion::V8 => {
            #[cfg(feature = "ledger-8")]
            {
                contained::check_inline(|| v8::check_node_graph(bytes, limits))?;
                let bytes = bytes.to_vec();
                contained::run_contained(contained::READER_STACK, move || v8::read(&bytes, limits))
            }
            #[cfg(not(feature = "ledger-8"))]
            {
                Err(Error::VersionNotCompiledIn(LedgerVersion::V8))
            }
        }
        LedgerVersion::V9 => {
            #[cfg(feature = "ledger-9")]
            {
                contained::check_inline(|| v9::check_node_graph(bytes, limits))?;
                let bytes = bytes.to_vec();
                contained::run_contained(contained::READER_STACK, move || v9::read(&bytes, limits))
            }
            #[cfg(not(feature = "ledger-9"))]
            {
                Err(Error::VersionNotCompiledIn(LedgerVersion::V9))
            }
        }
    }
}

/// Reads a serialized Midnight system transaction into a version-neutral
/// [`SystemTransaction`] using [`Limits::default`].
///
/// Dispatches by exact serialization tag to the matching ledger version's
/// crates, verifies list lengths against [`Limits::max_items`] before walking
/// them, and runs decoding on a pooled 64 MiB-stack decoder thread so panics and deep nesting
/// are safely contained.
///
/// # Errors
///
/// - [`Error::TooLarge`] if `bytes` exceeds [`DEFAULT_MAX_TRANSACTION_SIZE`].
/// - [`Error::NotTagged`] if `bytes` has no valid `midnight:<tag>:` prefix.
/// - [`Error::UnsupportedVersion`] if the tag is not known to this crate.
/// - [`Error::VersionNotCompiledIn`] if the tag belongs to a known ledger
///   version whose Cargo feature was not enabled.
/// - [`Error::LimitExceeded`] if a list in the system transaction exceeds
///   [`Limits::max_items`].
/// - [`Error::Malformed`] if deserialization fails or the payload is a user
///   transaction rather than a system transaction.
/// - [`Error::LedgerFailed`] if the upstream ledger crate panics.
/// - [`Error::Unavailable`] if no decoder thread could be started.
///
/// # Examples
///
/// ```no_run
/// use midnight_decoding::{SystemTransactionKind, read_system_transaction};
///
/// # fn main() -> Result<(), midnight_decoding::Error> {
/// let bytes: &[u8] = &[];
/// let tx = read_system_transaction(bytes)?;
/// println!("ledger: {}, hash: {:02x?}", tx.ledger_version, tx.hash);
/// if let SystemTransactionKind::PayBlockRewardsToTreasury { amount } = tx.kind {
///     println!("paid {amount} Night to treasury");
/// }
/// # Ok(())
/// # }
/// ```
pub fn read_system_transaction(bytes: &[u8]) -> Result<SystemTransaction, Error> {
    read_system_transaction_with_limits(bytes, Limits::default())
}

/// Reads a serialized Midnight system transaction into a version-neutral
/// [`SystemTransaction`] while enforcing caller-supplied [`Limits`].
///
/// See [`read_system_transaction`] for details on dispatch, thread
/// containment, and error variants.
pub fn read_system_transaction_with_limits(
    bytes: &[u8],
    limits: Limits,
) -> Result<SystemTransaction, Error> {
    match tags::check_header(
        bytes,
        limits.max_transaction_size,
        tags::ExpectedPayload::AnySystemTransaction,
    )? {
        LedgerVersion::V8 => {
            #[cfg(feature = "ledger-8")]
            {
                contained::check_inline(|| {
                    read_system::check_list_lengths_before_decode(bytes, limits.max_items)
                })?;
                let bytes = bytes.to_vec();
                contained::run_contained(contained::READER_STACK, move || {
                    read_system::v8::read(&bytes, limits)
                })
            }
            #[cfg(not(feature = "ledger-8"))]
            {
                Err(Error::VersionNotCompiledIn(LedgerVersion::V8))
            }
        }
        LedgerVersion::V9 => {
            #[cfg(feature = "ledger-9")]
            {
                contained::check_inline(|| {
                    read_system::check_list_lengths_before_decode(bytes, limits.max_items)
                })?;
                let bytes = bytes.to_vec();
                contained::run_contained(contained::READER_STACK, move || {
                    read_system::v9::read(&bytes, limits)
                })
            }
            #[cfg(not(feature = "ledger-9"))]
            {
                Err(Error::VersionNotCompiledIn(LedgerVersion::V9))
            }
        }
    }
}

#[cfg(all(doctest, feature = "ledger-8", feature = "ledger-9"))]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
