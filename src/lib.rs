//! Inspect Midnight transaction bytes across ledger versions.
//!
//! A Midnight transaction or system transaction is serialized behind a text
//! prefix of the form `midnight:<tag>:`. [`inspect`] splits that tag, looks it
//! up in this crate's tag table to determine the payload kind and ledger
//! version, and computes the SHA-256 hash of the bytes without pulling in any
//! upstream Midnight ledger crate.

#![warn(missing_docs)]

use std::fmt;

use sha2::{Digest, Sha256};

mod tags;

/// A Midnight ledger version known to this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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

/// Why serialized Midnight bytes could not be inspected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The bytes do not start with a well-formed `midnight:<tag>:` prefix
    /// whose closing `:` appears within the tag length limit.
    #[error("the bytes do not start with a Midnight serialization tag")]
    NotTagged,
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
/// has an empty or non-UTF-8 tag, or has no closing `:` within 512 bytes of
/// `midnight:`.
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
