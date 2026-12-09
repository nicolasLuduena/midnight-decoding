//! Version-neutral description of a Midnight system transaction.

use crate::{ClaimKind, LedgerVersion};

/// A plain, version-neutral description of a Midnight system transaction.
///
/// System transactions are produced by the chain itself rather than submitted
/// by users. They update ledger parameters, distribute Night rewards and
/// Cardano bridge claims, move funds between chain pools and the treasury, and
/// record cNight Dust updates.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SystemTransaction {
    /// The system transaction's hash as computed by the upstream ledger.
    pub hash: [u8; 32],
    /// The Midnight ledger version that serialized this system transaction.
    pub ledger_version: LedgerVersion,
    /// What this system transaction does on chain.
    pub kind: SystemTransactionKind,
}

/// What a Midnight system transaction does on chain.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum SystemTransactionKind {
    /// Replaces the chain's ledger parameters.
    OverwriteParameters {
        /// The new ledger parameters in the ledger's canonical tagged
        /// serialization format (as written by
        /// `midnight_serialize::tagged_serialize`).
        parameters: Vec<u8>,
    },
    /// Distributes unshielded Night (for block rewards or Cardano bridge
    /// claims) to one or more recipients.
    DistributeNight {
        /// Source of the distributed Night (block rewards or Cardano bridge).
        claim_kind: ClaimKind,
        /// Recipient addresses, amounts, and nonces for the distributed Night.
        outputs: Vec<UnshieldedOutputInstruction>,
    },
    /// Moves Night from the block reward pool into the chain treasury.
    PayBlockRewardsToTreasury {
        /// Amount of Night moved, in the smallest unit of Night.
        amount: u128,
    },
    /// Pays shielded coins from the chain treasury to one or more recipients.
    PayFromTreasuryShielded {
        /// 32-byte shielded token type identifier being paid.
        token_type: [u8; 32],
        /// 32-byte nonce used to derive coin commitments and prevent replays.
        nonce: [u8; 32],
        /// Recipient shielded coin public keys and amounts.
        outputs: Vec<ShieldedOutputInstruction>,
    },
    /// Pays unshielded coins from the chain treasury to one or more recipients.
    PayFromTreasuryUnshielded {
        /// 32-byte unshielded token type identifier being paid.
        token_type: [u8; 32],
        /// Recipient unshielded addresses, amounts, and nonces.
        outputs: Vec<UnshieldedOutputInstruction>,
    },
    /// Moves Night from the reserve pool into the block reward pool.
    DistributeReserve {
        /// Amount of Night distributed, in the smallest unit of Night.
        amount: u128,
    },
    /// Records cNight-to-Dust generation updates from the Cardano bridge.
    CNightGeneratesDustUpdate {
        /// Individual cNight-to-Dust generation events in this update.
        events: Vec<CNightGeneratesDustEvent>,
    },
    /// Unlocks Night from the locked pool into the chain treasury (Ledger 9
    /// and later).
    UnlockToTreasury {
        /// Amount of Night unlocked, in the smallest unit of Night.
        amount: u128,
    },
    /// Unlocks Night from the locked pool into the reserve pool (Ledger 9 and
    /// later).
    UnlockToReserve {
        /// Amount of Night unlocked, in the smallest unit of Night.
        amount: u128,
    },
    /// A system transaction kind defined by the upstream ledger that this
    /// crate's neutral model does not describe in detail.
    Other {
        /// Upstream variant name reported by the ledger type.
        name: String,
    },
}

impl SystemTransactionKind {
    /// Returns the upstream kind name for this system transaction.
    pub fn name(&self) -> &str {
        match self {
            Self::OverwriteParameters { .. } => "OverwriteParameters",
            Self::DistributeNight { .. } => "DistributeNight",
            Self::PayBlockRewardsToTreasury { .. } => "PayBlockRewardsToTreasury",
            Self::PayFromTreasuryShielded { .. } => "PayFromTreasuryShielded",
            Self::PayFromTreasuryUnshielded { .. } => "PayFromTreasuryUnshielded",
            Self::DistributeReserve { .. } => "DistributeReserve",
            Self::CNightGeneratesDustUpdate { .. } => "CNightGeneratesDustUpdate",
            Self::UnlockToTreasury { .. } => "UnlockToTreasury",
            Self::UnlockToReserve { .. } => "UnlockToReserve",
            Self::Other { name } => name.as_str(),
        }
    }
}

/// An unshielded coin payout instruction in a system transaction
/// ([`SystemTransactionKind::DistributeNight`] or
/// [`SystemTransactionKind::PayFromTreasuryUnshielded`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct UnshieldedOutputInstruction {
    /// Recipient unshielded address (`target_address` in the upstream ledger).
    pub recipient: [u8; 32],
    /// Amount in the smallest unit of the token.
    pub amount: u128,
    /// 32-byte nonce used for replay protection and output identification.
    pub nonce: [u8; 32],
}

/// A shielded coin payout instruction in
/// [`SystemTransactionKind::PayFromTreasuryShielded`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ShieldedOutputInstruction {
    /// Recipient shielded coin public key (`target_key` in the upstream
    /// ledger).
    pub recipient: [u8; 32],
    /// Amount in the smallest unit of the token.
    pub amount: u128,
}

/// Whether a cNight-to-Dust generation event creates or destroys Dust
/// generation capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum CNightGeneratesDustActionType {
    /// Begins generating Dust from newly locked or bridged cNight.
    Create,
    /// Stops generating Dust when the backing cNight is spent or unlocked.
    Destroy,
}

/// A single cNight-to-Dust generation update event carried by
/// [`SystemTransactionKind::CNightGeneratesDustUpdate`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CNightGeneratesDustEvent {
    /// Amount of cNight backing this Dust generation event, in the smallest
    /// unit of Night.
    pub value: u128,
    /// Dust public key receiving or losing Dust generation capacity, encoded
    /// as a 32-byte little-endian primary field element (`Fr`).
    pub owner: [u8; 32],
    /// Event timestamp in seconds since the Unix epoch.
    pub time: u64,
    /// Whether this event creates or destroys Dust generation capacity.
    pub action: CNightGeneratesDustActionType,
    /// 32-byte initial nonce identifying this Dust generation entry.
    pub nonce: [u8; 32],
}
