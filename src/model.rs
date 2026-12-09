//! Version-neutral description of a Midnight transaction.

use crate::{ContractEvents, LedgerVersion};

/// A plain, version-neutral description of what a Midnight transaction does.
///
/// A standard transaction consists of intents, each under a non-zero segment
/// number chosen by its creator. Every intent has a guaranteed part and a
/// fallible part. The chain applies all guaranteed parts first, atomically; if
/// any guaranteed part fails, the transaction fails. It then applies each
/// intent's fallible part in segment order, reverting only the effects of a
/// fallible part that fails.
///
/// This description reflects only what the transaction bytes declare, not
/// whether the chain accepted or applied the transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Transaction {
    /// The transaction's hash as computed by the upstream ledger (the hash
    /// nodes and explorers identify the transaction by).
    pub hash: [u8; 32],
    /// The Midnight ledger version that serialized this transaction.
    pub ledger_version: LedgerVersion,
    /// Whether this is a standard transaction or a claim of unshielded rewards.
    pub kind: TransactionKind,
    /// Expiration time in seconds since the Unix epoch: the earliest time to
    /// live across all intents. `None` when the transaction has no intents.
    pub ttl: Option<u64>,
    /// Intents carried by a standard transaction, in ascending segment order.
    /// Empty for reward claims.
    pub intents: Vec<Intent>,
    /// Wallet-facing transaction identifiers derived by the upstream ledger.
    ///
    /// Wallets query indexers by these identifiers to locate their submitted
    /// transactions even if a standard transaction was merged with another
    /// before inclusion on chain.
    pub identifiers: Vec<TransactionIdentifier>,
    /// Contract actions across all intents, in segment order and in execution
    /// order within each intent.
    pub contract_actions: Vec<ContractAction>,
    /// Unshielded coins spent by this transaction, in segment order with each
    /// intent's guaranteed inputs before its fallible inputs.
    pub unshielded_inputs: Vec<UnshieldedInput>,
    /// Unshielded coins created by this transaction, in segment order with
    /// each intent's guaranteed outputs before its fallible outputs.
    pub unshielded_outputs: Vec<UnshieldedOutput>,
    /// Shielded offers carried by this transaction: the guaranteed offer first
    /// (segment 0), followed by fallible offers in segment order.
    pub shielded_offers: Vec<ShieldedOffer>,
    /// Summary of Dust fee spends and registrations declared across intents.
    pub dust_actions: DustActions,
    /// Contract events read from contract call transcripts, or the reason they
    /// were not read.
    pub contract_events: ContractEvents,
}

impl Transaction {
    /// Returns the total number of `log` operations across all contract calls
    /// that did not yield a readable contract event, or `None` when events
    /// were not read.
    pub fn unreadable_logs(&self) -> Option<u32> {
        match self.contract_events {
            ContractEvents::Read(_) => {
                Some(self.contract_actions.iter().fold(0u32, |sum, action| {
                    sum.saturating_add(action.unreadable_logs.unwrap_or(0))
                }))
            }
            ContractEvents::Untyped | ContractEvents::Refused(_) => None,
        }
    }
}

/// Top-level kind of a Midnight transaction.
///
/// More variants may be added in later versions.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum TransactionKind {
    /// A standard transaction composed of intents and optional shielded offers.
    Standard,
    /// A claim of unshielded rewards. Has no intents and no Dust spends.
    ClaimRewards(Claim),
}

/// One intent inside a standard Midnight transaction.
///
/// Each intent carries a non-zero segment number chosen by its creator, an
/// expiration timestamp, and its own contract actions, unshielded offers, and
/// Dust actions.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Intent {
    /// Segment number under which this intent is stored in the transaction.
    pub segment: u16,
    /// Intent hash as computed by the upstream ledger for this intent and its
    /// segment (`intent.erase_proofs().erase_signatures().intent_hash(segment)`).
    ///
    /// When the ledger creates unshielded coins from an intent's guaranteed
    /// offer, it records them under `intent_hash(0)` (the guaranteed segment),
    /// whereas coins from the fallible offer are recorded under
    /// `intent_hash(segment)`.
    pub hash: [u8; 32],
    /// Expiration time of this intent, in seconds since the Unix epoch.
    pub ttl: u64,
}

/// A wallet-facing identifier derived for a transaction by the Midnight ledger.
///
/// Standard transactions can be merged before block inclusion, which changes
/// the transaction hash. Each shielded input, shielded output, shielded
/// transient (input and output), and intent binding commitment contributes a
/// [`Merged`](Self::Merged) identifier that remains stable across merges. A
/// reward claim contributes a single [`Unique`](Self::Unique) identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum TransactionIdentifier {
    /// Identifier of a component of a standard transaction: the 32-byte
    /// compressed Pedersen commitment point.
    Merged([u8; 32]),
    /// Identifier of a claim-rewards transaction: the 32-byte intent hash
    /// derived from its Night output instruction.
    Unique([u8; 32]),
}

impl TransactionIdentifier {
    /// Returns the 32-byte inner commitment or hash payload of this
    /// identifier.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        match self {
            Self::Merged(bytes) | Self::Unique(bytes) => bytes,
        }
    }

    /// Encodes this identifier in the exact 33-byte binary format written by
    /// the upstream ledger's `Serializable` implementation (`0x00` prefix for
    /// [`Merged`](Self::Merged), `0x01` prefix for [`Unique`](Self::Unique)).
    pub const fn to_ledger_bytes(&self) -> [u8; 33] {
        let (tag, payload) = match self {
            Self::Merged(bytes) => (0u8, bytes),
            Self::Unique(bytes) => (1u8, bytes),
        };
        let [
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
            b8,
            b9,
            b10,
            b11,
            b12,
            b13,
            b14,
            b15,
            b16,
            b17,
            b18,
            b19,
            b20,
            b21,
            b22,
            b23,
            b24,
            b25,
            b26,
            b27,
            b28,
            b29,
            b30,
            b31,
        ] = *payload;
        [
            tag, b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, b16, b17,
            b18, b19, b20, b21, b22, b23, b24, b25, b26, b27, b28, b29, b30, b31,
        ]
    }
}

/// Details of a [`TransactionKind::ClaimRewards`] transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Claim {
    /// Source of the claimed Night.
    pub kind: ClaimKind,
    /// Address of the claimant (the hash of the key signing the claim).
    pub owner: [u8; 32],
    /// Amount claimed, in the smallest unit of Night.
    pub value: u128,
}

/// Source of rewards claimed by a [`Claim`] transaction.
///
/// More variants may be added in later versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ClaimKind {
    /// Block production or staking rewards.
    Reward,
    /// Night bridged from Cardano.
    CardanoBridge,
}

/// Execution part of an intent or shielded offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Part {
    /// Guaranteed part: applied atomically across all intents before any
    /// fallible part runs.
    Guaranteed,
    /// Fallible part: applied per segment after guaranteed parts succeed; a
    /// failure rolls back only that segment's fallible effects.
    Fallible,
}

/// Kind of action performed against a Midnight smart contract.
///
/// More variants may be added in later versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum ActionKind {
    /// Invocation of one of a contract's entry points.
    Call,
    /// Deployment of a new contract.
    Deploy,
    /// Maintenance update to a contract's verifier keys, IR, or authority.
    Maintain,
}

/// A contract action declared inside an intent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ContractAction {
    /// Segment number of the intent that holds this action.
    pub segment: u16,
    /// Execution parts in which this action runs. A call runs in each part for
    /// which it provides a transcript (zero, one, or both). Deployments and
    /// maintenance updates run in [`Part::Fallible`].
    pub parts: Vec<Part>,
    /// Whether this action is a call, deployment, or maintenance update.
    pub kind: ActionKind,
    /// Address of the contract being called, deployed, or maintained. For a
    /// deployment, this is computed the same way the upstream ledger derives
    /// the deployed contract's address.
    pub contract: [u8; 32],
    /// Entry point name for a call when it is valid UTF-8 without control
    /// characters. `None` for deployments, maintenance updates, or non-text
    /// entry point identifiers.
    pub entry_point: Option<String>,
    /// Number of `log` operations in this call's transcripts that did not
    /// yield a readable event. Always `Some(0)` for deployments and
    /// maintenance updates when events are read; `None` when the transaction's
    /// events were not read.
    pub unreadable_logs: Option<u32>,
    /// For [`ActionKind::Deploy`], the deployed contract's initial state in
    /// the ledger's canonical tagged serialization format
    /// (`midnight:contract-state[...]:...`). `None` for calls and maintenance
    /// updates.
    pub initial_state: Option<Vec<u8>>,
    /// For [`ActionKind::Maintain`], what the maintenance update changes on
    /// the target contract. `None` for calls and deployments.
    pub maintenance_update: Option<MaintenanceUpdate>,
}

/// Changes declared by an [`ActionKind::Maintain`] contract action.
///
/// A maintenance update applies an ordered list of operations against a
/// contract's maintenance authority, entry-point verifier keys, and (from
/// Ledger 9 on) entry-point IR (for example, removing an old verifier key
/// before inserting its replacement).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct MaintenanceUpdate {
    /// Monotonic maintenance counter required by the contract's current
    /// maintenance authority to prevent replay.
    pub counter: u32,
    /// The update's changes, in the order the ledger applies them.
    pub changes: Vec<MaintenanceChange>,
}

/// One change declared inside a [`MaintenanceUpdate`].
///
/// For entry-point variants, `entry_point` is `Some(name)` when the identifier
/// is valid UTF-8 without control characters, or `None` for non-text
/// identifiers. More variants may be added in later versions.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum MaintenanceChange {
    /// Replaces the contract's maintenance authority.
    ReplaceAuthority,
    /// Inserts a verifier key for an entry point.
    VerifierKeyInsert {
        /// Entry point name, or `None` for non-text identifiers.
        entry_point: Option<String>,
    },
    /// Removes a verifier key for an entry point.
    VerifierKeyRemove {
        /// Entry point name, or `None` for non-text identifiers.
        entry_point: Option<String>,
    },
    /// Inserts IR for an entry point (from Ledger 9 on).
    IrInsert {
        /// Entry point name, or `None` for non-text identifiers.
        entry_point: Option<String>,
    },
    /// Removes IR for an entry point (from Ledger 9 on).
    IrRemove {
        /// Entry point name, or `None` for non-text identifiers.
        entry_point: Option<String>,
    },
    /// A sub-update of a kind this crate does not recognize.
    Unknown,
}

/// An unshielded coin spent by an intent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct UnshieldedInput {
    /// Segment number of the intent spending this coin.
    pub segment: u16,
    /// Execution part in which this spend occurs.
    pub part: Part,
    /// Address of the coin's owner (hash of the spending key).
    pub owner: [u8; 32],
    /// 32-byte unshielded token type identifier.
    pub token_type: [u8; 32],
    /// Coin value in the smallest unit of its token.
    pub value: u128,
    /// Hash of the intent that originally created this coin.
    pub intent_hash: [u8; 32],
    /// Zero-based output index of this coin within its creating intent.
    pub output_no: u32,
}

/// An unshielded coin created by an intent.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct UnshieldedOutput {
    /// Segment number of the intent creating this coin.
    pub segment: u16,
    /// Execution part in which this output is created.
    pub part: Part,
    /// Recipient address of the created coin.
    pub owner: [u8; 32],
    /// 32-byte unshielded token type identifier.
    pub token_type: [u8; 32],
    /// Coin value in the smallest unit of its token.
    pub value: u128,
    /// Intent hash the ledger records on this created coin.
    ///
    /// For [`Part::Guaranteed`] outputs, the ledger hashes the erased intent
    /// with segment `0` (the guaranteed segment); for [`Part::Fallible`]
    /// outputs, it hashes the erased intent with [`segment`](Self::segment).
    /// A later spend of this coin carries the same `intent_hash` and
    /// `output_no` in [`UnshieldedInput`].
    pub intent_hash: [u8; 32],
    /// Zero-based output index of this coin within its creating offer
    /// (numbered from `0` separately for an intent's guaranteed offer and its
    /// fallible offer).
    pub output_no: u32,
}

/// A shielded Zswap offer in a transaction.
///
/// A shielded offer carries spent coins ([`inputs`](Self::inputs)), newly
/// created coins ([`outputs`](Self::outputs)), coins created and spent in the
/// same transaction ([`transients`](Self::transients)), and declared net value
/// deltas per shielded token type ([`deltas`](Self::deltas)).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ShieldedOffer {
    /// `0` for the guaranteed offer (not tied to a single intent), or the
    /// intent's segment number for a fallible offer.
    pub segment: u16,
    /// Execution part of this shielded offer.
    pub part: Part,
    /// Shielded coins spent by this offer.
    pub inputs: Vec<ShieldedInput>,
    /// Shielded coins created by this offer.
    pub outputs: Vec<ShieldedOutput>,
    /// Shielded coins both created and spent within this offer.
    pub transients: Vec<ShieldedTransient>,
    /// Declared net value deltas per shielded token type.
    pub deltas: Vec<ShieldedDelta>,
}

impl ShieldedOffer {
    /// Returns the number of shielded coins spent by this offer.
    pub fn input_count(&self) -> usize {
        self.inputs.len()
    }

    /// Returns the number of shielded coins created by this offer.
    pub fn output_count(&self) -> usize {
        self.outputs.len()
    }

    /// Returns the number of shielded coins both created and spent within this
    /// offer.
    pub fn transient_count(&self) -> usize {
        self.transients.len()
    }
}

/// A shielded coin spent by a [`ShieldedOffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ShieldedInput {
    /// 32-byte nullifier that marks the spent shielded coin consumed on chain.
    pub nullifier: [u8; 32],
    /// Address of the contract spending this coin, or `None` when spent by a
    /// user wallet.
    pub contract: Option<[u8; 32]>,
}

/// A shielded coin created by a [`ShieldedOffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ShieldedOutput {
    /// 32-byte coin commitment added to the Zswap commitment tree on chain.
    pub commitment: [u8; 32],
    /// Address of the contract receiving this coin, or `None` when received by
    /// a user wallet.
    pub contract: Option<[u8; 32]>,
    /// Encrypted coin details for the recipient wallet, serialized in the
    /// ledger's canonical tagged `CoinCiphertext` format
    /// (`midnight:zswap-coin-ciphertext[v1]:...`). `None` when no ciphertext
    /// is attached (such as contract-owned outputs).
    pub ciphertext: Option<Vec<u8>>,
}

/// A shielded coin both created and spent within the same [`ShieldedOffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ShieldedTransient {
    /// 32-byte nullifier of the transient coin's spend.
    pub nullifier: [u8; 32],
    /// 32-byte commitment of the transient coin's creation.
    pub commitment: [u8; 32],
    /// Address of the contract owning this coin, or `None` for a user coin.
    pub contract: Option<[u8; 32]>,
    /// Encrypted coin details serialized in the ledger's canonical tagged
    /// `CoinCiphertext` format, or `None` when absent.
    pub ciphertext: Option<Vec<u8>>,
}

/// Declared net value change for one shielded token type in a [`ShieldedOffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ShieldedDelta {
    /// 32-byte shielded token type (coin color) identifier.
    pub token_type: [u8; 32],
    /// Net value delta in the smallest unit of the token. Positive means the
    /// offer spends more of this token than it creates (leaving value for
    /// contracts or fees); negative means it creates more than it spends.
    pub value: i128,
}

/// Dust fee spends, registrations, and fee totals across a transaction's
/// intents.
///
/// Dust amounts are denominated in SPECK, the smallest unit of Dust. Actual
/// fees charged depend on block fee prices in chain state and are not stored
/// in the transaction itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DustActions {
    /// Dust spends declared across all intents, in segment order.
    pub spends: Vec<DustSpend>,
    /// Sum of `v_fee` offered for fees across all Dust spends, in SPECK.
    pub fee_offered_by_spends: u128,
    /// Dust registrations declared across all intents, in segment order.
    pub registrations: Vec<DustRegistration>,
    /// Sum of `allow_fee_payment` across all Dust registrations, in SPECK.
    pub fee_allowed_from_registrations: u128,
}

impl DustActions {
    /// Returns the number of Dust spends across all intents.
    pub fn spend_count(&self) -> usize {
        self.spends.len()
    }

    /// Returns the number of Dust registrations across all intents.
    pub fn registration_count(&self) -> usize {
        self.registrations.len()
    }
}

/// A single Dust spend declared inside an intent's Dust actions.
///
/// A Dust spend consumes an existing Dust UTXO (identified by
/// [`old_nullifier`](Self::old_nullifier)), offers [`v_fee`](Self::v_fee)
/// toward transaction fees, and creates a replacement Dust UTXO (identified by
/// [`new_commitment`](Self::new_commitment)) for any remaining Dust balance.
/// The spend's zero-knowledge proof is omitted from the neutral description.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DustSpend {
    /// Segment number of the intent holding this Dust spend.
    pub segment: u16,
    /// Creation timestamp declared on the enclosing intent's Dust actions, in
    /// seconds since the Unix epoch. The ledger uses this timestamp to compute
    /// Dust generation and decay when applying the spend.
    pub ctime: u64,
    /// Fee offered by this spend, in SPECK.
    pub v_fee: u128,
    /// Nullifier of the consumed Dust UTXO, encoded as a 32-byte little-endian
    /// primary field element (`Fr`).
    pub old_nullifier: [u8; 32],
    /// Commitment of the newly created change Dust UTXO, encoded as a 32-byte
    /// little-endian primary field element (`Fr`).
    pub new_commitment: [u8; 32],
}

/// A single Dust registration or deregistration declared inside an intent's
/// Dust actions.
///
/// A registration associates a Night user address with a Dust public key so
/// Night held by that address generates Dust; setting
/// [`dust_address`](Self::dust_address) to `None` deregisters the address.
/// The registration's signature is omitted from the neutral description.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DustRegistration {
    /// Segment number of the intent holding this Dust registration.
    pub segment: u16,
    /// Creation timestamp declared on the enclosing intent's Dust actions, in
    /// seconds since the Unix epoch.
    pub ctime: u64,
    /// 32-byte Night user address derived from the registration's verifying
    /// key (`night_key`).
    pub night_address: [u8; 32],
    /// Dust public key receiving generated Dust, encoded as a 32-byte
    /// little-endian primary field element (`Fr`), or `None` for a
    /// deregistration.
    pub dust_address: Option<[u8; 32]>,
    /// Maximum fee in SPECK allowed to be paid from unclaimed Dust generated
    /// by this registration's backing Night.
    pub allow_fee_payment: u128,
}

/// Converts raw entry point bytes into a string when they are valid UTF-8
/// without control characters.
#[cfg(any(feature = "ledger-8", feature = "ledger-9", test))]
pub(crate) fn entry_point_name(bytes: &[u8]) -> Option<String> {
    std::str::from_utf8(bytes)
        .ok()
        .filter(|name| !name.chars().any(char::is_control))
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_point_that_is_not_text_has_no_name() {
        assert_eq!(entry_point_name(b"transfer"), Some("transfer".into()));
        assert_eq!(entry_point_name(&[0xff, 0xfe]), None);
        assert_eq!(entry_point_name(b"a\nb"), None);
    }
}
