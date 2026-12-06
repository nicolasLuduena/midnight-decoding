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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransactionKind {
    /// A standard transaction composed of intents and optional shielded offers.
    Standard,
    /// A claim of unshielded rewards. Has no intents and no Dust spends.
    ClaimRewards(Claim),
}

/// Details of a [`TransactionKind::ClaimRewards`] transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// Source of the claimed Night.
    pub kind: ClaimKind,
    /// Address of the claimant (the hash of the key signing the claim).
    pub owner: [u8; 32],
    /// Amount claimed, in the smallest unit of Night.
    pub value: u128,
}

/// Source of rewards claimed by a [`Claim`] transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimKind {
    /// Block production or staking rewards.
    Reward,
    /// Night bridged from Cardano.
    CardanoBridge,
}

/// Execution part of an intent or shielded offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// Guaranteed part: applied atomically across all intents before any
    /// fallible part runs.
    Guaranteed,
    /// Fallible part: applied per segment after guaranteed parts succeed; a
    /// failure rolls back only that segment's fallible effects.
    Fallible,
}

/// Kind of action performed against a Midnight smart contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    /// Invocation of one of a contract's entry points.
    Call,
    /// Deployment of a new contract.
    Deploy,
    /// Maintenance update to a contract's verifier keys or authority.
    Maintain,
}

/// A contract action declared inside an intent.
#[derive(Debug, Clone, PartialEq, Eq)]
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
}

/// An unshielded coin spent by an intent.
#[derive(Debug, Clone, PartialEq, Eq)]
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
}

/// Summary counts of a shielded offer in a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldedOffer {
    /// `0` for the guaranteed offer (not tied to a single intent), or the
    /// intent's segment number for a fallible offer.
    pub segment: u16,
    /// Execution part of this shielded offer.
    pub part: Part,
    /// Number of shielded coins spent by this offer.
    pub inputs: u32,
    /// Number of shielded coins created by this offer.
    pub outputs: u32,
    /// Number of shielded coins both created and spent within this offer.
    pub transients: u32,
}

/// Totals of Dust fee spends and registrations across a transaction's intents.
///
/// Dust amounts are denominated in SPECK, the smallest unit of Dust. Actual
/// fees charged depend on block fee prices in chain state and are not stored
/// in the transaction itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DustActions {
    /// Number of Dust spends across all intents.
    pub spends: u32,
    /// Sum of `v_fee` offered for fees across all Dust spends, in SPECK.
    pub fee_offered_by_spends: u128,
    /// Number of Dust registrations across all intents.
    pub registrations: u32,
    /// Sum of `allow_fee_payment` across all Dust registrations, in SPECK.
    pub fee_allowed_from_registrations: u128,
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
