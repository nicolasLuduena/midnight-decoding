//! Shared system-transaction reader body compiled once per compatible ledger
//! version.
//!
//! Each version module (`v8` and `v9`) includes this file with
//! `#[path = "shared.rs"]` and provides its `ledger` crate alias,
//! `LEDGER_VERSION`, and `map_version_specific` hook for kinds whose shape
//! differs or that exist only in that version.

use midnight_serialize::tagged_deserialize;

use super::ledger::structure::{
    CNightGeneratesDustActionType as LedgerCNightActionType,
    CNightGeneratesDustEvent as LedgerCNightEvent, ClaimKind as LedgerClaimKind,
    OutputInstructionShielded, OutputInstructionUnshielded,
    SystemTransaction as LedgerSystemTransaction,
};
use super::{LEDGER_VERSION, map_version_specific};
use crate::contained::ReadError;
use crate::read_system::{
    check_list_lengths_before_decode, check_list_limit, serialize_parameters, variant_name,
};
use crate::{
    CNightGeneratesDustActionType, CNightGeneratesDustEvent, ClaimKind, Limits,
    ShieldedOutputInstruction, SystemTransaction, SystemTransactionKind,
    UnshieldedOutputInstruction,
};

/// Deserializes a system transaction of this ledger version (including its
/// tag) into the upstream ledger's own type after checking every list-length
/// prefix against `max_items` from the raw bytes.
///
/// The check runs before upstream `Vec<T>::deserialize` can pre-allocate from
/// a forged length prefix, so both Read and typed decode share one guard.
pub(crate) fn decode(
    mut bytes: &[u8],
    max_items: usize,
) -> Result<LedgerSystemTransaction, ReadError> {
    check_list_lengths_before_decode(bytes, max_items)?;
    tagged_deserialize(&mut bytes).map_err(|error| ReadError::Malformed(error.to_string()))
}

/// Reads a system transaction of this ledger version (including its tag)
/// within `limits`.
pub(crate) fn read(bytes: &[u8], limits: Limits) -> Result<SystemTransaction, ReadError> {
    let tx = decode(bytes, limits.max_items)?;
    within_budget(&tx, limits.max_items)?;

    let hash = tx.transaction_hash().0.0;
    let kind = match &tx {
        LedgerSystemTransaction::OverwriteParameters(params) => {
            SystemTransactionKind::OverwriteParameters {
                parameters: serialize_parameters(params)?,
            }
        }
        LedgerSystemTransaction::DistributeNight(claim_kind, outputs) => {
            SystemTransactionKind::DistributeNight {
                claim_kind: map_claim_kind(*claim_kind),
                outputs: map_unshielded_outputs(outputs),
            }
        }
        LedgerSystemTransaction::PayBlockRewardsToTreasury { amount } => {
            SystemTransactionKind::PayBlockRewardsToTreasury { amount: *amount }
        }
        LedgerSystemTransaction::PayFromTreasuryShielded {
            outputs,
            nonce,
            token_type,
        } => SystemTransactionKind::PayFromTreasuryShielded {
            token_type: token_type.0.0,
            nonce: nonce.0,
            outputs: map_shielded_outputs(outputs),
        },
        LedgerSystemTransaction::PayFromTreasuryUnshielded {
            outputs,
            token_type,
        } => SystemTransactionKind::PayFromTreasuryUnshielded {
            token_type: token_type.0.0,
            outputs: map_unshielded_outputs(outputs),
        },
        LedgerSystemTransaction::CNightGeneratesDustUpdate { events } => {
            SystemTransactionKind::CNightGeneratesDustUpdate {
                events: map_cnight_events(events)?,
            }
        }
        other => map_version_specific(other).unwrap_or_else(|| SystemTransactionKind::Other {
            name: variant_name(other),
        }),
    };

    Ok(SystemTransaction {
        hash,
        ledger_version: LEDGER_VERSION,
        kind,
    })
}

fn within_budget(tx: &LedgerSystemTransaction, max_items: usize) -> Result<(), ReadError> {
    match tx {
        LedgerSystemTransaction::DistributeNight(_, outputs)
        | LedgerSystemTransaction::PayFromTreasuryUnshielded {
            outputs,
            token_type: _,
        } => check_list_limit(outputs.len(), max_items),
        LedgerSystemTransaction::PayFromTreasuryShielded {
            outputs,
            nonce: _,
            token_type: _,
        } => check_list_limit(outputs.len(), max_items),
        LedgerSystemTransaction::CNightGeneratesDustUpdate { events } => {
            check_list_limit(events.len(), max_items)
        }
        // Remaining variants (OverwriteParameters, PayBlockRewardsToTreasury,
        // DistributeReserve, UnlockToTreasury, UnlockToReserve) carry no lists.
        _ => Ok(()),
    }
}

fn map_claim_kind(kind: LedgerClaimKind) -> ClaimKind {
    match kind {
        LedgerClaimKind::Reward => ClaimKind::Reward,
        LedgerClaimKind::CardanoBridge => ClaimKind::CardanoBridge,
    }
}

fn map_unshielded_outputs(
    outputs: &[OutputInstructionUnshielded],
) -> Vec<UnshieldedOutputInstruction> {
    outputs
        .iter()
        .map(|output| UnshieldedOutputInstruction {
            recipient: output.target_address.0.0,
            amount: output.amount,
            nonce: output.nonce.0.0,
        })
        .collect()
}

fn map_shielded_outputs(outputs: &[OutputInstructionShielded]) -> Vec<ShieldedOutputInstruction> {
    outputs
        .iter()
        .map(|output| ShieldedOutputInstruction {
            recipient: output.target_key.0.0,
            amount: output.amount,
        })
        .collect()
}

fn map_cnight_events(
    events: &[LedgerCNightEvent],
) -> Result<Vec<CNightGeneratesDustEvent>, String> {
    events
        .iter()
        .map(|event| {
            let owner: [u8; 32] = event
                .owner
                .0
                .as_le_bytes()
                .try_into()
                .map_err(|_| "unexpected Fr byte length".to_string())?;
            let action = match event.action {
                LedgerCNightActionType::Create => CNightGeneratesDustActionType::Create,
                LedgerCNightActionType::Destroy => CNightGeneratesDustActionType::Destroy,
            };
            Ok(CNightGeneratesDustEvent {
                value: event.value,
                owner,
                time: event.time.to_secs(),
                action,
                nonce: event.nonce.0.0,
            })
        })
        .collect()
}
