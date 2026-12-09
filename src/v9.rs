//! Ledger 9 transaction reader, compiled with the pinned Ledger 9 crates.
//!
//! Ledger 9 transactions carry the serialization tag
//! `transaction[v12](signature[v2],proof,pedersen-schnorr[v1])` and emit typed
//! contract events interpreted through the Ledger 9 VM.

use midnight_coin_structure as coin_structure;
use midnight_ledger_v9 as ledger;
use midnight_onchain_runtime as onchain_runtime;
use midnight_storage as storage;
use midnight_transient_crypto as transient_crypto;
use midnight_zswap as zswap;

use onchain_runtime::cost_model::INITIAL_COST_MODEL;
use onchain_runtime::ops::{LogEventType, Op};
use onchain_runtime::result_mode::ResultModeVerify;
use onchain_runtime::state::{AlignedValueChecked, StateValue};
use onchain_runtime::vm::{MAX_LOG_SIZE, run_program};
use storage::DefaultDB;

use crate::contained::ReadError;
use crate::events::{EventType, Log, Logged};
use crate::{LedgerVersion, Limits, MaintenanceChange};

/// Signature type for Ledger 9 transactions (Schnorr or ECDSA).
type Signature = ledger::structure::Signature;

/// A value pushed onto the transcript stack.
type Pushed = StateValue<DefaultDB, AlignedValueChecked>;

/// Ledger version produced by this module.
const LEDGER_VERSION: LedgerVersion = LedgerVersion::V9;

/// Contract log decoder for Ledger 9.
const LOGGED: Option<fn(&Pushed) -> Log> = Some(logged);

/// Writes the exact byte stream Ledger 9 hashes to derive `intent.intent_hash(segment_id)`.
fn write_intent_hash_data(
    intent: &ledger::structure::ErasedIntent<DefaultDB>,
    segment_id: u16,
    writer: &mut impl std::io::Write,
) -> std::io::Result<()> {
    use midnight_base_crypto::envelope::Envelope;

    let envelope = ledger::structure::IntentSigningEnvelope {
        segment: segment_id,
        intent: intent.into_envelope(),
    };
    midnight_serialize::tagged_serialize(&envelope, writer)
}

/// Maps Ledger 9-specific maintenance sub-updates (`IrInsert` and `IrRemove`).
fn map_version_specific_update(
    update: &ledger::structure::SingleUpdate,
    mut take_name: impl FnMut(&[u8]) -> Result<Option<String>, ReadError>,
) -> Result<Option<MaintenanceChange>, ReadError> {
    match update {
        ledger::structure::SingleUpdate::IrInsert(entry_point, _) => {
            Ok(Some(MaintenanceChange::IrInsert {
                entry_point: take_name(entry_point.as_ref())?,
            }))
        }
        ledger::structure::SingleUpdate::IrRemove(entry_point) => {
            Ok(Some(MaintenanceChange::IrRemove {
                entry_point: take_name(entry_point.as_ref())?,
            }))
        }
        _ => Ok(None),
    }
}

/// Checks `limits.max_nodes` and `limits.max_child_refs` in one
/// allocation-free pass over the raw `TopoSortedNodes` list.
pub(crate) fn check_node_graph(bytes: &[u8], limits: Limits) -> Result<(), ReadError> {
    read::scan_node_list(bytes, limits.max_nodes, limits.max_child_refs, &mut ())?;
    Ok(())
}

// Shared reader body compiled once per compatible ledger version.
#[allow(clippy::duplicate_mod)]
#[path = "read.rs"]
mod read;

pub(crate) use read::Full;
pub(crate) use read::decode;
pub(crate) use read::read;
#[cfg(test)]
pub(crate) use read::tag;

/// Full serialization tag reported by Ledger 9's `SystemTransaction` type.
#[cfg(test)]
pub(crate) fn system_transaction_tag() -> std::borrow::Cow<'static, str> {
    <ledger::structure::SystemTransaction as midnight_serialize::Tagged>::tag()
}

/// Runs the Ledger 9 VM on `[Op::Push(value), Op::Log]` with an empty stack
/// and no contract state to obtain the event the ledger produces for `value`
/// and the bytes the VM charges for logging it.
fn logged(value: &Pushed) -> Log {
    let program: [Op<ResultModeVerify, DefaultDB>; 2] = [
        Op::Push {
            storage: false,
            value: value.clone(),
        },
        Op::Log,
    ];

    let Ok(results) = run_program(&[], &program, None, &INITIAL_COST_MODEL) else {
        return Log {
            logged: Logged::Nothing,
            size: MAX_LOG_SIZE as usize + 1,
        };
    };

    let logged = match results.events.into_iter().next() {
        None => Logged::Nothing,
        Some(item) => match bytes(&item.data) {
            Some(data) => Logged::Event {
                version: item.version,
                event_type: event_type(item.event_type),
                data,
            },
            None => Logged::NotBytes,
        },
    };

    Log {
        logged,
        size: usize::try_from(results.gas_cost.bytes_written).unwrap_or(usize::MAX),
    }
}

fn event_type(event_type: LogEventType) -> EventType {
    match event_type {
        LogEventType::ShieldedSpend => EventType::ShieldedSpend,
        LogEventType::ShieldedReceive => EventType::ShieldedReceive,
        LogEventType::ShieldedMint => EventType::ShieldedMint,
        LogEventType::ShieldedBurn => EventType::ShieldedBurn,
        LogEventType::UnshieldedSpend => EventType::UnshieldedSpend,
        LogEventType::UnshieldedReceive => EventType::UnshieldedReceive,
        LogEventType::UnshieldedMint => EventType::UnshieldedMint,
        LogEventType::UnshieldedBurn => EventType::UnshieldedBurn,
        LogEventType::Paused => EventType::Paused,
        LogEventType::Unpaused => EventType::Unpaused,
        LogEventType::Misc => EventType::Misc,
    }
}

/// Extracts raw bytes from `data` when it is a cell containing a single atom.
fn bytes(data: &StateValue<DefaultDB>) -> Option<Vec<u8>> {
    let StateValue::Cell(cell) = data else {
        return None;
    };

    match cell.value.0.as_slice() {
        [atom] => Some(atom.0.clone()),
        _ => None,
    }
}
