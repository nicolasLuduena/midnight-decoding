//! Ledger 8 Read-vs-Typed differential checks.

use midnight_decoding::typed::v8 as typed_version;
use midnight_decoding::{LedgerVersion, MaintenanceChange, SystemTransactionKind};

use crate::common::{NamedFixture, V8_SYSTEM_FIXTURES, V8_USER_FIXTURES};

const LEDGER_VERSION: LedgerVersion = LedgerVersion::V8;
const USER_FIXTURES: &[NamedFixture] = V8_USER_FIXTURES;
const SYSTEM_FIXTURES: &[NamedFixture] = V8_SYSTEM_FIXTURES;

fn map_version_specific_maintenance_change(
    _other: &typed_version::midnight_ledger::structure::SingleUpdate,
) -> MaintenanceChange {
    MaintenanceChange::Unknown
}

fn distribute_reserve(amount: u128) -> typed_version::SystemTransaction {
    typed_version::SystemTransaction::DistributeReserve(amount)
}

fn extra_system_transactions() -> Vec<(&'static str, typed_version::SystemTransaction)> {
    vec![]
}

fn assert_version_specific_system_parity(
    label: &str,
    read_kind: &SystemTransactionKind,
    typed: &typed_version::SystemTransaction,
) {
    match typed {
        typed_version::SystemTransaction::DistributeReserve(amount) => {
            assert_eq!(
                *read_kind,
                SystemTransactionKind::DistributeReserve { amount: *amount },
                "{label}: DistributeReserve"
            );
        }
        other => panic!("{label}: unexpected Ledger 8 SystemTransaction variant: {other:?}"),
    }
}

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;
