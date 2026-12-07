//! Ledger 9 Read-vs-Typed differential checks.

use midnight_decoding::typed::v9 as typed_version;
use midnight_decoding::{LedgerVersion, MaintenanceChange, SystemTransactionKind};

use crate::common::{NamedFixture, V9_SYSTEM_FIXTURES, V9_USER_FIXTURES};

const LEDGER_VERSION: LedgerVersion = LedgerVersion::V9;
const USER_FIXTURES: &[NamedFixture] = V9_USER_FIXTURES;
const SYSTEM_FIXTURES: &[NamedFixture] = V9_SYSTEM_FIXTURES;

fn map_version_specific_maintenance_change(
    other: &typed_version::midnight_ledger::structure::SingleUpdate,
) -> MaintenanceChange {
    use typed_version::midnight_ledger::structure::SingleUpdate;

    let to_name = |bytes: &[u8]| {
        std::str::from_utf8(bytes)
            .ok()
            .filter(|name| !name.chars().any(char::is_control))
            .map(str::to_string)
    };

    match other {
        SingleUpdate::IrInsert(ep, _) => MaintenanceChange::IrInsert {
            entry_point: to_name(ep.as_ref()),
        },
        SingleUpdate::IrRemove(ep) => MaintenanceChange::IrRemove {
            entry_point: to_name(ep.as_ref()),
        },
        _ => MaintenanceChange::Unknown,
    }
}

fn distribute_reserve(amount: u128) -> typed_version::SystemTransaction {
    typed_version::SystemTransaction::DistributeReserve { amount }
}

fn extra_system_transactions() -> Vec<(&'static str, typed_version::SystemTransaction)> {
    vec![
        (
            "UnlockToTreasury",
            typed_version::SystemTransaction::UnlockToTreasury { amount: 55_000_000 },
        ),
        (
            "UnlockToReserve",
            typed_version::SystemTransaction::UnlockToReserve { amount: 77_000_000 },
        ),
    ]
}

fn assert_version_specific_system_parity(
    label: &str,
    read_kind: &SystemTransactionKind,
    typed: &typed_version::SystemTransaction,
) {
    match typed {
        typed_version::SystemTransaction::DistributeReserve { amount } => {
            assert_eq!(
                *read_kind,
                SystemTransactionKind::DistributeReserve { amount: *amount },
                "{label}: DistributeReserve"
            );
        }
        typed_version::SystemTransaction::UnlockToTreasury { amount } => {
            assert_eq!(
                *read_kind,
                SystemTransactionKind::UnlockToTreasury { amount: *amount },
                "{label}: UnlockToTreasury"
            );
        }
        typed_version::SystemTransaction::UnlockToReserve { amount } => {
            assert_eq!(
                *read_kind,
                SystemTransactionKind::UnlockToReserve { amount: *amount },
                "{label}: UnlockToReserve"
            );
        }
        other => panic!("{label}: unexpected Ledger 9 SystemTransaction variant: {other:?}"),
    }
}

#[allow(clippy::duplicate_mod)]
#[path = "shared.rs"]
mod shared;
